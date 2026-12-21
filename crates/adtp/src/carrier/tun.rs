//! Phantun-style Rust TUN + Conntrack NAT + 20B Fake-TCP `PacketCarrier` backend (ADTP v1 §3.1 - §3.4).
//!
//! - Handshake phase: 32B TCP header (20B base + 12B options: MSS, SACK Permitted,
//!   3×NOP, Window Scale = 9; **strictly NO TCP Timestamp option**), properly gated so client
//!   waits for `SYN+ACK` before flushing queued `PSH|ACK` frames through stateful `nf_conntrack`.
//! - Data phase: fixed 20B TCP header (`Data Offset = 5`, zero options) carrying `[u16 be_len][pkt]`
//!   frames so GRO-coalesced multi-kilobyte TCP segments unpack cleanly with zero HoL blocking.
//! - On Linux, automatically provisions a conflict-free point-to-point `/30` TUN subnet and installs
//!   an isolated `NFT_TABLE_F_OWNER` kernel `nf_tables` NAT table via pure-Rust Netlink (`MASQUERADE`
//!   for client, `DNAT` for server) so packets route through physical NICs with 0 kernel `TCP RST`s
//!   and 0 external `nft`/`iptables` binary dependencies.

use std::collections::{HashMap, VecDeque};
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Mutex;
#[cfg(target_os = "linux")]
use std::sync::atomic::{AtomicU16, Ordering};
use std::time::{Duration, Instant};

use bytes::Bytes;
use etherparse::{IpHeaders, IpNumber, Ipv4Header, Ipv6Header, PacketHeaders, TcpHeader};
use rand::RngCore;

use crate::config::{CarrierOptions, TunIpCidr};
use crate::error::{AdtpError, Result};

#[cfg(target_os = "linux")]
use super::tun_nft::{TunNatMode, TunNftGuard};
use super::{CarrierFuture, PacketCarrier};

/// Handshake Window Scale shift (default 9 => 65535 * 512 ≈ 32 MiB).
pub const DEFAULT_WSCALE_SHIFT: u8 = 9;
/// Minimum interval between Fake-TCP SYN retransmissions while awaiting SYN+ACK.
const SYN_RETRANSMIT_INTERVAL: Duration = Duration::from_millis(120);
const MAX_PENDING_HANDSHAKE_PKTS: usize = 32;
const BARE_ACK_THRESHOLD_BYTES: usize = 32 * 1024;

#[cfg(target_os = "linux")]
static TUN_INSTANCE_SEQ: AtomicU16 = AtomicU16::new(1);

/// Fake-TCP handshake stage for a 4-tuple peer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FakeTcpPhase {
    Init,
    SynSent,
    SynReceived,
    Established,
}

/// Per-peer Fake-TCP sequence/ack state machine (ADTP v1 §3.2 - §3.3).
#[derive(Clone, Debug)]
pub struct FakeTcpPeerState {
    pub phase: FakeTcpPhase,
    pub local_seq: u32,
    pub syn_isn: u32,
    pub peer_max_seq_end: u32,
    pub peer_seq_initialized: bool,
    pub wscale_shift: u8,
    pub last_syn_sent: Option<Instant>,
    pub last_activity: Instant,
}

impl FakeTcpPeerState {
    pub fn new_client() -> Self {
        let mut isn_bytes = [0u8; 4];
        rand::rngs::OsRng.fill_bytes(&mut isn_bytes);
        let isn = u32::from_be_bytes(isn_bytes);
        Self {
            phase: FakeTcpPhase::Init,
            local_seq: isn,
            syn_isn: isn,
            peer_max_seq_end: 0,
            peer_seq_initialized: false,
            wscale_shift: DEFAULT_WSCALE_SHIFT,
            last_syn_sent: None,
            last_activity: Instant::now(),
        }
    }

    pub fn new_server_from_syn(client_isn: u32) -> Self {
        let mut isn_bytes = [0u8; 4];
        rand::rngs::OsRng.fill_bytes(&mut isn_bytes);
        let isn = u32::from_be_bytes(isn_bytes);
        Self {
            phase: FakeTcpPhase::SynReceived,
            // SYN+ACK consumes 1 sequence number so subsequent data starts at isn + 1.
            local_seq: isn.wrapping_add(1),
            syn_isn: isn,
            peer_max_seq_end: client_isn.wrapping_add(1),
            peer_seq_initialized: true,
            wscale_shift: DEFAULT_WSCALE_SHIFT,
            last_syn_sent: None,
            last_activity: Instant::now(),
        }
    }

    /// Advance `peer_max_seq_end` monotonically using RFC 1982 signed difference comparison.
    #[inline]
    pub fn observe_peer_segment(&mut self, tcp_seq: u32, payload_len: usize) {
        let seg_end = tcp_seq.wrapping_add(payload_len as u32);
        if !self.peer_seq_initialized {
            self.peer_max_seq_end = seg_end;
            self.peer_seq_initialized = true;
        } else if (seg_end.wrapping_sub(self.peer_max_seq_end) as i32) > 0 {
            self.peer_max_seq_end = seg_end;
        }
        self.last_activity = Instant::now();
    }

    /// Advance local sequence number by `payload_len` bytes.
    #[inline]
    pub fn advance_local_seq(&mut self, payload_len: usize) -> u32 {
        let seq = self.local_seq;
        self.local_seq = self.local_seq.wrapping_add(payload_len as u32);
        self.last_activity = Instant::now();
        seq
    }

    /// Prepare client-side TX state, returning `(data_seq, ack, optional_syn_isn_to_send)`.
    pub fn prepare_client_tx(&mut self, payload_len: usize, now: Instant) -> (u32, u32, Option<u32>) {
        let syn_to_send = match self.phase {
            FakeTcpPhase::Init => {
                self.phase = FakeTcpPhase::SynSent;
                self.syn_isn = self.local_seq;
                self.local_seq = self.local_seq.wrapping_add(1);
                self.last_syn_sent = Some(now);
                Some(self.syn_isn)
            }
            FakeTcpPhase::SynSent => {
                if self
                    .last_syn_sent
                    .is_none_or(|t| now.saturating_duration_since(t) >= SYN_RETRANSMIT_INTERVAL)
                {
                    self.last_syn_sent = Some(now);
                    Some(self.syn_isn)
                } else {
                    None
                }
            }
            FakeTcpPhase::SynReceived | FakeTcpPhase::Established => None,
        };
        let seq = self.advance_local_seq(payload_len);
        (seq, self.peer_max_seq_end, syn_to_send)
    }
}

/// Hard cap on tracked Fake-TCP peers per carrier.
pub(crate) const MAX_FAKETCP_PEERS: usize = 1024;

/// Decide whether a new Fake-TCP peer entry for `key` may be created, keeping the table at
/// or below `max` entries. When full, entries idle past their timeout are pruned first; if
/// that frees nothing, the stalest half-open (not `Established`) entry is evicted so a SYN
/// flood cannot lock out new peers. Returns `false` when the table is full of live
/// established peers, in which case the caller must drop the packet.
pub(crate) fn admit_faketcp_peer<V>(
    peers: &mut HashMap<SocketAddr, V>,
    key: &SocketAddr,
    max: usize,
    now: Instant,
    state_of: impl Fn(&V) -> &FakeTcpPeerState,
) -> bool {
    if peers.contains_key(key) || peers.len() < max {
        return true;
    }
    peers.retain(|_, p| {
        let st = state_of(p);
        let max_idle = if st.phase == FakeTcpPhase::Established {
            Duration::from_secs(600)
        } else {
            Duration::from_secs(30)
        };
        now.saturating_duration_since(st.last_activity) < max_idle
    });
    if peers.len() < max {
        return true;
    }
    let stalest_half_open = peers
        .iter()
        .filter(|(_, p)| state_of(p).phase != FakeTcpPhase::Established)
        .min_by_key(|(_, p)| state_of(p).last_activity)
        .map(|(addr, _)| *addr);
    match stalest_half_open {
        Some(addr) => {
            peers.remove(&addr);
            true
        }
        None => false,
    }
}

struct TunPeerEntry {
    state: FakeTcpPeerState,
    pending_tx: VecDeque<Bytes>,
    unacked_rx_bytes: usize,
}

impl TunPeerEntry {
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

/// Build the 12-byte Fake-TCP SYN/SYN-ACK options (MSS + SACK Permitted + 3×NOP + WScale).
/// Strictly omits TCP Timestamp (Kind=8) to prevent PAWS drops on out-of-order packets.
pub fn build_handshake_tcp_options(mss: u16, wscale: u8) -> [u8; 12] {
    let mss_be = mss.to_be_bytes();
    [
        2, 4, mss_be[0], mss_be[1], // MSS (4B)
        4, 2,                       // SACK Permitted (2B)
        1, 1, 1,                    // NOP × 3 (3B)
        3, 3, wscale.clamp(8, 10),  // Window Scale (3B)
    ]
}

/// Build a complete IPv4 or IPv6 + Fake-TCP packet.
///
/// - When `syn == true`: uses 32B TCP header with handshake options (no Timestamp).
/// - When `syn == false`: uses fixed 20B TCP header (`Data Offset = 5`, zero options).
#[allow(clippy::too_many_arguments)]
pub fn encode_faketcp_ip_packet(
    src: SocketAddr,
    dst: SocketAddr,
    seq: u32,
    ack: u32,
    syn: bool,
    ack_flag: bool,
    psh: bool,
    fin: bool,
    window: u16,
    mss: u16,
    wscale: u8,
    payload: &[u8],
) -> io::Result<Vec<u8>> {
    let mut tcp = TcpHeader::new(src.port(), dst.port(), seq, window);
    tcp.syn = syn;
    tcp.ack = ack_flag;
    tcp.psh = psh;
    tcp.fin = fin;
    tcp.acknowledgment_number = ack;

    if syn {
        let opts = build_handshake_tcp_options(mss, wscale);
        tcp.set_options_raw(&opts)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, format!("{e:?}")))?;
    }

    match (src.ip(), dst.ip()) {
        (IpAddr::V4(s4), IpAddr::V4(d4)) => {
            let ip_payload_len = tcp.header_len() + payload.len();
            let mut ip = Ipv4Header::new(
                ip_payload_len as u16,
                64,
                IpNumber::TCP,
                s4.octets(),
                d4.octets(),
            )
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, format!("{e:?}")))?;
            ip.dont_fragment = true;
            tcp.checksum = tcp
                .calc_checksum_ipv4(&ip, payload)
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, format!("{e:?}")))?;
            let mut out = Vec::with_capacity(ip.header_len() + tcp.header_len() + payload.len());
            ip.write(&mut out)?;
            tcp.write(&mut out)?;
            out.extend_from_slice(payload);
            Ok(out)
        }
        (IpAddr::V6(s6), IpAddr::V6(d6)) => {
            let ip_payload_len = tcp.header_len() + payload.len();
            let ip = Ipv6Header {
                traffic_class: 0,
                flow_label: etherparse::Ipv6FlowLabel::ZERO,
                payload_length: ip_payload_len as u16,
                next_header: IpNumber::TCP,
                hop_limit: 64,
                source: s6.octets(),
                destination: d6.octets(),
            };
            tcp.checksum = tcp
                .calc_checksum_ipv6(&ip, payload)
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, format!("{e:?}")))?;
            let mut out = Vec::with_capacity(ip.header_len() + tcp.header_len() + payload.len());
            ip.write(&mut out)?;
            tcp.write(&mut out)?;
            out.extend_from_slice(payload);
            Ok(out)
        }
        _ => Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "mismatched IPv4/IPv6 src and dst addresses",
        )),
    }
}

/// Decoded IP + Fake-TCP packet.
#[derive(Debug)]
pub struct DecodedFakeTcp<'a> {
    pub src: SocketAddr,
    pub dst: SocketAddr,
    pub seq: u32,
    pub ack: u32,
    pub syn: bool,
    pub ack_flag: bool,
    pub rst: bool,
    pub fin: bool,
    pub header_len: usize,
    pub payload: &'a [u8],
}

/// Parse an IPv4/IPv6 + TCP packet from raw TUN bytes.
pub fn decode_faketcp_ip_packet(pkt: &[u8]) -> Option<DecodedFakeTcp<'_>> {
    let parsed = PacketHeaders::from_ip_slice(pkt).ok()?;
    let (src_ip, dst_ip) = match parsed.net? {
        etherparse::NetHeaders::Ipv4(h, _) => (
            IpAddr::V4(Ipv4Addr::from(h.source)),
            IpAddr::V4(Ipv4Addr::from(h.destination)),
        ),
        etherparse::NetHeaders::Ipv6(h, _) => (
            IpAddr::V6(Ipv6Addr::from(h.source)),
            IpAddr::V6(Ipv6Addr::from(h.destination)),
        ),
        _ => return None,
    };
    let tcp = parsed.transport?.tcp()?;
    let payload = parsed.payload.slice();
    Some(DecodedFakeTcp {
        src: SocketAddr::new(src_ip, tcp.source_port),
        dst: SocketAddr::new(dst_ip, tcp.destination_port),
        seq: tcp.sequence_number,
        ack: tcp.acknowledgment_number,
        syn: tcp.syn,
        ack_flag: tcp.ack,
        rst: tcp.rst,
        fin: tcp.fin,
        header_len: tcp.header_len(),
        payload,
    })
}

fn frame_length_prefixed(inner: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(2 + inner.len());
    out.extend_from_slice(&(inner.len() as u16).to_be_bytes());
    out.extend_from_slice(inner);
    out
}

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

#[cfg(target_os = "linux")]
fn allocate_point_to_point_v4_subnet(seed: u16) -> (Ipv4Addr, Ipv4Addr, u8) {
    // Pick a /30 inside 100.127.0.0/16 (RFC 6598 CGNAT upper block, disjoint from Fake-IP
    // 198.18.0.0/15 & 28.0.0.0/8 and LAN 10/8, 172.16/12, 192.168/16) that does not overlap
    // any active route in `/proc/net/route` or any assigned IPv4 interface prefix (including
    // `IFA_F_NOPREFIXROUTE` interfaces such as the primary TUN device).
    let routes = std::fs::read_to_string("/proc/net/route").unwrap_or_default();
    let mut used_prefixes: Vec<(u32, u32)> = Vec::new();
    for line in routes.lines().skip(1) {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() >= 8
            && let (Ok(dest_le), Ok(mask_le)) = (
                u32::from_str_radix(cols[1], 16),
                u32::from_str_radix(cols[7], 16),
            )
        {
            let dest = u32::from_be(dest_le);
            let mask = u32::from_be(mask_le);
            used_prefixes.push((dest & mask, mask));
        }
    }

    // SAFETY: getifaddrs allocates a linked list freed by freeifaddrs before returning.
    unsafe {
        let mut ifap: *mut libc::ifaddrs = std::ptr::null_mut();
        if libc::getifaddrs(&mut ifap) == 0 {
            let mut cur = ifap;
            while !cur.is_null() {
                let ifa = &*cur;
                if !ifa.ifa_addr.is_null()
                    && !ifa.ifa_netmask.is_null()
                    && (*ifa.ifa_addr).sa_family as i32 == libc::AF_INET
                    && (*ifa.ifa_netmask).sa_family as i32 == libc::AF_INET
                {
                    let sin_addr = &*(ifa.ifa_addr as *const libc::sockaddr_in);
                    let sin_mask = &*(ifa.ifa_netmask as *const libc::sockaddr_in);
                    let addr = u32::from_be(sin_addr.sin_addr.s_addr);
                    let mask = u32::from_be(sin_mask.sin_addr.s_addr);
                    if mask != 0 {
                        used_prefixes.push((addr & mask, mask));
                    }
                }
                cur = ifa.ifa_next;
            }
            libc::freeifaddrs(ifap);
        }
    }

    let cand_mask: u32 = !3u32;
    for step in 0..1024u16 {
        let idx = seed.wrapping_add(step);
        let third = 40u8.wrapping_add((idx >> 6) as u8 % 200);
        let fourth_base = ((idx & 0x3f) as u8) * 4;
        let tun_host = Ipv4Addr::new(100, 127, third, fourth_base + 1);
        let fake_peer = Ipv4Addr::new(100, 127, third, fourth_base + 2);
        let cand_u32 = u32::from(tun_host);
        let cand_net = cand_u32 & cand_mask;
        let conflict = used_prefixes
            .iter()
            .any(|&(net, mask)| mask != 0 && ((cand_u32 & mask) == net || (net & cand_mask) == cand_net));
        if !conflict {
            return (tun_host, fake_peer, 30);
        }
    }
    (
        Ipv4Addr::new(100, 127, 250, 1),
        Ipv4Addr::new(100, 127, 250, 2),
        30,
    )
}

/// Write a sysctl and verify it took effect. Returns `false` (after a warning) when it did
/// not, e.g. without `CAP_NET_ADMIN` or on a read-only `/proc/sys`, so a carrier that will
/// not pass traffic is visible in the logs instead of failing silently.
#[cfg(target_os = "linux")]
fn write_sysctl_checked(path: &str, value: &str) -> bool {
    if let Err(e) = std::fs::write(path, value) {
        tracing::warn!(path, value = value.trim(), error = %e, "failed to write sysctl");
        return false;
    }
    match std::fs::read_to_string(path) {
        Ok(cur) if cur.trim() == value.trim() => true,
        Ok(cur) => {
            tracing::warn!(
                path,
                wanted = value.trim(),
                actual = cur.trim(),
                "sysctl write did not take effect"
            );
            false
        }
        Err(e) => {
            tracing::warn!(path, error = %e, "failed to verify sysctl");
            false
        }
    }
}

#[cfg(target_os = "linux")]
struct SysctlOverride {
    original: String,
    ours: String,
    holders: usize,
}

/// Host-global sysctls changed by live TUN carriers in this process, reference counted so
/// the original value is restored when the last carrier that needed the change goes away.
#[cfg(target_os = "linux")]
static GLOBAL_SYSCTL_OVERRIDES: Mutex<Option<HashMap<String, SysctlOverride>>> = Mutex::new(None);

/// Holds this carrier's share of the host-global sysctl overrides; restores them on drop.
#[cfg(target_os = "linux")]
#[derive(Default)]
struct GlobalSysctlGuard {
    paths: Vec<String>,
}

#[cfg(target_os = "linux")]
impl GlobalSysctlGuard {
    /// Set a host-global sysctl to `value`, remembering the previous value for restore.
    /// Values that already match and were not set by us are left alone (and never restored).
    fn set(&mut self, path: &str, value: &str) -> bool {
        let mut reg = GLOBAL_SYSCTL_OVERRIDES.lock().unwrap();
        let reg = reg.get_or_insert_with(HashMap::new);
        if let Some(ov) = reg.get_mut(path) {
            ov.holders += 1;
            self.paths.push(path.to_string());
            return true;
        }
        let original = match std::fs::read_to_string(path) {
            Ok(v) => v,
            Err(e) => {
                tracing::warn!(path, error = %e, "failed to read sysctl");
                return false;
            }
        };
        if original.trim() == value.trim() {
            return true;
        }
        if !write_sysctl_checked(path, value) {
            return false;
        }
        reg.insert(
            path.to_string(),
            SysctlOverride {
                original,
                ours: value.to_string(),
                holders: 1,
            },
        );
        self.paths.push(path.to_string());
        true
    }
}

#[cfg(target_os = "linux")]
impl Drop for GlobalSysctlGuard {
    fn drop(&mut self) {
        let Ok(mut reg) = GLOBAL_SYSCTL_OVERRIDES.lock() else {
            return;
        };
        let Some(reg) = reg.as_mut() else {
            return;
        };
        for path in self.paths.drain(..) {
            let Some(ov) = reg.get_mut(&path) else {
                continue;
            };
            ov.holders = ov.holders.saturating_sub(1);
            if ov.holders > 0 {
                continue;
            }
            let ov = reg.remove(&path).unwrap();
            // Only undo our own value: if something else changed it since, leave it alone.
            match std::fs::read_to_string(&path) {
                Ok(cur) if cur.trim() == ov.ours.trim() => {
                    if let Err(e) = std::fs::write(&path, &ov.original) {
                        tracing::warn!(path, error = %e, "failed to restore sysctl");
                    }
                }
                _ => {}
            }
        }
    }
}

/// TUN-based Fake-TCP `PacketCarrier`.
pub struct TunCarrier {
    /// Reported bound address (`bind_addr` with resolved port).
    reported_addr: SocketAddr,
    /// Virtual Fake-TCP stack endpoint inside the point-to-point TUN subnet (`.2:<port>`).
    stack_addr: SocketAddr,
    mtu: u16,
    peers: Mutex<HashMap<SocketAddr, TunPeerEntry>>,
    ready_rx: Mutex<VecDeque<(Bytes, SocketAddr)>>,
    #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
    rx_scratch: tokio::sync::Mutex<Vec<u8>>,
    #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
    dev: tun_rs::AsyncDevice,
    #[cfg(target_os = "linux")]
    _nft_guard: Option<TunNftGuard>,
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
                    "adtp-ftcp-tun currently supports IPv4 carrier endpoints on Linux; use adtp-ftcp-mimic for IPv6".into(),
                ));
            }
            if let Some(cidr) = opts.tun_ip
                && cidr.addr.is_ipv6()
            {
                return Err(AdtpError::Unsupported(
                    "adtp-ftcp-tun tun-ip on Linux requires an IPv4 CIDR (e.g. '100.127.250.1/30')".into(),
                ));
            }
            let snat_fallback_ip = if !is_server {
                let probe_dst = match peer_hint {
                    Some(SocketAddr::V4(v4)) if !v4.ip().is_unspecified() => SocketAddr::V4(v4),
                    _ => SocketAddr::new(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)), 80),
                };
                std::net::UdpSocket::bind("0.0.0.0:0")
                    .and_then(|s| {
                        let _ = calibox_transport::net::mark(&s);
                        s.connect(probe_dst)?;
                        s.local_addr()
                    })
                    .ok()
                    .and_then(|a| match a.ip() {
                        IpAddr::V4(ip) if !ip.is_unspecified() => Some(ip),
                        _ => None,
                    })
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

            let tun_name = opts.tun_name.clone().unwrap_or_else(|| {
                if is_server {
                    format!("adtps{effective_port}")
                } else {
                    format!("adtpc{}_{}", std::process::id() % 1000, seq_id)
                }
            });

            let seed = effective_port ^ (std::process::id() as u16) ^ seq_id;
            let (tun_host_v4, stack_peer_v4, prefix_len) = opts
                .tun_ip
                .and_then(TunIpCidr::ipv4_pair)
                .unwrap_or_else(|| allocate_point_to_point_v4_subnet(seed));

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

            let table_name = if is_server {
                format!("calibox_adtp_tun_s{effective_port}")
            } else {
                format!(
                    "calibox_adtp_tun_c{}_{}_{}",
                    std::process::id(),
                    effective_port,
                    seq_id
                )
            };

            let mark = calibox_transport::net::routing_mark();
            let routing_mark = (mark != 0).then_some(mark);
            let nat_mode = if is_server {
                TunNatMode::ServerDnat {
                    peer_ip: stack_peer_v4,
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

            let nft_guard = TunNftGuard::install(&table_name, &tun_name, nat_mode)
                .map_err(AdtpError::Io)?;

            // Once nf_nat/nf_conntrack is loaded by the NAT rule, enable liberal out-of-window acceptance
            // so cross-border paths with 180..300 packet reordering never suffer conntrack INVALID drops.
            sysctl_guard.set("/proc/sys/net/netfilter/nf_conntrack_tcp_be_liberal", "1\n");

            let stack_addr = SocketAddr::new(IpAddr::V4(stack_peer_v4), effective_port);
            let reported_addr = SocketAddr::new(bind_addr.ip(), effective_port);

            tracing::info!(
                tun = %tun_name,
                tun_host = %tun_host_v4,
                stack_addr = %stack_addr,
                is_server,
                table = %table_name,
                "attached Phantun-style adtp-ftcp-tun carrier with kernel nf_tables NAT"
            );

            Ok(Self {
                reported_addr,
                stack_addr,
                mtu: 1500,
                peers: Mutex::new(HashMap::new()),
                ready_rx: Mutex::new(VecDeque::with_capacity(64)),
                rx_scratch: tokio::sync::Mutex::new(vec![0u8; 65_536]),
                dev,
                _nft_guard: Some(nft_guard),
                _sysctl_guard: sysctl_guard,
            })
        }
        #[cfg(any(target_os = "macos", target_os = "windows"))]
        {
            let _ = is_server;
            let mut builder = tun_rs::DeviceBuilder::new().mtu(1500);
            if let Some(ref name) = opts.tun_name {
                builder = builder.name(name);
            }
            let (local_ip, prefix_opt) = match opts.tun_ip {
                Some(cidr) => (cidr.addr, Some(cidr.prefix_len)),
                None => (bind_addr.ip(), None),
            };
            match local_ip {
                IpAddr::V4(v4) => {
                    let prefix = prefix_opt.unwrap_or(24);
                    builder = builder.ipv4(v4, prefix, None);
                }
                IpAddr::V6(v6) => {
                    let prefix = prefix_opt.unwrap_or(64);
                    builder = builder.ipv6(v6, prefix);
                }
            }
            let dev = builder.build_async().map_err(AdtpError::Io)?;
            let port = if bind_addr.port() == 0 { 45_000 } else { bind_addr.port() };
            let stack_addr = SocketAddr::new(local_ip, port);
            Ok(Self {
                reported_addr: stack_addr,
                stack_addr,
                mtu: 1460,
                peers: Mutex::new(HashMap::new()),
                ready_rx: Mutex::new(VecDeque::with_capacity(64)),
                rx_scratch: tokio::sync::Mutex::new(vec![0u8; 65_536]),
                dev,
            })
        }
        #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
        {
            let _ = (bind_addr, is_server, opts);
            Err(AdtpError::Unsupported(
                "tun-rs carrier is not enabled on this target; use VpnService fd or UDP backend".into(),
            ))
        }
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

    fn send_inner<'a>(&'a self, dst: SocketAddr, packet: &'a [u8]) -> CarrierFuture<'a, ()> {
        Box::pin(async move {
            #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
            {
                if packet.is_empty() || packet.len() > u16::MAX as usize {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "invalid adtp-ftcp-tun inner packet length",
                    ));
                }
                let mss = self.mtu.saturating_sub(if dst.is_ipv6() { 60 } else { 40 });
                let pkt_to_send: Option<Vec<u8>> = {
                    let mut peers = self.peers.lock().unwrap();
                    let entry = peers.entry(dst).or_insert_with(TunPeerEntry::new_client);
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
                            Some(encode_faketcp_ip_packet(
                                self.stack_addr,
                                dst,
                                isn,
                                0,
                                true,
                                false,
                                false,
                                false,
                                65535,
                                mss,
                                DEFAULT_WSCALE_SHIFT,
                                &[],
                            )?)
                        }
                        FakeTcpPhase::SynSent => {
                            if entry.pending_tx.len() >= MAX_PENDING_HANDSHAKE_PKTS {
                                entry.pending_tx.pop_front();
                            }
                            entry.pending_tx.push_back(Bytes::copy_from_slice(packet));
                            let should_retx = entry
                                .state
                                .last_syn_sent
                                .is_none_or(|t| now.saturating_duration_since(t) >= SYN_RETRANSMIT_INTERVAL);
                            if should_retx {
                                entry.state.last_syn_sent = Some(now);
                                Some(encode_faketcp_ip_packet(
                                    self.stack_addr,
                                    dst,
                                    entry.state.syn_isn,
                                    0,
                                    true,
                                    false,
                                    false,
                                    false,
                                    65535,
                                    mss,
                                    DEFAULT_WSCALE_SHIFT,
                                    &[],
                                )?)
                            } else {
                                None
                            }
                        }
                        FakeTcpPhase::SynReceived | FakeTcpPhase::Established => {
                            entry.state.phase = FakeTcpPhase::Established;
                            entry.unacked_rx_bytes = 0;
                            let framed = frame_length_prefixed(packet);
                            let seq = entry.state.advance_local_seq(framed.len());
                            let ack = entry.state.peer_max_seq_end;
                            Some(encode_faketcp_ip_packet(
                                self.stack_addr,
                                dst,
                                seq,
                                ack,
                                false,
                                true,
                                true,
                                false,
                                65535,
                                mss,
                                DEFAULT_WSCALE_SHIFT,
                                &framed,
                            )?)
                        }
                    }
                };
                if let Some(ip_pkt) = pkt_to_send {
                    self.dev.send(&ip_pkt).await?;
                }
                Ok(())
            }
            #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
            {
                let _ = (dst, packet);
                Err(io::Error::new(
                    io::ErrorKind::Unsupported,
                    "tun backend unsupported",
                ))
            }
        })
    }

    fn recv_inner<'a>(&'a self, buf: &'a mut [u8]) -> CarrierFuture<'a, (usize, SocketAddr)> {
        Box::pin(async move {
            #[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
            {
                if let Some((pkt, src)) = self.ready_rx.lock().unwrap().pop_front() {
                    let n = pkt.len().min(buf.len());
                    buf[..n].copy_from_slice(&pkt[..n]);
                    return Ok((n, src));
                }

                let mut raw_guard = self.rx_scratch.lock().await;
                loop {
                    if let Some((pkt, src)) = self.ready_rx.lock().unwrap().pop_front() {
                        let n = pkt.len().min(buf.len());
                        buf[..n].copy_from_slice(&pkt[..n]);
                        return Ok((n, src));
                    }

                    let n = self.dev.recv(&mut raw_guard).await?;
                    let Some(dec) = decode_faketcp_ip_packet(&raw_guard[..n]) else {
                        continue;
                    };
                    if dec.dst != self.stack_addr {
                        continue;
                    }
                    if dec.rst {
                        // Ignore spoofed/middlebox RST per ADTP v1 §3.3.
                        continue;
                    }
                    let mss = self.mtu.saturating_sub(if dec.src.is_ipv6() { 60 } else { 40 });

                    if dec.syn && !dec.ack_flag {
                        // Server-side 3-way handshake response: SYN -> SYN+ACK.
                        let (s_isn, s_ack) = {
                            let mut peers = self.peers.lock().unwrap();
                            if !admit_faketcp_peer(
                                &mut peers,
                                &dec.src,
                                MAX_FAKETCP_PEERS,
                                Instant::now(),
                                |p| &p.state,
                            ) {
                                continue;
                            }
                            let expected_ack = dec.seq.wrapping_add(1);
                            if let Some(existing) = peers.get_mut(&dec.src)
                                && existing.state.phase == FakeTcpPhase::SynReceived
                                && existing.state.peer_max_seq_end == expected_ack
                            {
                                existing.state.last_activity = Instant::now();
                                (existing.state.syn_isn, existing.state.peer_max_seq_end)
                            } else {
                                let entry = TunPeerEntry::new_server_from_syn(dec.seq);
                                let pair = (entry.state.syn_isn, entry.state.peer_max_seq_end);
                                peers.insert(dec.src, entry);
                                pair
                            }
                        };
                        let syn_ack = encode_faketcp_ip_packet(
                            self.stack_addr,
                            dec.src,
                            s_isn,
                            s_ack,
                            true,
                            true,
                            false,
                            false,
                            65535,
                            mss,
                            DEFAULT_WSCALE_SHIFT,
                            &[],
                        )?;
                        let _ = self.dev.send(&syn_ack).await;
                        continue;
                    }

                    if dec.syn && dec.ack_flag {
                        // Client received SYN+ACK -> transition Established and flush queued ClientHello!
                        let mut to_flush: Vec<Vec<u8>> = Vec::new();
                        {
                            let mut peers = self.peers.lock().unwrap();
                            // Only a peer we sent a SYN to can answer with SYN+ACK; an
                            // unsolicited one must not create state.
                            let Some(entry) = peers.get_mut(&dec.src) else {
                                continue;
                            };
                            entry.state.observe_peer_segment(dec.seq, 1);
                            entry.state.phase = FakeTcpPhase::Established;
                            entry.unacked_rx_bytes = 0;
                            if entry.pending_tx.is_empty() {
                                if let Ok(ack_pkt) = encode_faketcp_ip_packet(
                                    self.stack_addr,
                                    dec.src,
                                    entry.state.local_seq,
                                    entry.state.peer_max_seq_end,
                                    false,
                                    true,
                                    false,
                                    false,
                                    65535,
                                    mss,
                                    DEFAULT_WSCALE_SHIFT,
                                    &[],
                                ) {
                                    to_flush.push(ack_pkt);
                                }
                            } else {
                                while let Some(queued) = entry.pending_tx.pop_front() {
                                    let framed = frame_length_prefixed(&queued);
                                    let c_seq = entry.state.advance_local_seq(framed.len());
                                    let c_ack = entry.state.peer_max_seq_end;
                                    if let Ok(data_pkt) = encode_faketcp_ip_packet(
                                        self.stack_addr,
                                        dec.src,
                                        c_seq,
                                        c_ack,
                                        false,
                                        true,
                                        true,
                                        false,
                                        65535,
                                        mss,
                                        DEFAULT_WSCALE_SHIFT,
                                        &framed,
                                    ) {
                                        to_flush.push(data_pkt);
                                    }
                                }
                            }
                        }
                        for pkt in to_flush {
                            let _ = self.dev.send(&pkt).await;
                        }
                        continue;
                    }

                    if dec.payload.is_empty() {
                        continue;
                    }

                    let bare_ack = {
                        let mut peers = self.peers.lock().unwrap();
                        // Mid-stream pickup (no SYN seen, e.g. after a NAT rebind) is kept,
                        // but is subject to the same hard cap as SYN-created entries.
                        if !admit_faketcp_peer(
                            &mut peers,
                            &dec.src,
                            MAX_FAKETCP_PEERS,
                            Instant::now(),
                            |p| &p.state,
                        ) {
                            continue;
                        }
                        let entry = peers
                            .entry(dec.src)
                            .or_insert_with(|| TunPeerEntry::new_server_from_syn(dec.seq));
                        entry.state.observe_peer_segment(dec.seq, dec.payload.len());
                        entry.state.phase = FakeTcpPhase::Established;
                        entry.unacked_rx_bytes =
                            entry.unacked_rx_bytes.saturating_add(dec.payload.len());
                        if entry.unacked_rx_bytes >= BARE_ACK_THRESHOLD_BYTES {
                            entry.unacked_rx_bytes = 0;
                            encode_faketcp_ip_packet(
                                self.stack_addr,
                                dec.src,
                                entry.state.local_seq,
                                entry.state.peer_max_seq_end,
                                false,
                                true,
                                false,
                                false,
                                65535,
                                mss,
                                DEFAULT_WSCALE_SHIFT,
                                &[],
                            )
                            .ok()
                        } else {
                            None
                        }
                    };
                    if let Some(ack_pkt) = bare_ack {
                        let _ = self.dev.send(&ack_pkt).await;
                    }

                    let first = {
                        let mut q = self.ready_rx.lock().unwrap();
                        unpack_length_framed_packets(dec.payload, dec.src, &mut q);
                        q.pop_front()
                    };
                    if let Some((pkt, pkt_src)) = first {
                        let copy_len = pkt.len().min(buf.len());
                        buf[..copy_len].copy_from_slice(&pkt[..copy_len]);
                        return Ok((copy_len, pkt_src));
                    }
                }
            }
            #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
            {
                let _ = buf;
                Err(io::Error::new(
                    io::ErrorKind::Unsupported,
                    "tun backend unsupported",
                ))
            }
        })
    }
}

#[allow(dead_code)]
fn _unused_ip_headers(_: IpHeaders) {}

#[cfg(test)]
mod tests {
    use super::*;

    fn peer_addr(i: u32) -> SocketAddr {
        SocketAddr::new(IpAddr::V4(Ipv4Addr::from(0x0A00_0000 + i)), 40_000)
    }

    #[test]
    fn faketcp_peer_table_never_exceeds_hard_cap() {
        let now = Instant::now();
        let mut peers: HashMap<SocketAddr, TunPeerEntry> = HashMap::new();
        // A SYN flood from fresh sources: every entry is recent, so idle pruning frees none.
        for i in 0..5000u32 {
            let src = peer_addr(i);
            if admit_faketcp_peer(&mut peers, &src, MAX_FAKETCP_PEERS, now, |p| &p.state) {
                peers.insert(src, TunPeerEntry::new_server_from_syn(i));
            }
            assert!(peers.len() <= MAX_FAKETCP_PEERS, "table grew to {}", peers.len());
        }
        assert_eq!(peers.len(), MAX_FAKETCP_PEERS);
        // Half-open entries were recycled, so the newest peer still got in.
        assert!(peers.contains_key(&peer_addr(4999)));
    }

    #[test]
    fn faketcp_peer_table_full_of_live_established_peers_refuses_new_entries() {
        let now = Instant::now();
        let mut peers: HashMap<SocketAddr, TunPeerEntry> = HashMap::new();
        for i in 0..8u32 {
            let mut e = TunPeerEntry::new_server_from_syn(i);
            e.state.phase = FakeTcpPhase::Established;
            peers.insert(peer_addr(i), e);
        }
        assert!(!admit_faketcp_peer(&mut peers, &peer_addr(100), 8, now, |p| &p.state));
        assert_eq!(peers.len(), 8);
        // Known peers are always admitted.
        assert!(admit_faketcp_peer(&mut peers, &peer_addr(3), 8, now, |p| &p.state));
        // Once established peers idle out, room is made again.
        let later = now + Duration::from_secs(601);
        assert!(admit_faketcp_peer(&mut peers, &peer_addr(100), 8, later, |p| &p.state));
        assert!(peers.is_empty());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn global_sysctl_guard_restores_original_and_reports_failures() {
        let dir = std::env::temp_dir().join(format!("calibox-sysctl-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("ip_forward");
        let path_str = path.to_str().unwrap();
        std::fs::write(&path, "0\n").unwrap();

        let mut a = GlobalSysctlGuard::default();
        let mut b = GlobalSysctlGuard::default();
        assert!(a.set(path_str, "1\n"));
        assert!(b.set(path_str, "1\n"));
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "1\n");
        drop(a);
        // Still needed by `b`.
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "1\n");
        drop(b);
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "0\n");

        // A value that was already as wanted is not ours to restore.
        std::fs::write(&path, "1\n").unwrap();
        let mut c = GlobalSysctlGuard::default();
        assert!(c.set(path_str, "1\n"));
        drop(c);
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "1\n");

        // A value changed by someone else in the meantime is left alone.
        std::fs::write(&path, "0\n").unwrap();
        let mut d = GlobalSysctlGuard::default();
        assert!(d.set(path_str, "1\n"));
        std::fs::write(&path, "2\n").unwrap();
        drop(d);
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "2\n");

        // Failures are reported instead of being swallowed.
        let missing = dir.join("no-such-dir").join("knob");
        let mut e = GlobalSysctlGuard::default();
        assert!(!e.set(missing.to_str().unwrap(), "1\n"));
        assert!(!write_sysctl_checked(missing.to_str().unwrap(), "1\n"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn faketcp_v4_and_v6_data_headers_are_20b_without_timestamp() {
        let s4: SocketAddr = "10.0.0.1:12345".parse().unwrap();
        let d4: SocketAddr = "10.0.0.2:443".parse().unwrap();
        let payload = b"adtp-inner-packet";

        let syn4 = encode_faketcp_ip_packet(
            s4, d4, 1000, 0, true, false, false, false, 65535, 1460, 9, &[],
        )
        .unwrap();
        let dec_syn = decode_faketcp_ip_packet(&syn4).unwrap();
        assert!(dec_syn.syn && !dec_syn.ack_flag);
        assert_eq!(dec_syn.header_len, 32);

        let data4 = encode_faketcp_ip_packet(
            s4, d4, 1001, 5001, false, true, true, false, 65535, 1460, 9, payload,
        )
        .unwrap();
        let dec_data = decode_faketcp_ip_packet(&data4).unwrap();
        assert_eq!(dec_data.header_len, 20);
        assert_eq!(dec_data.payload, payload);
        assert_eq!(dec_data.seq, 1001);
        assert_eq!(dec_data.ack, 5001);

        let s6: SocketAddr = "[fd00::1]:12345".parse().unwrap();
        let d6: SocketAddr = "[fd00::2]:443".parse().unwrap();
        let data6 = encode_faketcp_ip_packet(
            s6, d6, 2000, 9000, false, true, true, false, 65535, 1440, 9, payload,
        )
        .unwrap();
        let dec6 = decode_faketcp_ip_packet(&data6).unwrap();
        assert_eq!(dec6.header_len, 20);
        assert_eq!(dec6.payload, payload);
    }

    #[test]
    fn faketcp_seq_ack_monotonic_wraparound_and_high_isn() {
        let mut st = FakeTcpPeerState::new_client();
        st.observe_peer_segment(0xFFFF_FFF0, 1);
        assert_eq!(st.peer_max_seq_end, 0xFFFF_FFF1);

        st.observe_peer_segment(0xFFFF_FFD0, 10);
        assert_eq!(st.peer_max_seq_end, 0xFFFF_FFF1);

        st.observe_peer_segment(u32::MAX - 2, 10);
        assert_eq!(st.peer_max_seq_end, 7);
    }

    #[test]
    fn faketcp_syn_retransmit_and_server_syn_ack_seq() {
        let t0 = Instant::now();
        let mut client = FakeTcpPeerState::new_client();
        let init_isn = client.local_seq;

        let (seq1, _, syn1) = client.prepare_client_tx(100, t0);
        assert_eq!(client.phase, FakeTcpPhase::SynSent);
        assert_eq!(syn1, Some(init_isn));
        assert_eq!(seq1, init_isn.wrapping_add(1));

        let (_, _, syn2) = client.prepare_client_tx(100, t0 + Duration::from_millis(50));
        assert_eq!(syn2, None);

        let (_, _, syn3) = client.prepare_client_tx(100, t0 + Duration::from_millis(250));
        assert_eq!(syn3, Some(init_isn));

        let server = FakeTcpPeerState::new_server_from_syn(init_isn);
        assert_eq!(server.local_seq, server.syn_isn.wrapping_add(1));
        assert_eq!(server.peer_max_seq_end, init_isn.wrapping_add(1));
    }

    #[test]
    fn faketcp_gro_coalesced_frames_unpack_cleanly() {
        let src: SocketAddr = "198.51.100.10:54444".parse().unwrap();
        let mut coalesced = Vec::new();
        coalesced.extend_from_slice(&frame_length_prefixed(b"pkt-one-odd"));
        coalesced.extend_from_slice(&frame_length_prefixed(b"pkt-two-1234"));
        coalesced.extend_from_slice(&frame_length_prefixed(b"pkt-three"));
        let mut q = VecDeque::new();
        unpack_length_framed_packets(&coalesced, src, &mut q);
        assert_eq!(q.len(), 3);
        assert_eq!(&q[0].0[..], b"pkt-one-odd");
        assert_eq!(&q[1].0[..], b"pkt-two-1234");
        assert_eq!(&q[2].0[..], b"pkt-three");
    }
}
