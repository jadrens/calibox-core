//! Native internal `mimic` eBPF Fake-TCP [`Device`].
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
//!   `[8B udphdr + 12B mimic_hdr]` -> `20B tcphdr` in place with
//!   zero `bpf_skb_adjust_room` and exact RFC 793 / RFC 8200 TCP checksums.

use std::collections::VecDeque;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::path::PathBuf;

use socket2::{Domain, Protocol, Socket, Type};
use tokio::net::UdpSocket;

use crate::config::{CarrierOptions, EbpfObject};
use crate::error::{AdtpError, Result};

use super::CarrierFuture;
use super::ftcp::device::{Device, Inbound, Outbound};
use super::ftcp::envelope::{Envelopes, parse_datagram};

const MIMIC_BPF_ELF: &[u8] = include_bytes!("../../bpf/adtp_mimic.o");

const SOCKET_BUF_BYTES: usize = 4 * 1024 * 1024;

// Linux UAPI BPF constants (architecture-neutral except SYS_bpf number from libc).
const BPF_PROG_LOAD: libc::c_long = 5;
const BPF_LINK_CREATE: libc::c_long = 28;
const BPF_PROG_TYPE_SCHED_CLS: u32 = 3;
const BPF_PROG_TYPE_XDP: u32 = 6;
const BPF_XDP: u32 = 37;
const BPF_TCX_INGRESS: u32 = 46;
const BPF_TCX_EGRESS: u32 = 47;

// Socket options for disabling UDP TX/RX checksum offload (`CHECKSUM_PARTIAL`).
const UDP_NO_CHECK6_TX: libc::c_int = 101;
const UDP_NO_CHECK6_RX: libc::c_int = 102;

enum BpfAttachment {
    /// Linux 6.6+ `OwnedFd` BPF links (TCX egress + TCX ingress + optional pre-GRO XDP).
    /// Kernel automatically detaches on FD close / process exit (`SIGKILL`-proof).
    TcxLinks { _fds: Vec<OwnedFd>, has_xdp: bool },
    /// Legacy Linux 5.10..6.5 `tc filter` fallback.
    LegacyTc { iface: String, prio: u32 },
}

impl Drop for BpfAttachment {
    fn drop(&mut self) {
        if let Self::LegacyTc { iface, prio } = self {
            let prio_s = prio.to_string();
            let _ = std::process::Command::new("tc")
                .args(["filter", "del", "dev", iface, "egress", "prio", &prio_s])
                .output();
            let _ = std::process::Command::new("tc")
                .args(["filter", "del", "dev", iface, "ingress", "prio", &prio_s])
                .output();
        }
    }
}

struct TempObjFile {
    path: PathBuf,
}

impl TempObjFile {
    fn create(patched_elf: &[u8], local_port: u16) -> Result<Self> {
        use rand::RngCore as _;
        use std::io::Write as _;
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};

        let base_dir = std::env::temp_dir();
        for _ in 0..16 {
            let mut rnd = [0u8; 16];
            rand::rngs::OsRng.fill_bytes(&mut rnd);
            let mut hex = String::with_capacity(32);
            for b in rnd {
                use std::fmt::Write as _;
                let _ = write!(hex, "{b:02x}");
            }
            let path = base_dir.join(format!("calibox_adtp_mimic_{local_port}_{hex}.o"));
            match std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .custom_flags(libc::O_NOFOLLOW)
                .open(&path)
            {
                Ok(mut file) => {
                    let guard = Self { path };
                    file.set_permissions(std::fs::Permissions::from_mode(0o600))
                        .map_err(AdtpError::Io)?;
                    file.write_all(patched_elf).map_err(AdtpError::Io)?;
                    file.flush().map_err(AdtpError::Io)?;
                    return Ok(guard);
                }
                Err(err) if err.kind() == io::ErrorKind::AlreadyExists => continue,
                Err(err) => return Err(AdtpError::Io(err)),
            }
        }
        Err(AdtpError::Io(io::Error::new(
            io::ErrorKind::AlreadyExists,
            "failed to allocate unique temporary eBPF object file",
        )))
    }
}

impl Drop for TempObjFile {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
    }
}

/// Native in-kernel eBPF Mimic Fake-TCP [`Device`].
pub struct MimicDevice {
    envelopes: Envelopes,
    iface: String,
    mtu: u16,
    attachment: BpfAttachment,
}

impl MimicDevice {
    pub fn open(
        bind_addr: SocketAddr,
        peer_hint: Option<SocketAddr>,
        opts: &CarrierOptions,
    ) -> Result<Self> {
        let domain = if bind_addr.is_ipv6() {
            Domain::IPV6
        } else {
            Domain::IPV4
        };
        let sock = Socket::new(domain, Type::DGRAM, Some(Protocol::UDP)).map_err(AdtpError::Io)?;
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
        let socket = UdpSocket::from_std(sock.into()).map_err(AdtpError::Io)?;
        let envelopes = Envelopes::new(socket).map_err(AdtpError::Io)?;
        let local_addr = envelopes.local_addr();

        let attachment = attach_mimic_bpf(&iface, local_addr.port(), &opts.ebpf_object)?;

        tracing::debug!(
            iface = %iface,
            iface_mtu,
            local_addr = %local_addr,
            "opened native mimic eBPF Fake-TCP device"
        );
        Ok(Self {
            envelopes,
            iface,
            mtu: iface_mtu,
            attachment,
        })
    }

    pub fn interface_name(&self) -> &str {
        &self.iface
    }

    pub fn is_tcx_attached(&self) -> bool {
        matches!(self.attachment, BpfAttachment::TcxLinks { .. })
    }

    pub fn is_xdp_attached(&self) -> bool {
        matches!(
            self.attachment,
            BpfAttachment::TcxLinks { has_xdp: true, .. }
        )
    }
}

impl Device for MimicDevice {
    fn local_addr(&self) -> SocketAddr {
        self.envelopes.local_addr()
    }

    fn mtu(&self, _v6: bool) -> u16 {
        self.mtu
    }

    /// The kernel fills it in.
    fn source_to(&self, _dst: SocketAddr) -> io::Result<IpAddr> {
        Ok(self.envelopes.local_addr().ip())
    }

    fn try_send(&self, segments: &[Outbound<'_>]) -> io::Result<usize> {
        self.envelopes.try_send(segments)
    }

    fn writable(&self, _dst: SocketAddr) -> CarrierFuture<'_, ()> {
        Box::pin(self.envelopes.writable())
    }

    fn recv<'a>(&'a self, queue: &'a mut VecDeque<Inbound>) -> CarrierFuture<'a, ()> {
        Box::pin(self.envelopes.recv(queue))
    }

    fn try_send_plain(&self, dst: SocketAddr, packet: &[u8]) -> io::Result<()> {
        self.envelopes.try_send_plain(dst, packet)
    }
}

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
    Err(AdtpError::Unsupported(
        "unable to auto-detect the egress network interface; set transport.config.driver-iface"
            .into(),
    ))
}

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

fn count_port_patch_sites(buf: &[u8]) -> usize {
    let mut hits = 0usize;
    let mut i = 0usize;
    while i + 16 <= buf.len() {
        if buf[i + 6..i + 8] == [0xfe, 0xca] && &buf[i + 12..i + 16] == b"MIM2" {
            hits += 1;
        }
        i += 2;
    }
    hits
}

fn patch_port_in_bytes(buf: &mut [u8], port_host: u16, expected_sites: usize) -> Result<()> {
    let port_be_u16 = port_host.to_be();
    let patch_le = port_be_u16.to_le_bytes();
    let mut hits = 0usize;
    let mut i = 0usize;
    while i + 16 <= buf.len() {
        if buf[i + 6..i + 8] == [0xfe, 0xca] && &buf[i + 12..i + 16] == b"MIM2" {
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

/// The programs look for the IP header behind an Ethernet header. On a TUN, WireGuard or PPP
/// interface there is none, and they would leave every packet as it is.
fn has_ethernet_header(iface: &str) -> io::Result<bool> {
    let socket = socket2::Socket::new(socket2::Domain::IPV4, socket2::Type::DGRAM, None)?;
    // SAFETY: ifreq is plain data, for which zeros are valid.
    let mut req: libc::ifreq = unsafe { std::mem::zeroed() };
    for (to, from) in req.ifr_name[..libc::IFNAMSIZ - 1]
        .iter_mut()
        .zip(iface.bytes())
    {
        *to = from as libc::c_char;
    }
    // SAFETY: the kernel fills the request, which outlives the call.
    let kind = unsafe {
        if libc::ioctl(socket.as_raw_fd(), libc::SIOCGIFHWADDR as _, &mut req) < 0 {
            return Err(io::Error::last_os_error());
        }
        req.ifr_ifru.ifru_hwaddr.sa_family
    };
    Ok(matches!(kind, libc::ARPHRD_ETHER | libc::ARPHRD_LOOPBACK))
}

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
    if !has_ethernet_header(iface)? {
        return Err(AdtpError::Unsupported(format!(
            "ftcp-mode driver needs an interface with Ethernet headers, which {iface} does not have"
        )));
    }

    let custom_elf_storage: Option<Vec<u8>> = match ebpf_object {
        EbpfObject::BuiltIn => None,
        EbpfObject::Path(path) => Some(std::fs::read(path).map_err(|e| {
            AdtpError::InvalidConfig(format!(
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

    let tcx_attempt = (|| -> io::Result<(Vec<OwnedFd>, bool)> {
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
        let mut has_xdp = false;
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
                has_xdp = true;
            }
        }
        Ok((fds, has_xdp))
    })();

    match tcx_attempt {
        Ok((fds, has_xdp)) => Ok(BpfAttachment::TcxLinks { _fds: fds, has_xdp }),
        Err(tcx_err) => {
            // Fallback for pre-6.6 kernels: load `sch_ingress` and attach via `tc filter replace`.
            let _ = std::process::Command::new("modprobe")
                .args(["sch_ingress"])
                .output();
            let mut patched_elf = elf_bytes.to_vec();
            let expected_sites = count_port_patch_sites(&patched_elf).max(2);
            patch_port_in_bytes(&mut patched_elf, local_port, expected_sites)?;
            let temp_obj = TempObjFile::create(&patched_elf, local_port)?;
            let temp_obj_arg = temp_obj.path.to_string_lossy().into_owned();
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
                    &temp_obj_arg,
                    "sec",
                    "tc/egress",
                ])
                .output()
                .map_err(AdtpError::Io)?;
            if !eg.status.success() {
                return Err(AdtpError::Unsupported(format!(
                    "mimic BPF attach failed on {iface} (TCX err: {tcx_err}; tc egress err: {})",
                    String::from_utf8_lossy(&eg.stderr).trim()
                )));
            }
            let ing = match std::process::Command::new("tc")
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
                    &temp_obj_arg,
                    "sec",
                    "tc/ingress",
                ])
                .output()
            {
                Ok(out) => out,
                Err(err) => {
                    let _ = std::process::Command::new("tc")
                        .args(["filter", "del", "dev", iface, "egress", "prio", &prio_s])
                        .output();
                    return Err(AdtpError::Io(err));
                }
            };
            if !ing.status.success() {
                let _ = std::process::Command::new("tc")
                    .args(["filter", "del", "dev", iface, "egress", "prio", &prio_s])
                    .output();
                return Err(AdtpError::Unsupported(format!(
                    "mimic tc ingress BPF attach failed on {iface}: {}",
                    String::from_utf8_lossy(&ing.stderr).trim()
                )));
            }
            Ok(BpfAttachment::LegacyTc {
                iface: iface.to_owned(),
                prio,
            })
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::time::Duration;

    use super::super::PacketCarrier;
    use super::super::ftcp::{
        Tfo,
        carrier::FtcpCarrier,
        envelope::{TO_CONVERT, datagram},
        segment::{ACK, Header, PSH, SYN},
    };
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

    /// A server without the programs, so that the test sees the datagrams themselves.
    fn test_server(socket: UdpSocket) -> FtcpCarrier {
        let device = MimicDevice {
            envelopes: Envelopes::new(socket).unwrap(),
            iface: "lo".into(),
            mtu: 1500,
            attachment: BpfAttachment::TcxLinks {
                _fds: Vec::new(),
                has_xdp: false,
            },
        };
        let mut opts = CarrierOptions::default();
        opts.allow_udp_fallback = true;
        FtcpCarrier::new(Arc::new(device), true, &opts)
    }

    /// A segment as the ingress program hands it over.
    fn received(flags: u8, seq: u32, inner: &[u8]) -> Vec<u8> {
        let any: SocketAddr = "127.0.0.1:1".parse().unwrap();
        let header = Header {
            src: any,
            dst: any,
            seq,
            ack: 0,
            flags,
            ip_id: 0,
            flow_label: 0,
            mss: 1460,
            tfo: Tfo::None,
            sack: Default::default(),
        };
        // Apart from this mark both directions have the same layout.
        let mut data = datagram(&Outbound::packet(header, inner));
        data[2] &= !TO_CONVERT;
        data
    }

    #[tokio::test]
    async fn forged_non_mm_packet_cannot_hijack_established_mimic_peer() {
        let server_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let server_addr = server_sock.local_addr().unwrap();
        let carrier = test_server(server_sock);

        let client_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let client_addr = client_sock.local_addr().unwrap();

        // 1) Client establishes a valid Mimic Fake-TCP session via SYN + DATA.
        //    (eBPF ingress writes TCP header data-offset in bytes at offset 2: 32B for SYN, 20B for DATA.)
        let syn = received(SYN, 100, b"");
        client_sock.send_to(&syn, server_addr).await.unwrap();
        let data = received(PSH | ACK, 101, b"mimic-hello");
        client_sock.send_to(&data, server_addr).await.unwrap();

        let mut buf = [0u8; 256];
        let (n, src) = tokio::time::timeout(Duration::from_secs(2), carrier.recv_inner(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(src, client_addr);
        assert_eq!(&buf[..n], b"mimic-hello");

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
        let data2 = received(PSH | ACK, 114, b"mimic-second");
        client_sock.send_to(&data2, server_addr).await.unwrap();

        let (n2, src2) = tokio::time::timeout(Duration::from_secs(2), carrier.recv_inner(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(src2, client_addr);
        assert_eq!(&buf[..n2], b"mimic-second");

        // Even calling confirm_authenticated_peer for an active Mimic peer is a no-op.
        carrier.confirm_authenticated_peer(client_addr);

        // 3) Replies to client_addr still use Mimic framing ("MM"), NOT raw UDP.
        carrier.send_inner(client_addr, b"reply").await.unwrap();
        let (rn, _) = client_sock.recv_from(&mut tmp).await.unwrap();
        assert!(rn >= 12 && &tmp[..3] == b"MM\x94");
    }

    #[tokio::test]
    async fn plain_peers_get_plain_answers_until_they_send_segments() {
        let server_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let server_addr = server_sock.local_addr().unwrap();
        let carrier = test_server(server_sock);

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

        // Answers come the way the peer asked, before and after it has authenticated.
        for reply in [&b"first"[..], b"second"] {
            carrier.send_inner(raw_addr, reply).await.unwrap();
            let (n, _) = raw_client.recv_from(&mut buf).await.unwrap();
            assert_eq!(&buf[..n], reply);
            carrier.confirm_authenticated_peer(raw_addr);
        }

        // Valid Mimic SYN from raw_addr transitions it back to Mimic and clears fallback tables.
        let syn = received(SYN, 500, b"");
        raw_client.send_to(&syn, server_addr).await.unwrap();
        let data = received(PSH | ACK, 501, b"upgraded");
        raw_client.send_to(&data, server_addr).await.unwrap();
        let (n2, src2) = tokio::time::timeout(Duration::from_secs(2), carrier.recv_inner(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(src2, raw_addr);
        assert_eq!(&buf[..n2], b"upgraded");
        raw_client.recv_from(&mut buf).await.unwrap(); // SYN-ACK
        carrier.send_inner(raw_addr, b"reply").await.unwrap();
        raw_client.recv_from(&mut buf).await.unwrap();
        assert!(buf.starts_with(b"MM"));
    }
}

#[cfg(test)]
#[test]
fn mimic_temp_object_uses_exclusive_private_file_and_cleans_up_on_drop() {
    use std::os::unix::fs::PermissionsExt;

    let sample = b"\x7fELF-sample";
    let first_path;
    let second_path;
    {
        let obj1 = TempObjFile::create(sample, 44321).unwrap();
        let obj2 = TempObjFile::create(sample, 44321).unwrap();
        first_path = obj1.path.clone();
        second_path = obj2.path.clone();
        assert_ne!(first_path, second_path);
        assert_eq!(std::fs::read(&first_path).unwrap(), sample);
        let mode = std::fs::symlink_metadata(&first_path)
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600);
    }
    assert!(!first_path.exists());
    assert!(!second_path.exists());

    // Early error return after creation must also remove the temporary file.
    let mut err_path = PathBuf::new();
    let res: Result<()> = (|| {
        let obj = TempObjFile::create(sample, 44322)?;
        err_path = obj.path.clone();
        assert!(err_path.is_file());
        Err(AdtpError::Unsupported("simulated tc failure".into()))
    })();
    assert!(res.is_err());
    assert!(!err_path.exists());
}

#[doc(hidden)]
pub(crate) fn fuzz_entry(data: &[u8]) {
    let _ = parse_datagram(data, 12345, 443);
    if let Ok(sec) = extract_elf_section(data, "tc/egress") {
        let _ = count_port_patch_sites(sec);
    }
    let _ = extract_elf_section(data, "tc/ingress");
}
