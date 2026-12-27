// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

//! Linux FakeTCP client and server over `SOCK_RAW`/`IPPROTO_TCP` with kernel TCP listener
//! takeover (`TCP_SAVE_SYN`, `SO_ATTACH_FILTER`, `TCP_REPAIR`) and zero host firewall rules,
//! matching `internal/faketcp/{raw_linux,listener_linux,track_linux,dial}.go`.

use std::collections::{HashMap, VecDeque};
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicI32, AtomicI64, AtomicU32, AtomicUsize, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use calibox_transport::net::{BindOptions, bind_interface, mark_with_bind, udp_socket_with_bind};
use parking_lot::Mutex as SyncMutex;
use rand::RngCore;
use rand::rngs::OsRng;
use tokio::io::unix::AsyncFd;
use tokio::net::TcpStream;
use tokio::sync::{Mutex as AsyncMutex, Notify};
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;

use super::conn::{Endpoint, KernelHandover};
use super::wire::{
    AGAIN_MOST, FLAG_ACK, FLAG_FIN, FLAG_RST, FLAG_SYN, HDR_MOST, IPV4_HDR_LEN, IPV6_HDR_LEN,
    LISTENER_TTL, MAX_PAYLOAD, SIX_TTL, Segment, build_packet, cut, mss_in, mss_to, parse_segment,
    server_mss,
};
use super::{DoubtHandler, GiveFn, canonical_addr, canonical_ip};
use crate::mtu::route_mtu;

const ROOM_TO_WAIT: libc::c_int = 8 << 20;
const RECV_BUF_LEN: usize = 65535;
const MAX_RUN: usize = 64;
const PORT_ATTEMPTS: usize = 16;
const SYN_RETRY_INTERVAL: Duration = Duration::from_millis(300);

const MAX_PEERS: usize = 4096;
const LISTEN_BACKLOG: libc::c_int = 4096;
const MOST_WAIT: usize = 64;
const MAX_AHEAD: u32 = 1 << 16;
const THE_WORD: u16 = 0x5a5a;

const PEER_TTL: Duration = Duration::from_secs(300);
const DOUBT_AFTER: Duration = Duration::from_millis(100);
const UNPROVED_FOR: Duration = Duration::from_secs(60);
const MAX_EARLY_SEGS: usize = 128;
const MAX_EARLY_PER_PEER: usize = 4;
const MAX_EARLY_PAYLOAD: usize = 16 * 1024;
const EARLY_TTL: Duration = Duration::from_secs(1);

const TCP_REPAIR_OPT: libc::c_int = 19;
const TCP_REPAIR_QUEUE_OPT: libc::c_int = 20;
const TCP_QUEUE_SEQ_OPT: libc::c_int = 21;
const TCP_SAVE_SYN_OPT: libc::c_int = 27;
const TCP_SAVED_SYN_OPT: libc::c_int = 28;
const TCP_REPAIR_WINDOW_OPT: libc::c_int = 29;
const TCP_RECV_QUEUE: libc::c_int = 1;
const TCP_SEND_QUEUE: libc::c_int = 2;
const TCP_CLOSE_STATE: u8 = 7;
const TCPI_OPT_WSCALE: u8 = 4;
const SIOCOUTQ_NSD: libc::c_ulong = 0x894B;

const PEER_THE_SYSTEMS: i32 = 0;
const PEER_STRANGERS: i32 = 1;
const PEER_GONE: i32 = 2;
const PEER_OWING: i32 = 3;
const PEER_OURS: i32 = 4;

#[repr(C)]
#[derive(Debug, Clone, Copy)]
struct SockFilter {
    code: u16,
    jt: u8,
    jf: u8,
    k: u32,
}

#[repr(C)]
struct SockFprog {
    len: u16,
    filter: *const SockFilter,
}

fn attach_bpf(fd: RawFd, prog: &[SockFilter]) -> io::Result<()> {
    let fprog = SockFprog {
        len: prog.len() as u16,
        filter: prog.as_ptr(),
    };
    let rc = unsafe {
        libc::setsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_ATTACH_FILTER,
            (&fprog as *const SockFprog).cast::<libc::c_void>(),
            std::mem::size_of::<SockFprog>() as libc::socklen_t,
        )
    };
    if rc < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

fn setsockopt_int(
    fd: RawFd,
    level: libc::c_int,
    opt: libc::c_int,
    val: libc::c_int,
) -> io::Result<()> {
    let rc = unsafe {
        libc::setsockopt(
            fd,
            level,
            opt,
            (&val as *const libc::c_int).cast::<libc::c_void>(),
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        )
    };
    if rc < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

fn getsockopt_int(fd: RawFd, level: libc::c_int, opt: libc::c_int) -> io::Result<libc::c_int> {
    let mut val: libc::c_int = 0;
    let mut len = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
    let rc = unsafe {
        libc::getsockopt(
            fd,
            level,
            opt,
            (&mut val as *mut libc::c_int).cast::<libc::c_void>(),
            &mut len,
        )
    };
    if rc < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(val)
    }
}

fn getsockopt_bytes(
    fd: RawFd,
    level: libc::c_int,
    opt: libc::c_int,
    max_len: usize,
) -> io::Result<Vec<u8>> {
    let mut buf = vec![0u8; max_len];
    let mut len = max_len as libc::socklen_t;
    let rc = unsafe {
        libc::getsockopt(
            fd,
            level,
            opt,
            buf.as_mut_ptr().cast::<libc::c_void>(),
            &mut len,
        )
    };
    if rc < 0 {
        return Err(io::Error::last_os_error());
    }
    buf.truncate((len as usize).min(max_len));
    Ok(buf)
}

fn to_raw_sockaddr(addr: SocketAddr) -> (libc::sockaddr_storage, libc::socklen_t) {
    let mut storage: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
    match addr {
        SocketAddr::V4(v4) => {
            let sin = unsafe { &mut *(&mut storage as *mut _ as *mut libc::sockaddr_in) };
            sin.sin_family = libc::AF_INET as libc::sa_family_t;
            sin.sin_port = v4.port().to_be();
            sin.sin_addr.s_addr = u32::from_ne_bytes(v4.ip().octets());
            (
                storage,
                std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t,
            )
        }
        SocketAddr::V6(v6) => {
            let sin6 = unsafe { &mut *(&mut storage as *mut _ as *mut libc::sockaddr_in6) };
            sin6.sin6_family = libc::AF_INET6 as libc::sa_family_t;
            sin6.sin6_port = v6.port().to_be();
            sin6.sin6_flowinfo = v6.flowinfo();
            sin6.sin6_addr.s6_addr = v6.ip().octets();
            sin6.sin6_scope_id = v6.scope_id();
            (
                storage,
                std::mem::size_of::<libc::sockaddr_in6>() as libc::socklen_t,
            )
        }
    }
}

fn decode_sockaddr(storage: &libc::sockaddr_storage) -> Option<SocketAddr> {
    match i32::from(storage.ss_family) {
        libc::AF_INET => {
            let sin = unsafe { &*(storage as *const _ as *const libc::sockaddr_in) };
            let ip = Ipv4Addr::from(sin.sin_addr.s_addr.to_ne_bytes());
            Some(SocketAddr::V4(SocketAddrV4::new(
                ip,
                u16::from_be(sin.sin_port),
            )))
        }
        libc::AF_INET6 => {
            let sin6 = unsafe { &*(storage as *const _ as *const libc::sockaddr_in6) };
            let ip = Ipv6Addr::from(sin6.sin6_addr.s6_addr);
            Some(canonical_addr(SocketAddr::V6(SocketAddrV6::new(
                ip,
                u16::from_be(sin6.sin6_port),
                sin6.sin6_flowinfo,
                sin6.sin6_scope_id,
            ))))
        }
        _ => None,
    }
}

fn coalesce_port_ranges(ports: &[u16]) -> Vec<(u16, u16)> {
    let mut sorted = ports.to_vec();
    sorted.sort_unstable();
    sorted.dedup();
    let mut ranges: Vec<(u16, u16)> = Vec::new();
    for p in sorted {
        if let Some(last) = ranges.last_mut()
            && p == last.1.saturating_add(1)
        {
            last.1 = p;
        } else {
            ranges.push((p, p));
        }
    }
    ranges
}

fn build_port_filter_prog(ports: &[u16], ipv6: bool) -> io::Result<Vec<SockFilter>> {
    const LD_B: u16 = 0x30;
    const AND_K: u16 = 0x54;
    const LSH_K: u16 = 0x64;
    const TAX: u16 = 0x07;
    const LDX_IMM: u16 = 0x01;
    const LDH_IND: u16 = 0x48;
    const JEQ_K: u16 = 0x15;
    const JGE_K: u16 = 0x35;
    const JGT_K: u16 = 0x25;
    const RET_K: u16 = 0x06;

    let ranges = coalesce_port_ranges(ports);
    let mut prog = Vec::with_capacity(6 + ranges.len() * 2 + 2);
    if ipv6 {
        prog.push(SockFilter {
            code: LDX_IMM,
            jt: 0,
            jf: 0,
            k: 0,
        });
    } else {
        prog.extend_from_slice(&[
            SockFilter {
                code: LD_B,
                jt: 0,
                jf: 0,
                k: 0,
            },
            SockFilter {
                code: AND_K,
                jt: 0,
                jf: 0,
                k: 0x0f,
            },
            SockFilter {
                code: LSH_K,
                jt: 0,
                jf: 0,
                k: 2,
            },
            SockFilter {
                code: TAX,
                jt: 0,
                jf: 0,
                k: 0,
            },
        ]);
    }
    prog.push(SockFilter {
        code: LDH_IND,
        jt: 0,
        jf: 0,
        k: 2,
    });

    let check_insns: usize = ranges
        .iter()
        .map(|(lo, hi)| if lo == hi { 1 } else { 2 })
        .sum();
    let drop_idx = prog.len() + check_insns;
    let accept_idx = drop_idx + 1;

    for &(lo, hi) in &ranges {
        let cur = prog.len();
        if lo == hi {
            let jt = u8::try_from(accept_idx - (cur + 1)).map_err(|_| {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "too many disjoint FakeTCP ports for classic BPF 8-bit jump offset",
                )
            })?;
            prog.push(SockFilter {
                code: JEQ_K,
                jt,
                jf: 0,
                k: u32::from(lo),
            });
        } else {
            let jf = u8::try_from(accept_idx - (cur + 2)).map_err(|_| {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "too many disjoint FakeTCP ports for classic BPF 8-bit jump offset",
                )
            })?;
            prog.push(SockFilter {
                code: JGE_K,
                jt: 0,
                jf: 1,
                k: u32::from(lo),
            });
            prog.push(SockFilter {
                code: JGT_K,
                jt: 0,
                jf,
                k: u32::from(hi),
            });
        }
    }

    debug_assert_eq!(prog.len(), drop_idx);
    prog.push(SockFilter {
        code: RET_K,
        jt: 0,
        jf: 0,
        k: 0,
    });
    prog.push(SockFilter {
        code: RET_K,
        jt: 0,
        jf: 0,
        k: 0xFFFF_FFFF,
    });
    Ok(prog)
}

/// Attaches a classic BPF filter passing only TCP packets whose destination port lies in `ports`.
fn attach_port_filter_set(fd: RawFd, ports: &[u16], ipv6: bool) -> io::Result<()> {
    let prog = build_port_filter_prog(ports, ipv6)?;
    attach_bpf(fd, &prog)
}

/// Reserves a local TCP port with a listening `SOCK_STREAM` socket blinded by `BPF_RET 0`
/// so the kernel never emits RSTs for incoming FakeTCP segments (`raw_linux.go:hold`).
fn hold_port(local_ip: IpAddr, port: u16, bind: &BindOptions) -> io::Result<OwnedFd> {
    let ipv6 = local_ip.is_ipv6();
    let family = if ipv6 { libc::AF_INET6 } else { libc::AF_INET };
    let raw_fd = unsafe { libc::socket(family, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0) };
    if raw_fd < 0 {
        return Err(io::Error::last_os_error());
    }
    let fd = unsafe { OwnedFd::from_raw_fd(raw_fd) };

    mark_with_bind(&fd, bind)?;
    if let Some(iface) = bind.interface.as_deref() {
        bind_interface(&fd, iface)?;
    }
    attach_bpf(
        fd.as_raw_fd(),
        &[SockFilter {
            code: 0x06,
            jt: 0,
            jf: 0,
            k: 0,
        }],
    )?;
    if ipv6 {
        setsockopt_int(fd.as_raw_fd(), libc::IPPROTO_IPV6, libc::IPV6_V6ONLY, 1)?;
    }
    let (sa, sa_len) = to_raw_sockaddr(SocketAddr::new(local_ip, port));
    if unsafe { libc::bind(fd.as_raw_fd(), &sa as *const _ as *const _, sa_len) } < 0 {
        return Err(io::Error::last_os_error());
    }
    if unsafe { libc::listen(fd.as_raw_fd(), 1) } < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(fd)
}

/// Best-effort tells Linux `nf_conntrack` to mark this flow `IP_CT_TCP_FLAG_BE_LIBERAL`
/// (`track_linux.go:loosen`) when conntrack is already loaded on the host.
fn loosen_conntrack(ep: &Endpoint, is_server: bool) {
    if !Path::new("/proc/sys/net/netfilter/nf_conntrack_tcp_be_liberal").exists() {
        return;
    }
    let fd = unsafe {
        libc::socket(
            libc::AF_NETLINK,
            libc::SOCK_RAW | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC,
            libc::NETLINK_NETFILTER,
        )
    };
    if fd < 0 {
        return;
    }
    let owned = unsafe { OwnedFd::from_raw_fd(fd) };
    let msg = build_loosening_netlink(ep, is_server);
    let mut nl_addr: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
    nl_addr.nl_family = libc::AF_NETLINK as libc::sa_family_t;
    unsafe {
        let _ = libc::sendto(
            owned.as_raw_fd(),
            msg.as_ptr().cast::<libc::c_void>(),
            msg.len(),
            libc::MSG_DONTWAIT,
            (&nl_addr as *const libc::sockaddr_nl).cast::<libc::sockaddr>(),
            std::mem::size_of::<libc::sockaddr_nl>() as libc::socklen_t,
        );
    }
}

fn build_loosening_netlink(ep: &Endpoint, is_server: bool) -> Vec<u8> {
    const NESTED: u16 = 1 << 15;
    const TUPLE_ORIG: u16 = 1 | NESTED;
    const TUPLE_IP: u16 = 1 | NESTED;
    const TUPLE_PROTO: u16 = 2 | NESTED;
    const PROTO_NUM: u16 = 1;
    const PROTO_SRC: u16 = 2;
    const PROTO_DST: u16 = 3;
    const PROTO_INFO: u16 = 4 | NESTED;
    const INFO_TCP: u16 = 1 | NESTED;
    const FLAGS_ORIG: u16 = 4;
    const FLAGS_REPLY: u16 = 5;
    const BE_LIBERAL: u8 = 0x08;

    fn attr(kind: u16, parts: &[&[u8]]) -> Vec<u8> {
        let body_len: usize = parts.iter().map(|p| p.len()).sum();
        let unpadded = 4 + body_len;
        let padded = (unpadded + 3) & !3;
        let mut out = Vec::with_capacity(padded);
        out.extend_from_slice(&(unpadded as u16).to_ne_bytes());
        out.extend_from_slice(&kind.to_ne_bytes());
        for p in parts {
            out.extend_from_slice(p);
        }
        out.resize(padded, 0);
        out
    }

    let (from_ip, to_ip, sport, dport) = if is_server {
        (
            ep.remote_ip(),
            ep.local_ip(),
            ep.remote_port(),
            ep.local_port(),
        )
    } else {
        (
            ep.local_ip(),
            ep.remote_ip(),
            ep.local_port(),
            ep.remote_port(),
        )
    };

    let (family, src_attr_kind, from_bytes, to_bytes): (u8, u16, Vec<u8>, Vec<u8>) =
        match (from_ip, to_ip) {
            (IpAddr::V4(a), IpAddr::V4(b)) => (
                libc::AF_INET as u8,
                1,
                a.octets().to_vec(),
                b.octets().to_vec(),
            ),
            (IpAddr::V6(a), IpAddr::V6(b)) => (
                libc::AF_INET6 as u8,
                3,
                a.octets().to_vec(),
                b.octets().to_vec(),
            ),
            _ => return Vec::new(),
        };

    let a_src = attr(src_attr_kind, &[&from_bytes]);
    let a_dst = attr(src_attr_kind + 1, &[&to_bytes]);
    let a_ip = attr(TUPLE_IP, &[&a_src, &a_dst]);

    let a_pnum = attr(PROTO_NUM, &[&[libc::IPPROTO_TCP as u8]]);
    let a_psrc = attr(PROTO_SRC, &[&sport.to_be_bytes()]);
    let a_pdst = attr(PROTO_DST, &[&dport.to_be_bytes()]);
    let a_proto = attr(TUPLE_PROTO, &[&a_pnum, &a_psrc, &a_pdst]);
    let a_tuple = attr(TUPLE_ORIG, &[&a_ip, &a_proto]);

    let liberal = [BE_LIBERAL, BE_LIBERAL];
    let a_forig = attr(FLAGS_ORIG, &[&liberal]);
    let a_frep = attr(FLAGS_REPLY, &[&liberal]);
    let a_tcp = attr(INFO_TCP, &[&a_forig, &a_frep]);
    let a_pinfo = attr(PROTO_INFO, &[&a_tcp]);

    let total_len = 16 + 4 + a_tuple.len() + a_pinfo.len();
    let mut msg = Vec::with_capacity(total_len);
    msg.extend_from_slice(&(total_len as u32).to_ne_bytes());
    let nl_type: u16 = (libc::NFNL_SUBSYS_CTNETLINK as u16) << 8; // IPCTNL_MSG_CT_NEW (update-only)
    msg.extend_from_slice(&nl_type.to_ne_bytes());
    let nl_flags: u16 = (libc::NLM_F_REQUEST | libc::NLM_F_ACK) as u16;
    msg.extend_from_slice(&nl_flags.to_ne_bytes());
    msg.extend_from_slice(&0u32.to_ne_bytes()); // seq
    msg.extend_from_slice(&0u32.to_ne_bytes()); // pid
    msg.extend_from_slice(&[family, libc::NFNETLINK_V0 as u8, 0, 0]);
    msg.extend_from_slice(&a_tuple);
    msg.extend_from_slice(&a_pinfo);
    msg
}

fn parse_ipv6_pktinfo_cmsg(msg: &libc::msghdr) -> Option<[u8; 16]> {
    if (msg.msg_flags & libc::MSG_CTRUNC) != 0 || msg.msg_control.is_null() {
        return None;
    }
    let ctrl_start = msg.msg_control.addr();
    let ctrl_len: usize = msg.msg_controllen as _;
    let ctrl_end = ctrl_start.checked_add(ctrl_len)?;
    unsafe {
        let min_cmsg_len =
            libc::CMSG_LEN(std::mem::size_of::<libc::in6_pktinfo>() as libc::c_uint) as usize;
        let mut hdr = libc::CMSG_FIRSTHDR(msg);
        while !hdr.is_null() {
            let hdr_addr = hdr.addr();
            let hdr_end = hdr_addr.checked_add(std::mem::size_of::<libc::cmsghdr>())?;
            if hdr_addr < ctrl_start || hdr_end > ctrl_end {
                return None;
            }
            if (*hdr).cmsg_level == libc::IPPROTO_IPV6 && (*hdr).cmsg_type == libc::IPV6_PKTINFO {
                let data_ptr = libc::CMSG_DATA(hdr);
                let data_end = data_ptr
                    .addr()
                    .checked_add(std::mem::size_of::<libc::in6_pktinfo>())?;
                let cmsg_len: usize = (*hdr).cmsg_len as _;
                if cmsg_len < min_cmsg_len || data_end > ctrl_end {
                    return None;
                }
                let info = std::ptr::read_unaligned(data_ptr.cast::<libc::in6_pktinfo>());
                return Some(info.ipi6_addr.s6_addr);
            }
            hdr = libc::CMSG_NXTHDR(msg, hdr);
        }
    }
    None
}

struct RawSock {
    fd: AsyncFd<OwnedFd>,
    ipv6: bool,
    ports: Vec<u16>,
}

impl RawSock {
    fn open(
        ports: &[u16],
        ipv6: bool,
        bind: Option<&BindOptions>,
        interface: Option<&str>,
    ) -> io::Result<Self> {
        let domain = if ipv6 { libc::AF_INET6 } else { libc::AF_INET };
        let raw_fd = unsafe {
            libc::socket(
                domain,
                libc::SOCK_RAW | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC,
                libc::IPPROTO_TCP,
            )
        };
        if raw_fd < 0 {
            return Err(io::Error::last_os_error());
        }
        let owned = unsafe { OwnedFd::from_raw_fd(raw_fd) };

        if let Some(b) = bind {
            mark_with_bind(&owned, b)?;
            if let Some(iface) = b.interface.as_deref() {
                bind_interface(&owned, iface)?;
            }
        } else if let Some(iface) = interface {
            bind_interface(&owned, iface)?;
        }

        if ipv6 {
            setsockopt_int(owned.as_raw_fd(), libc::IPPROTO_IPV6, libc::IPV6_HDRINCL, 1)?;
            setsockopt_int(
                owned.as_raw_fd(),
                libc::IPPROTO_IPV6,
                libc::IPV6_RECVPKTINFO,
                1,
            )?;
        } else {
            setsockopt_int(owned.as_raw_fd(), libc::IPPROTO_IP, libc::IP_HDRINCL, 1)?;
        }

        attach_port_filter_set(owned.as_raw_fd(), ports, ipv6)?;

        for (opt, force) in [
            (libc::SO_RCVBUF, libc::SO_RCVBUFFORCE),
            (libc::SO_SNDBUF, libc::SO_SNDBUFFORCE),
        ] {
            if setsockopt_int(owned.as_raw_fd(), libc::SOL_SOCKET, force, ROOM_TO_WAIT).is_err() {
                let _ = setsockopt_int(owned.as_raw_fd(), libc::SOL_SOCKET, opt, ROOM_TO_WAIT);
            }
        }

        let mut sorted = ports.to_vec();
        sorted.sort_unstable();
        sorted.dedup();

        Ok(Self {
            fd: unsafe { AsyncFd::register(owned) }?,
            ipv6,
            ports: sorted,
        })
    }

    fn has_port(&self, port: u16) -> bool {
        self.ports.binary_search(&port).is_ok()
    }

    fn try_read_one(&self, buf: &mut [u8]) -> io::Result<usize> {
        let raw_fd = self.fd.as_raw_fd();
        if !self.ipv6 {
            let n = unsafe {
                libc::recv(
                    raw_fd,
                    buf.as_mut_ptr().cast::<libc::c_void>(),
                    buf.len(),
                    libc::MSG_DONTWAIT,
                )
            };
            if n < 0 {
                return Err(io::Error::last_os_error());
            }
            return Ok(n as usize);
        }

        // On AF_INET6 SOCK_RAW, Linux strips the 40B IPv6 header on recv; reconstruct it
        // from msg_name (src IPv6) and IPV6_PKTINFO (dst IPv6) (`raw_linux.go:read6`).
        if buf.len() <= IPV6_HDR_LEN {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "IPv6 raw recv buffer too small",
            ));
        }
        let mut iov = libc::iovec {
            iov_base: buf[IPV6_HDR_LEN..].as_mut_ptr().cast::<libc::c_void>(),
            iov_len: buf.len() - IPV6_HDR_LEN,
        };
        let mut src_sin6: libc::sockaddr_in6 = unsafe { std::mem::zeroed() };
        let mut cmsg_space = [0u64; 12];
        let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
        msg.msg_name = (&mut src_sin6 as *mut libc::sockaddr_in6).cast::<libc::c_void>();
        msg.msg_namelen = std::mem::size_of::<libc::sockaddr_in6>() as libc::socklen_t;
        msg.msg_iov = &mut iov;
        msg.msg_iovlen = 1;
        msg.msg_control = cmsg_space.as_mut_ptr().cast::<libc::c_void>();
        msg.msg_controllen = std::mem::size_of_val(&cmsg_space) as _;

        let n = unsafe { libc::recvmsg(raw_fd, &mut msg, libc::MSG_DONTWAIT) };
        if n < 0 {
            return Err(io::Error::last_os_error());
        }
        let n = n as usize;
        if n > 0xFFFF {
            return Ok(0);
        }

        let Some(dst_oct) = parse_ipv6_pktinfo_cmsg(&msg) else {
            return Ok(0);
        };

        buf[0..4].copy_from_slice(&(6u32 << 28).to_be_bytes());
        buf[4..6].copy_from_slice(&(n as u16).to_be_bytes());
        buf[6] = libc::IPPROTO_TCP as u8;
        buf[7] = SIX_TTL;
        buf[8..24].copy_from_slice(&src_sin6.sin6_addr.s6_addr);
        buf[24..40].copy_from_slice(&dst_oct);
        Ok(IPV6_HDR_LEN + n)
    }

    async fn recv_packet(&self, buf: &mut [u8]) -> io::Result<usize> {
        loop {
            let mut guard = self.fd.readable().await?;
            match guard.try_io(|_| self.try_read_one(buf)) {
                Ok(Ok(n)) => {
                    if n >= IPV4_HDR_LEN
                        && let Ok(seg) = parse_segment(&buf[..n])
                        && self.has_port(seg.dst_port)
                    {
                        return Ok(n);
                    }
                }
                Ok(Err(err)) if err.raw_os_error() == Some(libc::EINTR) => {}
                Ok(Err(err)) => return Err(err),
                Err(_would_block) => continue,
            }
        }
    }

    fn send_packet(&self, dst_ip: IpAddr, pkt: &[u8]) -> io::Result<()> {
        // Note: port MUST be 0 on AF_INET6 SOCK_RAW or Linux returns EINVAL.
        let (sa, sa_len) = to_raw_sockaddr(SocketAddr::new(dst_ip, 0));
        let rc = unsafe {
            libc::sendto(
                self.fd.as_raw_fd(),
                pkt.as_ptr().cast::<libc::c_void>(),
                pkt.len(),
                libc::MSG_DONTWAIT,
                &sa as *const _ as *const libc::sockaddr,
                sa_len,
            )
        };
        if rc < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::WouldBlock {
                return Ok(());
            }
            return Err(err);
        }
        Ok(())
    }

    fn send_batch(&self, ep: &Endpoint, data: &[&[u8]], joined: bool) -> io::Result<()> {
        for &d in data {
            if d.len() > MAX_PAYLOAD {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "faketcp: datagram exceeds max payload",
                ));
            }
        }
        let (sa, sa_len) = to_raw_sockaddr(SocketAddr::new(ep.remote_ip(), 0));
        for chunk in data.chunks(MAX_RUN) {
            let mut hdrs = [[0u8; HDR_MOST]; MAX_RUN];
            let hlen = ep.seal_headers(&mut hdrs[..chunk.len()], chunk, joined);
            if hlen == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::NotConnected,
                    "faketcp: connection not established",
                ));
            }
            let mut iovs = [[libc::iovec {
                iov_base: std::ptr::null_mut(),
                iov_len: 0,
            }; 2]; MAX_RUN];
            let mut msgs: [libc::mmsghdr; MAX_RUN] = unsafe { std::mem::zeroed() };
            for (i, &d) in chunk.iter().enumerate() {
                iovs[i][0] = libc::iovec {
                    iov_base: hdrs[i].as_ptr() as *mut libc::c_void,
                    iov_len: hlen,
                };
                iovs[i][1] = libc::iovec {
                    iov_base: d.as_ptr() as *mut libc::c_void,
                    iov_len: d.len(),
                };
                msgs[i].msg_hdr.msg_name = &sa as *const _ as *mut libc::c_void;
                msgs[i].msg_hdr.msg_namelen = sa_len;
                msgs[i].msg_hdr.msg_iov = iovs[i].as_mut_ptr();
                msgs[i].msg_hdr.msg_iovlen = 2;
            }
            let rc = unsafe {
                libc::sendmmsg(
                    self.fd.as_raw_fd(),
                    msgs.as_mut_ptr(),
                    chunk.len() as libc::c_uint,
                    libc::MSG_DONTWAIT as _,
                )
            };
            if rc < 0 {
                let err = io::Error::last_os_error();
                if err.kind() != io::ErrorKind::WouldBlock {
                    return Err(err);
                }
            }
        }
        Ok(())
    }
}

struct ClientRx {
    buf: Vec<u8>,
    more: Vec<u8>,
}

/// Client-side FakeTCP connection on Linux.
pub struct ClientConn {
    raw: RawSock,
    _held_port: OwnedFd,
    ep: Endpoint,
    local_addr: SocketAddr,
    remote: SocketAddr,
    bind: BindOptions,
    rx: AsyncMutex<ClientRx>,
    first_rcv_seq: AtomicU32,
    last_acked_seq: AtomicU32,
    ahead_flag: AtomicBool,
    again_count: AtomicUsize,
    syn_rtt: Duration,
    initial_mtu: Option<usize>,
}

impl Drop for ClientConn {
    fn drop(&mut self) {
        if let Some(rst) = self.ep.reset() {
            let _ = self.raw.send_packet(self.remote.ip(), &rst);
        }
    }
}

impl ClientConn {
    pub async fn connect(
        remote: SocketAddr,
        bind: &BindOptions,
        isn: u32,
        timeout: Duration,
    ) -> io::Result<Self> {
        let remote = canonical_addr(remote);
        let (local_ip, probed_mtu) = probe_route(remote, bind)?;
        let ipv6 = local_ip.is_ipv6();

        let mut held_port = None;
        let mut chosen_port = 0u16;
        let mut last_err = None;
        for _ in 0..PORT_ATTEMPTS {
            let port = 49152 + ((OsRng.next_u32() as u16) % 16384);
            match hold_port(local_ip, port, bind) {
                Ok(fd) => {
                    held_port = Some(fd);
                    chosen_port = port;
                    break;
                }
                Err(err) if err.kind() == io::ErrorKind::AddrInUse => {
                    last_err = Some(err);
                }
                Err(err) => return Err(err),
            }
        }
        let held_fd = held_port.ok_or_else(|| {
            last_err.unwrap_or_else(|| {
                io::Error::new(
                    io::ErrorKind::AddrInUse,
                    "faketcp: no free ephemeral TCP port",
                )
            })
        })?;

        let raw = RawSock::open(&[chosen_port], ipv6, Some(bind), None)?;
        let ep = Endpoint::new_client(local_ip, chosen_port, remote.ip(), remote.port(), isn);
        if let Some(m) = probed_mtu {
            ep.set_mss(mss_in(m, remote.ip()));
        }

        let mut conn = Self {
            raw,
            _held_port: held_fd,
            ep,
            local_addr: SocketAddr::new(local_ip, chosen_port),
            remote,
            bind: bind.clone(),
            rx: AsyncMutex::new(ClientRx {
                buf: vec![0u8; IPV6_HDR_LEN + RECV_BUF_LEN],
                more: Vec::new(),
            }),
            first_rcv_seq: AtomicU32::new(0),
            last_acked_seq: AtomicU32::new(0),
            ahead_flag: AtomicBool::new(false),
            again_count: AtomicUsize::new(0),
            syn_rtt: Duration::ZERO,
            initial_mtu: probed_mtu,
        };

        let deadline = Instant::now() + timeout;
        while Instant::now() < deadline {
            let sent_at = Instant::now();
            if let Some(syn) = conn.ep.open() {
                conn.raw.send_packet(remote.ip(), &syn)?;
            }
            let wait = SYN_RETRY_INTERVAL.min(deadline.saturating_duration_since(sent_at));
            if wait.is_zero() {
                break;
            }
            let step = tokio::time::timeout(wait, async {
                let mut rx = conn.rx.lock().await;
                while !conn.ep.established() && !conn.ep.refused() {
                    let n = conn.raw.recv_packet(&mut rx.buf).await?;
                    let _ = conn.process_packet(&rx.buf[..n]);
                }
                Ok::<(), io::Error>(())
            })
            .await;

            match step {
                Ok(Ok(())) if conn.ep.established() => {
                    let rcv = conn.ep.rcv_seq();
                    conn.first_rcv_seq.store(rcv, Ordering::Release);
                    conn.last_acked_seq.store(rcv, Ordering::Release);
                    conn.syn_rtt = sent_at.elapsed();
                    loosen_conntrack(&conn.ep, false);
                    return Ok(conn);
                }
                Ok(Ok(())) => break,
                Ok(Err(err)) => return Err(err),
                Err(_) => {}
            }
        }

        if conn.ep.refused() {
            return Err(io::Error::new(
                io::ErrorKind::ConnectionRefused,
                "faketcp: server refused TCP connection",
            ));
        }
        Err(io::Error::new(
            io::ErrorKind::TimedOut,
            "faketcp: TCP SYN handshake timed out",
        ))
    }

    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    pub fn syn_rtt(&self) -> Duration {
        self.syn_rtt
    }

    pub fn route_mtu(&self) -> Option<usize> {
        let negotiated = 1500usize
            .saturating_sub(mss_to(self.remote.ip()) as usize)
            .saturating_add(self.ep.most() as usize);
        Some(self.initial_mtu.map_or(negotiated, |m| m.min(negotiated)))
    }

    pub fn ahead(&self) -> bool {
        self.ahead_flag.load(Ordering::Acquire)
    }

    pub fn send_datagram(&self, pkt: &[u8]) -> io::Result<()> {
        self.send_batch(&[pkt], false)
    }

    pub fn send_batch(&self, pkts: &[&[u8]], joined: bool) -> io::Result<()> {
        self.raw.send_batch(&self.ep, pkts, joined)?;
        self.last_acked_seq
            .store(self.ep.rcv_seq(), Ordering::Release);
        Ok(())
    }

    pub fn say(&self, slices: &[Vec<u8>]) -> io::Result<()> {
        for s in slices {
            let Some(pkts) = self.ep.say(s) else {
                return Err(io::Error::new(
                    io::ErrorKind::NotConnected,
                    "faketcp: connection not established",
                ));
            };
            for p in &pkts {
                self.raw.send_packet(self.remote.ip(), p)?;
            }
        }
        self.last_acked_seq
            .store(self.ep.rcv_seq(), Ordering::Release);
        Ok(())
    }

    pub fn again(&self, slices: &[Vec<u8>]) -> io::Result<()> {
        if let Ok((_, Some(m))) = probe_route(self.remote, &self.bind) {
            self.ep.clamp_most(mss_in(m, self.remote.ip()));
        }
        let most = self.ep.most();
        self.send_again_with_most(slices, most)?;
        let prev = self.again_count.fetch_add(1, Ordering::AcqRel);
        if prev >= 1 {
            self.send_again_with_most(slices, AGAIN_MOST)?;
        }
        Ok(())
    }

    fn send_again_with_most(&self, slices: &[Vec<u8>], most: u32) -> io::Result<()> {
        let mut seq = self.ep.syn_seq().wrapping_add(1);
        for s in slices {
            let Some(pkts) = self.ep.again(seq, s, most) else {
                return Err(io::Error::new(
                    io::ErrorKind::NotConnected,
                    "faketcp: connection not established",
                ));
            };
            for p in &pkts {
                self.raw.send_packet(self.remote.ip(), p)?;
            }
            seq = seq.wrapping_add(s.len() as u32);
        }
        self.last_acked_seq
            .store(self.ep.rcv_seq(), Ordering::Release);
        Ok(())
    }

    pub fn arrived(&self) {
        let mut buf = vec![0u8; IPV6_HDR_LEN + RECV_BUF_LEN];
        while let Ok(n) = self.raw.try_read_one(&mut buf) {
            if n >= IPV4_HDR_LEN {
                let _ = self.process_packet(&buf[..n]);
            }
        }
        let first = self.first_rcv_seq.load(Ordering::Acquire);
        if let Some(ack) = self.ep.acks(first) {
            let _ = self.raw.send_packet(self.remote.ip(), &ack);
            self.last_acked_seq
                .store(self.ep.rcv_seq(), Ordering::Release);
        }
    }

    fn process_packet<'a>(&self, raw: &'a [u8]) -> Option<&'a [u8]> {
        let Ok(seg) = parse_segment(raw) else {
            return None;
        };
        if SocketAddr::new(seg.src_ip, seg.src_port) != self.remote {
            return None;
        }
        let (reply, data) = self.ep.take(&seg);
        if let Some(rep) = reply {
            let _ = self.raw.send_packet(self.remote.ip(), &rep);
            self.last_acked_seq
                .store(self.ep.rcv_seq(), Ordering::Release);
        }
        if let Some(payload) = data
            && !payload.is_empty()
        {
            self.ahead_flag.store(
                seg.seq != self.first_rcv_seq.load(Ordering::Acquire),
                Ordering::Release,
            );
            let since = self.last_acked_seq.load(Ordering::Acquire);
            if let Some(ack) = self.ep.acks(since) {
                let _ = self.raw.send_packet(self.remote.ip(), &ack);
                self.last_acked_seq
                    .store(self.ep.rcv_seq(), Ordering::Release);
            }
            return Some(payload);
        }
        None
    }

    pub async fn recv_datagram(&self, buf: &mut [u8]) -> io::Result<usize> {
        let mut rx = self.rx.lock().await;
        loop {
            if !rx.more.is_empty() {
                let (d, rem) = cut(&rx.more);
                let n = d.len().min(buf.len());
                buf[..n].copy_from_slice(&d[..n]);
                rx.more = rem.to_vec();
                return Ok(n);
            }
            let n = self.raw.recv_packet(&mut rx.buf).await?;
            if let Some(payload) = self.process_packet(&rx.buf[..n]) {
                let (d, rem) = cut(payload);
                let out_n = d.len().min(buf.len());
                buf[..out_n].copy_from_slice(&d[..out_n]);
                rx.more = rem.to_vec();
                return Ok(out_n);
            }
            if self.ep.is_over() {
                return Err(io::Error::new(
                    io::ErrorKind::ConnectionReset,
                    "faketcp: peer reset connection",
                ));
            }
        }
    }
}

fn probe_route(remote: SocketAddr, bind: &BindOptions) -> io::Result<(IpAddr, Option<usize>)> {
    let sock = udp_socket_with_bind(remote.is_ipv4(), bind)?;
    sock.connect(remote)?;
    let local_ip = canonical_ip(sock.local_addr()?.ip());
    let mtu = route_mtu(&sock, remote.is_ipv6());
    Ok((local_ip, mtu))
}

fn now_unix_nanos() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos()
        .min(i64::MAX as u128) as i64
}

struct PeerLock {
    begun: bool,
    first: u32,
    fd: Option<OwnedFd>,
    waits: Vec<Vec<u8>>,
    said: u32,
    mute: bool,
    know: Option<CancellationToken>,
    came: bool,
    base: u32,
    top: u32,
    ep: Option<Arc<Endpoint>>,
    last_acked: u32,
}

impl PeerLock {
    fn answered(&self) -> bool {
        self.said > 0 || !self.waits.is_empty()
    }

    fn cancel_doubt(&mut self) {
        if let Some(tok) = self.know.take() {
            tok.cancel();
        }
    }

    fn drain_unread(fd: RawFd) {
        let mut scratch = [0u8; 4096];
        loop {
            let n = unsafe {
                libc::recv(
                    fd,
                    scratch.as_mut_ptr().cast::<libc::c_void>(),
                    scratch.len(),
                    libc::MSG_TRUNC | libc::MSG_DONTWAIT,
                )
            };
            if n <= 0 {
                break;
            }
        }
    }

    fn say_kernel(&mut self, slices: &[Vec<u8>]) -> io::Result<()> {
        let Some(raw_fd) = self.fd.as_ref().map(AsRawFd::as_raw_fd) else {
            return Ok(());
        };
        if !slices.is_empty() && self.said == 0 {
            self.cancel_doubt();
        }
        for d in slices {
            let mut iov = libc::iovec {
                iov_base: d.as_ptr() as *mut libc::c_void,
                iov_len: d.len(),
            };
            let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
            msg.msg_iov = &mut iov;
            msg.msg_iovlen = 1;
            let rc = unsafe {
                libc::sendmsg(
                    raw_fd,
                    &msg,
                    libc::MSG_EOR | libc::MSG_DONTWAIT | libc::MSG_NOSIGNAL,
                )
            };
            if rc > 0 {
                self.said = self.said.wrapping_add(rc as u32);
            } else if rc < 0 {
                let err = io::Error::last_os_error();
                if err.kind() != io::ErrorKind::WouldBlock {
                    return Err(err);
                }
            }
        }
        Ok(())
    }
}

struct PeerEntry {
    from: SocketAddr,
    at: SocketAddr,
    state: AtomicI32,
    heard_ns: AtomicI64,
    inner: SyncMutex<PeerLock>,
}

impl PeerEntry {
    fn new(from: SocketAddr, at: SocketAddr) -> Self {
        Self {
            from,
            at,
            state: AtomicI32::new(PEER_THE_SYSTEMS),
            heard_ns: AtomicI64::new(now_unix_nanos()),
            inner: SyncMutex::new(PeerLock {
                begun: false,
                first: 0,
                fd: None,
                waits: Vec::new(),
                said: 0,
                mute: false,
                know: None,
                came: false,
                base: 0,
                top: 0,
                ep: None,
                last_acked: 0,
            }),
        }
    }

    fn touch(&self) {
        self.heard_ns.store(now_unix_nanos(), Ordering::Release);
    }

    fn anybodys(&self, guard: &PeerLock) -> bool {
        self.state.load(Ordering::Acquire) == PEER_THE_SYSTEMS && !guard.answered()
    }
}

struct ReadyItem {
    data: Vec<u8>,
    peer: SocketAddr,
    at: isize,
    most: usize,
}

struct EarlySeg {
    from: SocketAddr,
    dst_port: u16,
    seq: u32,
    ack: u32,
    flags: u8,
    payload: Vec<u8>,
    arrived: Instant,
}

struct FamilyState {
    peers: HashMap<SocketAddr, Arc<PeerEntry>>,
    early: VecDeque<EarlySeg>,
}

struct FamilyListener {
    raw: Arc<RawSock>,
    ears: HashMap<u16, Arc<AsyncFd<OwnedFd>>>,
    state: SyncMutex<FamilyState>,
    on_doubt: Option<DoubtHandler>,
    rx_buf: AsyncMutex<Vec<u8>>,
    ready_queue: SyncMutex<VecDeque<ReadyItem>>,
    ready_notify: Notify,
    tasks: SyncMutex<Vec<JoinHandle<()>>>,
}

impl Drop for FamilyListener {
    fn drop(&mut self) {
        for task in self.tasks.lock().drain(..) {
            task.abort();
        }
        let peers: Vec<Arc<PeerEntry>> = {
            let mut st = self.state.lock();
            st.early.clear();
            st.peers.drain().map(|(_, p)| p).collect()
        };
        for p in peers {
            Self::close_peer_entry(&p);
        }
    }
}

impl FamilyListener {
    fn bind(
        listen_ip: IpAddr,
        ports: &[u16],
        interface: Option<&str>,
        on_doubt: Option<DoubtHandler>,
    ) -> io::Result<Arc<Self>> {
        let ipv6 = listen_ip.is_ipv6();
        let mut ears = HashMap::with_capacity(ports.len());
        for &port in ports {
            let ear = open_kernel_ear(SocketAddr::new(listen_ip, port), interface)?;
            ears.insert(port, Arc::new(unsafe { AsyncFd::register(ear) }?));
        }
        let raw = Arc::new(RawSock::open(ports, ipv6, None, interface)?);

        let fam = Arc::new(Self {
            raw,
            ears,
            state: SyncMutex::new(FamilyState {
                peers: HashMap::new(),
                early: VecDeque::new(),
            }),
            on_doubt,
            rx_buf: AsyncMutex::new(vec![0u8; IPV6_HDR_LEN + RECV_BUF_LEN]),
            ready_queue: SyncMutex::new(VecDeque::new()),
            ready_notify: Notify::new(),
            tasks: SyncMutex::new(Vec::new()),
        });

        let mut tasks = Vec::with_capacity(fam.ears.len() + 1);
        for ear in fam.ears.values() {
            let ear = Arc::clone(ear);
            let weak = Arc::downgrade(&fam);
            tasks.push(tokio::spawn(async move {
                loop {
                    let Ok(mut guard) = ear.readable().await else {
                        break;
                    };
                    let Some(this) = weak.upgrade() else {
                        break;
                    };
                    let _ = guard.try_io(|inner| {
                        this.accept_pending(inner.as_raw_fd());
                        Err::<(), io::Error>(io::Error::from(io::ErrorKind::WouldBlock))
                    });
                }
            }));
        }

        {
            let weak = Arc::downgrade(&fam);
            tasks.push(tokio::spawn(async move {
                let mut tick = tokio::time::interval(DOUBT_AFTER);
                tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
                loop {
                    tick.tick().await;
                    let Some(this) = weak.upgrade() else {
                        break;
                    };
                    this.sweep();
                }
            }));
        }

        *fam.tasks.lock() = tasks;
        Ok(fam)
    }

    fn close_peer_entry(p: &Arc<PeerEntry>) {
        let was = p.state.swap(PEER_GONE, Ordering::AcqRel);
        let mut inner = p.inner.lock();
        inner.cancel_doubt();
        if was == PEER_STRANGERS {
            return;
        }
        if let Some(fd) = inner.fd.take() {
            if was >= PEER_OWING && !inner.mute {
                let linger = libc::linger {
                    l_onoff: 1,
                    l_linger: 0,
                };
                unsafe {
                    let _ = libc::setsockopt(
                        fd.as_raw_fd(),
                        libc::SOL_SOCKET,
                        libc::SO_LINGER,
                        (&linger as *const libc::linger).cast::<libc::c_void>(),
                        std::mem::size_of::<libc::linger>() as libc::socklen_t,
                    );
                }
            }
            PeerLock::drain_unread(fd.as_raw_fd());
        }
    }

    fn accept_pending(self: &Arc<Self>, ear_fd: RawFd) {
        loop {
            let mut storage: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
            let mut len = std::mem::size_of::<libc::sockaddr_storage>() as libc::socklen_t;
            let raw_fd = unsafe {
                libc::accept4(
                    ear_fd,
                    &mut storage as *mut _ as *mut libc::sockaddr,
                    &mut len,
                    libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC,
                )
            };
            if raw_fd < 0 {
                let err = io::Error::last_os_error();
                if matches!(err.raw_os_error(), Some(libc::EINTR | libc::ECONNABORTED)) {
                    continue;
                }
                break;
            }
            let owned = unsafe { OwnedFd::from_raw_fd(raw_fd) };
            let Some(from) = decode_sockaddr(&storage) else {
                continue;
            };
            let mut local_storage: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
            let mut local_len = std::mem::size_of::<libc::sockaddr_storage>() as libc::socklen_t;
            if unsafe {
                libc::getsockname(
                    owned.as_raw_fd(),
                    &mut local_storage as *mut _ as *mut libc::sockaddr,
                    &mut local_len,
                )
            } < 0
            {
                continue;
            }
            let Some(at) = decode_sockaddr(&local_storage) else {
                continue;
            };
            self.register_accepted(owned, from, at);
        }
    }

    fn register_accepted(self: &Arc<Self>, fd: OwnedFd, from: SocketAddr, at: SocketAddr) {
        let peer = Arc::new(PeerEntry::new(from, at));
        {
            let mut inner = peer.inner.lock();
            if let Ok(syn_bytes) =
                getsockopt_bytes(fd.as_raw_fd(), libc::IPPROTO_TCP, TCP_SAVED_SYN_OPT, 256)
                && let Ok(seg) = parse_segment(&syn_bytes)
            {
                inner.first = seg.seq.wrapping_add(1);
                inner.begun = true;
            }
            inner.fd = Some(fd);
        }
        let staged = {
            let mut st = self.state.lock();
            if let Some(old) = st.peers.remove(&from) {
                Self::close_peer_entry(&old);
            }
            if st.peers.len() >= MAX_PEERS && !Self::evict_oldest(&mut st) {
                return;
            }
            st.peers.insert(from, Arc::clone(&peer));

            let mut staged = Vec::new();
            st.early.retain(|e| {
                if e.from == from && e.dst_port == at.port() {
                    staged.push((e.seq, e.ack, e.flags, e.payload.clone()));
                    false
                } else {
                    true
                }
            });
            staged
        };

        for (seq, ack, flags, payload) in staged {
            self.record_beside(&peer, seq, ack, flags, &payload);
        }
    }

    fn eviction_rank(state: i32) -> u8 {
        match state {
            PEER_GONE => 0,
            PEER_THE_SYSTEMS => 1,
            PEER_OWING | PEER_OURS => 2,
            _ => 3,
        }
    }

    fn evict_oldest(st: &mut FamilyState) -> bool {
        let oldest = st
            .peers
            .iter()
            .min_by_key(|(_, p)| {
                (
                    Self::eviction_rank(p.state.load(Ordering::Acquire)),
                    p.heard_ns.load(Ordering::Acquire),
                )
            })
            .map(|(k, _)| *k);
        if let Some(k) = oldest {
            if let Some(p) = st.peers.remove(&k) {
                Self::close_peer_entry(&p);
            }
            true
        } else {
            false
        }
    }

    fn hear_port(self: &Arc<Self>, port: u16) {
        if let Some(ear) = self.ears.get(&port) {
            self.accept_pending(ear.as_raw_fd());
        }
    }

    fn sweep(self: &Arc<Self>) {
        let early_ports: Vec<u16> = {
            let st = self.state.lock();
            let mut ports = Vec::new();
            for e in &st.early {
                if !ports.contains(&e.dst_port) {
                    ports.push(e.dst_port);
                }
            }
            ports
        };
        for port in early_ports {
            self.hear_port(port);
        }
        {
            let now = Instant::now();
            self.state
                .lock()
                .early
                .retain(|e| now.saturating_duration_since(e.arrived) < EARLY_TTL);
        }

        let now_ns = now_unix_nanos();
        let mut to_drop = Vec::new();
        let mut to_tell = Vec::new();

        {
            let st = self.state.lock();
            for (&addr, p) in &st.peers {
                let state = p.state.load(Ordering::Acquire);
                if state == PEER_STRANGERS {
                    continue;
                }
                let age_ns = now_ns.saturating_sub(p.heard_ns.load(Ordering::Acquire));
                let age = Duration::from_nanos(age_ns as u64);
                let mut inner = p.inner.lock();
                let can_tell =
                    p.anybodys(&inner) && inner.know.is_none() && self.on_doubt.is_some();
                if can_tell && age >= DOUBT_AFTER {
                    let tok = CancellationToken::new();
                    inner.know = Some(tok.clone());
                    to_tell.push((addr, Arc::clone(p), tok));
                    continue;
                }
                let limit = if state == PEER_THE_SYSTEMS && inner.answered() {
                    UNPROVED_FOR
                } else {
                    PEER_TTL
                };
                if age >= limit {
                    to_drop.push(addr);
                }
            }
        }

        if !to_drop.is_empty() {
            let mut st = self.state.lock();
            for addr in to_drop {
                if let Some(p) = st.peers.remove(&addr) {
                    Self::close_peer_entry(&p);
                }
            }
        }

        if let Some(ref handler) = self.on_doubt {
            for (addr, peer, tok) in to_tell {
                let handler = Arc::clone(handler);
                let fam = Arc::clone(self);
                tokio::spawn(async move {
                    let give: GiveFn = Box::new(move || fam.give_stranger(&peer));
                    handler(tok, addr, give);
                });
            }
        }
    }

    fn give_stranger(
        self: &Arc<Self>,
        peer: &Arc<PeerEntry>,
    ) -> Option<(TcpStream, Box<dyn FnOnce() + Send>)> {
        if peer.inner.lock().fd.is_none() {
            self.hear_port(peer.at.port());
        }
        let mut inner = peer.inner.lock();
        if !peer.anybodys(&inner) || inner.fd.is_none() {
            return None;
        }
        if peer
            .state
            .compare_exchange(
                PEER_THE_SYSTEMS,
                PEER_STRANGERS,
                Ordering::AcqRel,
                Ordering::Acquire,
            )
            .is_err()
        {
            return None;
        }
        inner.cancel_doubt();
        let owned_fd = inner.fd.take()?;
        drop(inner);

        let std_stream = std::net::TcpStream::from(owned_fd);
        let _ = std_stream.set_nonblocking(true);
        let Ok(tokio_stream) = TcpStream::from_std(std_stream) else {
            peer.state.store(PEER_GONE, Ordering::Release);
            self.state.lock().peers.remove(&peer.from);
            return None;
        };

        let fam = Arc::clone(self);
        let peer_ref = Arc::clone(peer);
        let done: Box<dyn FnOnce() + Send> = Box::new(move || {
            peer_ref.state.store(PEER_GONE, Ordering::Release);
            let mut st = fam.state.lock();
            if st
                .peers
                .get(&peer_ref.from)
                .is_some_and(|cur| Arc::ptr_eq(cur, &peer_ref))
            {
                st.peers.remove(&peer_ref.from);
            }
        });
        Some((tokio_stream, done))
    }

    fn find_or_stage_for_packet(
        self: &Arc<Self>,
        from: SocketAddr,
        seg: &Segment<'_>,
    ) -> Option<Arc<PeerEntry>> {
        {
            let st = self.state.lock();
            if let Some(p) = st.peers.get(&from)
                && p.at.port() == seg.dst_port
                && p.state.load(Ordering::Acquire) != PEER_GONE
            {
                return Some(Arc::clone(p));
            }
            if seg.payload.is_empty() && (seg.flags & FLAG_FIN) == 0 {
                return None;
            }
        }
        self.hear_port(seg.dst_port);
        let mut st = self.state.lock();
        if let Some(p) = st.peers.get(&from)
            && p.at.port() == seg.dst_port
            && p.state.load(Ordering::Acquire) != PEER_GONE
        {
            return Some(Arc::clone(p));
        }
        if !seg.is_sound()
            || (seg.flags & (FLAG_SYN | FLAG_RST)) != 0
            || (seg.flags & FLAG_ACK) == 0
            || (seg.payload.is_empty() && (seg.flags & FLAG_FIN) == 0)
            || seg.payload.len() > MAX_EARLY_PAYLOAD
        {
            return None;
        }
        let now = Instant::now();
        st.early
            .retain(|e| now.saturating_duration_since(e.arrived) < EARLY_TTL);
        let per_peer = st
            .early
            .iter()
            .filter(|e| e.from == from && e.dst_port == seg.dst_port)
            .count();
        if per_peer >= MAX_EARLY_PER_PEER {
            return None;
        }
        if st.early.len() >= MAX_EARLY_SEGS {
            st.early.pop_front();
        }
        st.early.push_back(EarlySeg {
            from,
            dst_port: seg.dst_port,
            seq: seg.seq,
            ack: seg.ack,
            flags: seg.flags,
            payload: seg.payload.to_vec(),
            arrived: now,
        });
        None
    }

    fn lookup_peer(&self, to: SocketAddr) -> Option<Arc<PeerEntry>> {
        self.state.lock().peers.get(&to).cloned()
    }

    fn peer_maxseg(&self, peer: &PeerEntry) -> usize {
        let inner = peer.inner.lock();
        if let Some(ref fd) = inner.fd
            && let Ok(v) = getsockopt_int(fd.as_raw_fd(), libc::IPPROTO_TCP, libc::TCP_MAXSEG)
            && v > 0
        {
            return v as usize;
        }
        inner.ep.as_ref().map_or(0, |ep| ep.most() as usize)
    }

    fn enqueue_ready_payload(&self, payload: &[u8], peer: SocketAddr, at: isize, most: usize) {
        if payload.is_empty() {
            return;
        }
        let mut queue = self.ready_queue.lock();
        let mut rem = payload;
        let mut offset_at = at;
        while !rem.is_empty() {
            let (d, rest) = cut(rem);
            queue.push_back(ReadyItem {
                data: d.to_vec(),
                peer,
                at: offset_at,
                most,
            });
            if offset_at >= 0 {
                offset_at += d.len() as isize;
            }
            rem = rest;
        }
        drop(queue);
        self.ready_notify.notify_one();
    }

    fn on_raw_packet(self: &Arc<Self>, raw: &[u8]) {
        let Ok(seg) = parse_segment(raw) else {
            return;
        };
        let from = SocketAddr::new(seg.src_ip, seg.src_port);
        let Some(peer) = self.find_or_stage_for_packet(from, &seg) else {
            return;
        };

        match peer.state.load(Ordering::Acquire) {
            PEER_THE_SYSTEMS => {
                if !seg.is_sound() {
                    return;
                }
                if peer.inner.lock().fd.is_none() {
                    self.hear_port(seg.dst_port);
                }
                self.record_beside(&peer, seg.seq, seg.ack, seg.flags, seg.payload);
            }
            PEER_STRANGERS | PEER_GONE => {}
            _ => {
                peer.touch();
                let (ep, last_acked) = {
                    let inner = peer.inner.lock();
                    let Some(ep) = inner.ep.clone() else {
                        return;
                    };
                    (ep, inner.last_acked)
                };
                let (reply, data) = ep.take(&seg);
                if let Some(rep) = reply {
                    let _ = self.raw.send_packet(seg.src_ip, &rep);
                    peer.inner.lock().last_acked = ep.rcv_seq();
                }
                if (seg.flags & FLAG_RST) != 0 && ep.is_over() {
                    let mut st = self.state.lock();
                    if st
                        .peers
                        .get(&from)
                        .is_some_and(|cur| Arc::ptr_eq(cur, &peer))
                    {
                        st.peers.remove(&from);
                    }
                    drop(st);
                    Self::close_peer_entry(&peer);
                    return;
                }
                let Some(payload) = data else {
                    return;
                };
                if payload.is_empty() {
                    return;
                }
                if let Some(ack) = ep.acks(last_acked) {
                    let _ = self.raw.send_packet(seg.src_ip, &ack);
                    peer.inner.lock().last_acked = ep.rcv_seq();
                }
                self.enqueue_ready_payload(payload, from, -1, ep.most() as usize);
            }
        }
    }

    fn record_beside(
        self: &Arc<Self>,
        peer: &Arc<PeerEntry>,
        seq: u32,
        ack: u32,
        flags: u8,
        payload: &[u8],
    ) {
        let mut mark_strange = false;
        let out = {
            let mut inner = peer.inner.lock();
            if inner.fd.is_none() {
                return;
            }
            if inner.begun && seq.wrapping_sub(inner.first) > MAX_AHEAD {
                return;
            }
            if (flags & FLAG_FIN) != 0 {
                mark_strange = true;
            }
            if payload.is_empty() {
                None
            } else {
                peer.touch();
                let at = if inner.begun {
                    seq.wrapping_sub(inner.first) as isize
                } else {
                    -1
                };
                let end = seq.wrapping_add(payload.len() as u32);
                if !inner.came || (end.wrapping_sub(inner.top) as i32) > 0 {
                    inner.top = end;
                }
                if !inner.came {
                    inner.came = true;
                    inner.base = ack;
                }
                let maxseg = if let Some(ref fd) = inner.fd
                    && let Ok(v) =
                        getsockopt_int(fd.as_raw_fd(), libc::IPPROTO_TCP, libc::TCP_MAXSEG)
                    && v > 0
                {
                    v as usize
                } else {
                    0
                };
                Some((at, maxseg))
            }
        };
        if let Some((at, most)) = out {
            self.enqueue_ready_payload(payload, peer.from, at, most);
        }
        if mark_strange {
            self.mark_strange(peer.from);
        }
    }

    fn mark_strange(self: &Arc<Self>, from: SocketAddr) {
        let Some(ref handler) = self.on_doubt else {
            return;
        };
        let Some(peer) = self.lookup_peer(from) else {
            return;
        };
        let spawn_now = {
            let mut inner = peer.inner.lock();
            if !peer.anybodys(&inner) || inner.fd.is_none() {
                return;
            }
            if let Some(ref existing) = inner.know {
                existing.cancel();
                None
            } else {
                let tok = CancellationToken::new();
                tok.cancel();
                inner.know = Some(tok.clone());
                Some(tok)
            }
        };
        if let Some(tok) = spawn_now {
            let handler = Arc::clone(handler);
            let fam = Arc::clone(self);
            tokio::spawn(async move {
                let give: GiveFn = Box::new(move || fam.give_stranger(&peer));
                handler(tok, from, give);
            });
        }
    }

    fn remove_if_gone(&self, peer: &Arc<PeerEntry>) {
        if peer.state.load(Ordering::Acquire) == PEER_GONE {
            let mut st = self.state.lock();
            if st
                .peers
                .get(&peer.from)
                .is_some_and(|cur| Arc::ptr_eq(cur, peer))
            {
                st.peers.remove(&peer.from);
            }
        }
    }

    fn mark_mine(self: &Arc<Self>, from: SocketAddr) {
        let Some(peer) = self.lookup_peer(from) else {
            return;
        };
        if peer.state.load(Ordering::Acquire) == PEER_OURS {
            return;
        }
        {
            let mut inner = peer.inner.lock();
            self.take_over(&peer, &mut inner);
        }
        self.remove_if_gone(&peer);
    }

    fn take_over(self: &Arc<Self>, peer: &Arc<PeerEntry>, inner: &mut PeerLock) {
        // `inner` is locked here, so nothing below may take the lock of the family.
        let Some(raw_fd) = inner.fd.as_ref().map(AsRawFd::as_raw_fd) else {
            return;
        };

        if peer.state.load(Ordering::Acquire) == PEER_THE_SYSTEMS {
            inner.cancel_doubt();
            // Blind the kernel socket to everything except our synthetic `THE_WORD` settle ACK.
            let _ = attach_bpf(
                raw_fd,
                &[
                    SockFilter {
                        code: 0x28,
                        jt: 0,
                        jf: 0,
                        k: 14,
                    },
                    SockFilter {
                        code: 0x15,
                        jt: 0,
                        jf: 1,
                        k: u32::from(THE_WORD),
                    },
                    SockFilter {
                        code: 0x06,
                        jt: 0,
                        jf: 0,
                        k: 0xFFFF_FFFF,
                    },
                    SockFilter {
                        code: 0x06,
                        jt: 0,
                        jf: 0,
                        k: 0,
                    },
                ],
            );
            if let Ok(info) = getsockopt_bytes(raw_fd, libc::IPPROTO_TCP, libc::TCP_INFO, 1)
                && info.first() == Some(&TCP_CLOSE_STATE)
            {
                peer.state.store(PEER_GONE, Ordering::Release);
                if let Some(fd) = inner.fd.take() {
                    PeerLock::drain_unread(fd.as_raw_fd());
                }
                return;
            }

            PeerLock::drain_unread(raw_fd);
            let _ = setsockopt_int(raw_fd, libc::IPPROTO_TCP, libc::TCP_QUICKACK, 1);

            let mut snd = inner.base.wrapping_add(inner.said);
            let mut rcv = inner.top;
            inner.mute = setsockopt_int(raw_fd, libc::IPPROTO_TCP, TCP_REPAIR_OPT, 1).is_ok();
            if inner.mute {
                if setsockopt_int(
                    raw_fd,
                    libc::IPPROTO_TCP,
                    TCP_REPAIR_QUEUE_OPT,
                    TCP_SEND_QUEUE,
                )
                .is_ok()
                    && let Ok(v) = getsockopt_int(raw_fd, libc::IPPROTO_TCP, TCP_QUEUE_SEQ_OPT)
                {
                    snd = v as u32;
                }
                if setsockopt_int(
                    raw_fd,
                    libc::IPPROTO_TCP,
                    TCP_REPAIR_QUEUE_OPT,
                    TCP_RECV_QUEUE,
                )
                .is_ok()
                    && let Ok(v) = getsockopt_int(raw_fd, libc::IPPROTO_TCP, TCP_QUEUE_SEQ_OPT)
                {
                    rcv = v as u32;
                }
                if (inner.top.wrapping_sub(rcv) as i32) > 0 {
                    rcv = inner.top;
                }
            }

            let mut theirs_scale = -1i8;
            let mut own_scale = 0u8;
            if let Ok(info) = getsockopt_bytes(raw_fd, libc::IPPROTO_TCP, libc::TCP_INFO, 8)
                && info.len() >= 8
                && (info[5] & TCPI_OPT_WSCALE) != 0
            {
                let (th, ow) = if cfg!(target_endian = "little") {
                    (info[6] & 0x0f, info[6] >> 4)
                } else {
                    (info[6] >> 4, info[6] & 0x0f)
                };
                theirs_scale = th as i8;
                own_scale = ow;
            }

            let maxseg = getsockopt_int(raw_fd, libc::IPPROTO_TCP, libc::TCP_MAXSEG)
                .ok()
                .filter(|&v| v > 0)
                .map(|v| v as u32);
            let repair_window =
                getsockopt_bytes(raw_fd, libc::IPPROTO_TCP, TCP_REPAIR_WINDOW_OPT, 20)
                    .ok()
                    .filter(|b| b.len() >= 16)
                    .map(|b| u32::from_ne_bytes([b[12], b[13], b[14], b[15]]))
                    .filter(|&w| w > 0);
            let (hop_lvl, hop_opt) = if peer.at.is_ipv6() {
                (libc::IPPROTO_IPV6, libc::IPV6_UNICAST_HOPS)
            } else {
                (libc::IPPROTO_IP, libc::IP_TTL)
            };
            let hops = getsockopt_int(raw_fd, hop_lvl, hop_opt)
                .ok()
                .filter(|&v| (1..256).contains(&v))
                .map(|v| v as u8);

            let ep = Arc::new(Endpoint::from_kernel(
                peer.at.ip(),
                peer.at.port(),
                peer.from.ip(),
                peer.from.port(),
                KernelHandover {
                    snd_seq: snd,
                    rcv_seq: rcv,
                    theirs_scale,
                    own_scale,
                    maxseg,
                    repair_window,
                    hops,
                    last_ip_id: None,
                    last_label: None,
                },
            ));
            loosen_conntrack(&ep, true);
            inner.last_acked = rcv;
            inner.ep = Some(ep);
            peer.state.store(PEER_OWING, Ordering::Release);
        }

        if peer.state.load(Ordering::Acquire) == PEER_OWING
            && self.settle_retransmit_queue(peer, inner, raw_fd)
        {
            let _ = attach_bpf(
                raw_fd,
                &[SockFilter {
                    code: 0x06,
                    jt: 0,
                    jf: 0,
                    k: 0,
                }],
            );
            peer.state.store(PEER_OURS, Ordering::Release);
        }
    }

    fn settle_retransmit_queue(&self, peer: &PeerEntry, inner: &PeerLock, raw_fd: RawFd) -> bool {
        for _ in 0..8 {
            let mut left: libc::c_int = 0;
            if unsafe { libc::ioctl(raw_fd, libc::TIOCOUTQ, &mut left) } < 0 || left == 0 {
                return true;
            }
            let mut unsent: libc::c_int = 0;
            let _ = unsafe { libc::ioctl(raw_fd, SIOCOUTQ_NSD as _, &mut unsent) };
            let ack_num = inner
                .base
                .wrapping_add(inner.said)
                .wrapping_sub(unsent.max(0) as u32);
            if let Some(pkt) = build_packet(&Segment {
                src_ip: peer.from.ip(),
                dst_ip: peer.at.ip(),
                src_port: peer.from.port(),
                dst_port: peer.at.port(),
                seq: inner.top,
                ack: ack_num,
                flags: FLAG_ACK,
                window: THE_WORD,
                ttl: LISTENER_TTL,
                id: 0,
                label: 0,
                options: &[],
                payload: &[],
                whole_tcp: &[],
            }) {
                let _ = self.raw.send_packet(peer.at.ip(), &pkt);
            }
        }
        false
    }

    fn write_pre_takeover(
        self: &Arc<Self>,
        peer: &Arc<PeerEntry>,
        slices: &[Vec<u8>],
    ) -> io::Result<Option<Arc<Endpoint>>> {
        let res = {
            let mut inner = peer.inner.lock();
            if inner.said > 0 {
                self.take_over(peer, &mut inner);
            }
            let st = peer.state.load(Ordering::Acquire);
            if st >= PEER_OWING {
                Ok(inner.ep.clone())
            } else if st != PEER_THE_SYSTEMS {
                Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "faketcp: peer closed",
                ))
            } else if inner.fd.is_none() {
                for s in slices {
                    if inner.waits.len() < MOST_WAIT {
                        inner.waits.push(s.clone());
                    }
                }
                Ok(None)
            } else {
                inner.say_kernel(slices)?;
                Ok(None)
            }
        };
        self.remove_if_gone(peer);
        res
    }

    fn say_to(self: &Arc<Self>, slices: &[Vec<u8>], to: SocketAddr) -> io::Result<()> {
        let peer = self
            .lookup_peer(to)
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotConnected, "faketcp: unknown peer"))?;
        if peer.state.load(Ordering::Acquire) < PEER_OWING {
            let Some(ep) = self.write_pre_takeover(&peer, slices)? else {
                return Ok(());
            };
            return self.say_on_ep(&ep, slices);
        }
        let ep =
            peer.inner.lock().ep.clone().ok_or_else(|| {
                io::Error::new(io::ErrorKind::NotConnected, "faketcp: no endpoint")
            })?;
        self.say_on_ep(&ep, slices)
    }

    fn say_on_ep(&self, ep: &Endpoint, slices: &[Vec<u8>]) -> io::Result<()> {
        for s in slices {
            let Some(pkts) = ep.say(s) else {
                return Err(io::Error::new(
                    io::ErrorKind::NotConnected,
                    "faketcp: endpoint not established",
                ));
            };
            for p in &pkts {
                self.raw.send_packet(ep.remote_ip(), p)?;
            }
        }
        Ok(())
    }

    fn again_to(self: &Arc<Self>, slices: &[Vec<u8>], to: SocketAddr) -> io::Result<()> {
        let peer = self
            .lookup_peer(to)
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotConnected, "faketcp: unknown peer"))?;
        let res = {
            let mut inner = peer.inner.lock();
            if inner.said > 0 {
                self.take_over(&peer, &mut inner);
            }
            if peer.state.load(Ordering::Acquire) < PEER_OWING {
                Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "faketcp: peer closed",
                ))
            } else {
                Ok((
                    inner.ep.clone().ok_or_else(|| {
                        io::Error::new(io::ErrorKind::NotConnected, "faketcp: no endpoint")
                    })?,
                    inner.base,
                ))
            }
        };
        self.remove_if_gone(&peer);
        let (ep, mut seq) = res?;
        for s in slices {
            if let Some(pkts) = ep.again(seq, s, AGAIN_MOST) {
                for p in &pkts {
                    self.raw.send_packet(ep.remote_ip(), p)?;
                }
            }
            seq = seq.wrapping_add(s.len() as u32);
        }
        Ok(())
    }

    fn send_batch_to(
        self: &Arc<Self>,
        pkts: &[&[u8]],
        to: SocketAddr,
        joined: bool,
    ) -> io::Result<()> {
        let peer = self
            .lookup_peer(to)
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotConnected, "faketcp: unknown peer"))?;
        if peer.state.load(Ordering::Acquire) < PEER_OWING {
            let owned_vecs: Vec<Vec<u8>> = pkts.iter().map(|p| p.to_vec()).collect();
            let Some(ep) = self.write_pre_takeover(&peer, &owned_vecs)? else {
                return Ok(());
            };
            return self.raw.send_batch(&ep, pkts, joined);
        }
        let ep =
            peer.inner.lock().ep.clone().ok_or_else(|| {
                io::Error::new(io::ErrorKind::NotConnected, "faketcp: no endpoint")
            })?;
        self.raw.send_batch(&ep, pkts, joined)
    }

    fn end_alert(&self, from: SocketAddr, alert: &[u8]) {
        let peer_opt = {
            let mut st = self.state.lock();
            if st
                .peers
                .get(&from)
                .is_some_and(|p| p.state.load(Ordering::Acquire) == PEER_THE_SYSTEMS)
            {
                st.peers.remove(&from)
            } else {
                None
            }
        };
        if let Some(peer) = peer_opt {
            {
                let mut inner = peer.inner.lock();
                let _ = inner.say_kernel(&[alert.to_vec()]);
            }
            Self::close_peer_entry(&peer);
        }
    }

    fn drop_owned_peer(&self, from: SocketAddr) {
        let peer_opt = {
            let mut st = self.state.lock();
            if st
                .peers
                .get(&from)
                .is_some_and(|p| p.state.load(Ordering::Acquire) >= PEER_OWING)
            {
                st.peers.remove(&from)
            } else {
                None
            }
        };
        if let Some(peer) = peer_opt {
            Self::close_peer_entry(&peer);
        }
    }

    fn pop_ready(&self) -> Option<ReadyItem> {
        self.ready_queue.lock().pop_front()
    }

    async fn recv_next(self: &Arc<Self>) -> io::Result<ReadyItem> {
        let mut buf = self.rx_buf.lock().await;
        loop {
            if let Some(item) = self.pop_ready() {
                return Ok(item);
            }
            let notified = self.ready_notify.notified();
            if let Some(item) = self.pop_ready() {
                return Ok(item);
            }
            tokio::select! {
                () = notified => {}
                res = self.raw.recv_packet(&mut buf) => {
                    let n = res?;
                    self.on_raw_packet(&buf[..n]);
                }
            }
        }
    }
}

fn open_kernel_ear(addr: SocketAddr, interface: Option<&str>) -> io::Result<OwnedFd> {
    let ipv6 = addr.is_ipv6();
    let family = if ipv6 { libc::AF_INET6 } else { libc::AF_INET };
    let raw_fd = unsafe {
        libc::socket(
            family,
            libc::SOCK_STREAM | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC,
            0,
        )
    };
    if raw_fd < 0 {
        return Err(io::Error::last_os_error());
    }
    let fd = unsafe { OwnedFd::from_raw_fd(raw_fd) };

    if let Some(iface) = interface {
        bind_interface(&fd, iface)?;
    }
    let _ = setsockopt_int(fd.as_raw_fd(), libc::IPPROTO_TCP, TCP_SAVE_SYN_OPT, 1);
    let _ = setsockopt_int(fd.as_raw_fd(), libc::IPPROTO_TCP, libc::TCP_NODELAY, 1);
    let _ = setsockopt_int(
        fd.as_raw_fd(),
        libc::IPPROTO_TCP,
        libc::TCP_MAXSEG,
        server_mss(addr.ip()) as libc::c_int,
    );
    setsockopt_int(fd.as_raw_fd(), libc::SOL_SOCKET, libc::SO_REUSEADDR, 1)?;
    if ipv6 {
        setsockopt_int(fd.as_raw_fd(), libc::IPPROTO_IPV6, libc::IPV6_V6ONLY, 1)?;
    }
    let (sa, sa_len) = to_raw_sockaddr(addr);
    if unsafe { libc::bind(fd.as_raw_fd(), &sa as *const _ as *const _, sa_len) } < 0 {
        return Err(io::Error::last_os_error());
    }
    if unsafe { libc::listen(fd.as_raw_fd(), LISTEN_BACKLOG) } < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(fd)
}

/// Linux FakeTCP server listener supporting IPv4, IPv6, and dual-stack (`::`) binds.
pub struct ServerListener {
    v4: Option<Arc<FamilyListener>>,
    v6: Option<Arc<FamilyListener>>,
}

impl ServerListener {
    pub fn bind(
        listen_ip: IpAddr,
        ports: &[u16],
        interface: Option<&str>,
        on_doubt: Option<DoubtHandler>,
    ) -> io::Result<Self> {
        let listen_ip = canonical_ip(listen_ip);
        match listen_ip {
            IpAddr::V4(v4) => {
                let fam = FamilyListener::bind(IpAddr::V4(v4), ports, interface, on_doubt)?;
                Ok(Self {
                    v4: Some(fam),
                    v6: None,
                })
            }
            IpAddr::V6(v6) if v6.is_unspecified() => {
                let fam6 = FamilyListener::bind(
                    IpAddr::V6(Ipv6Addr::UNSPECIFIED),
                    ports,
                    interface,
                    on_doubt.clone(),
                );
                let fam4 = FamilyListener::bind(
                    IpAddr::V4(Ipv4Addr::UNSPECIFIED),
                    ports,
                    interface,
                    on_doubt,
                );
                match (fam4, fam6) {
                    (Ok(f4), Ok(f6)) => Ok(Self {
                        v4: Some(f4),
                        v6: Some(f6),
                    }),
                    (Err(e), _) if e.kind() == io::ErrorKind::AddrInUse => Err(e),
                    (_, Err(e)) if e.kind() == io::ErrorKind::AddrInUse => Err(e),
                    (Ok(f4), Err(_)) => Ok(Self {
                        v4: Some(f4),
                        v6: None,
                    }),
                    (Err(_), Ok(f6)) => Ok(Self {
                        v4: None,
                        v6: Some(f6),
                    }),
                    (Err(e), Err(_)) => Err(e),
                }
            }
            IpAddr::V6(v6) => {
                let fam = FamilyListener::bind(IpAddr::V6(v6), ports, interface, on_doubt)?;
                Ok(Self {
                    v4: None,
                    v6: Some(fam),
                })
            }
        }
    }

    fn family_for(&self, peer: SocketAddr) -> Option<&Arc<FamilyListener>> {
        if canonical_addr(peer).is_ipv4() {
            self.v4.as_ref()
        } else {
            self.v6.as_ref()
        }
    }

    pub fn peer_segment(&self, peer: SocketAddr) -> Option<usize> {
        let peer = canonical_addr(peer);
        let fam = self.family_for(peer)?;
        let entry = fam.lookup_peer(peer)?;
        let mss = fam.peer_maxseg(&entry);
        (mss > 0).then_some(mss)
    }

    pub fn mine(&self, peer: SocketAddr) {
        let peer = canonical_addr(peer);
        if let Some(fam) = self.family_for(peer) {
            fam.mark_mine(peer);
        }
    }

    pub fn strange(&self, peer: SocketAddr) {
        let peer = canonical_addr(peer);
        if let Some(fam) = self.family_for(peer) {
            fam.mark_strange(peer);
        }
    }

    pub fn end_alert(&self, peer: SocketAddr, alert: &[u8]) {
        let peer = canonical_addr(peer);
        if let Some(fam) = self.family_for(peer) {
            fam.end_alert(peer, alert);
        }
    }

    pub fn close_peer(&self, peer: SocketAddr) {
        let peer = canonical_addr(peer);
        if let Some(fam) = self.family_for(peer) {
            fam.drop_owned_peer(peer);
        }
    }

    pub fn say(&self, slices: &[Vec<u8>], to: SocketAddr) -> io::Result<()> {
        let to = canonical_addr(to);
        let fam = self.family_for(to).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::AddrNotAvailable,
                "faketcp: peer family not bound",
            )
        })?;
        fam.say_to(slices, to)
    }

    pub fn again(&self, slices: &[Vec<u8>], to: SocketAddr) -> io::Result<()> {
        let to = canonical_addr(to);
        let fam = self.family_for(to).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::AddrNotAvailable,
                "faketcp: peer family not bound",
            )
        })?;
        fam.again_to(slices, to)
    }

    pub fn send_to(&self, pkt: &[u8], to: SocketAddr) -> io::Result<()> {
        self.send_batch_to(&[pkt], to, false)
    }

    pub fn send_batch_to(&self, pkts: &[&[u8]], to: SocketAddr, joined: bool) -> io::Result<()> {
        let to = canonical_addr(to);
        let fam = self.family_for(to).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::AddrNotAvailable,
                "faketcp: peer family not bound",
            )
        })?;
        fam.send_batch_to(pkts, to, joined)
    }

    /// Receives the next FakeTCP datagram, returning `(bytes_copied, peer_addr, stream_offset_at, maxseg)`.
    pub async fn recv_from(&self, buf: &mut [u8]) -> io::Result<(usize, SocketAddr, isize, usize)> {
        let item = match (&self.v4, &self.v6) {
            (Some(f4), Some(f6)) => {
                tokio::select! {
                    r = f4.recv_next() => r?,
                    r = f6.recv_next() => r?,
                }
            }
            (Some(f4), None) => f4.recv_next().await?,
            (None, Some(f6)) => f6.recv_next().await?,
            (None, None) => {
                return Err(io::Error::new(
                    io::ErrorKind::NotConnected,
                    "faketcp: no listener bound",
                ));
            }
        };
        let n = item.data.len().min(buf.len());
        buf[..n].copy_from_slice(&item.data[..n]);
        Ok((n, item.peer, item.at, item.most))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_test_family(on_doubt: Option<DoubtHandler>) -> (Arc<FamilyListener>, SocketAddr) {
        let dummy_udp = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        dummy_udp.set_nonblocking(true).unwrap();
        let raw_fd = OwnedFd::from(dummy_udp);
        let ear = open_kernel_ear("127.0.0.1:0".parse().unwrap(), None).unwrap();
        let mut local_storage: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
        let mut local_len = std::mem::size_of::<libc::sockaddr_storage>() as libc::socklen_t;
        assert_eq!(
            unsafe {
                libc::getsockname(
                    ear.as_raw_fd(),
                    &mut local_storage as *mut _ as *mut libc::sockaddr,
                    &mut local_len,
                )
            },
            0
        );
        let listen_addr = decode_sockaddr(&local_storage).unwrap();
        let mut ears = HashMap::new();
        ears.insert(
            listen_addr.port(),
            Arc::new(unsafe { AsyncFd::register(ear) }.unwrap()),
        );
        let raw = Arc::new(RawSock {
            fd: unsafe { AsyncFd::register(raw_fd) }.unwrap(),
            ipv6: false,
            ports: vec![listen_addr.port()],
        });
        let fam = Arc::new(FamilyListener {
            raw,
            ears,
            state: SyncMutex::new(FamilyState {
                peers: HashMap::new(),
                early: VecDeque::new(),
            }),
            on_doubt,
            rx_buf: AsyncMutex::new(vec![0u8; IPV6_HDR_LEN + RECV_BUF_LEN]),
            ready_queue: SyncMutex::new(VecDeque::new()),
            ready_notify: Notify::new(),
            tasks: SyncMutex::new(Vec::new()),
        });
        (fam, listen_addr)
    }

    #[tokio::test]
    async fn taking_over_does_not_deadlock_with_a_pending_reconnect() {
        let (fam, listen_addr) = make_test_family(None);
        let cli = std::net::TcpStream::connect(listen_addr).unwrap();
        let from = cli.local_addr().unwrap();
        fam.state
            .lock()
            .peers
            .insert(from, Arc::new(PeerEntry::new(from, listen_addr)));

        let (tx, rx) = std::sync::mpsc::channel();
        let worker = Arc::clone(&fam);
        std::thread::spawn(move || {
            worker.mark_mine(from);
            worker.hear_port(listen_addr.port());
            let _ = tx.send(());
        });
        rx.recv_timeout(Duration::from_secs(5)).unwrap();
        let peer = fam.lookup_peer(from).unwrap();
        assert!(peer.inner.lock().fd.is_some());
    }

    #[tokio::test]
    async fn bare_packets_never_enter_peers_or_doubt_and_early_client_segment_is_delivered() {
        let doubt_calls = Arc::new(AtomicUsize::new(0));
        let dc = Arc::clone(&doubt_calls);
        let handler: DoubtHandler = Arc::new(move |_tok, _from, _give| {
            dc.fetch_add(1, Ordering::AcqRel);
        });
        let (fam, listen_addr) = make_test_family(Some(handler));

        for i in 0..(MAX_PEERS + 100) {
            let spoof_ip = IpAddr::V4(Ipv4Addr::new(198, 51, (i >> 8) as u8, (i & 0xff) as u8));
            let spoof_port = 20000 + (i as u16 % 30000);
            let pkt = build_packet(&Segment {
                src_ip: spoof_ip,
                dst_ip: listen_addr.ip(),
                src_port: spoof_port,
                dst_port: listen_addr.port(),
                seq: 1000,
                ack: 1,
                flags: FLAG_ACK,
                window: 65535,
                ttl: 64,
                id: 1,
                label: 0,
                options: &[],
                payload: b"GET / HTTP/1.1\r\n\r\n",
                whole_tcp: &[],
            })
            .unwrap();
            fam.on_raw_packet(&pkt);
            fam.mark_strange(SocketAddr::new(spoof_ip, spoof_port));
        }

        assert!(fam.state.lock().peers.is_empty());
        assert!(fam.ready_queue.lock().is_empty());
        assert_eq!(doubt_calls.load(Ordering::Acquire), 0);
        assert!(fam.state.lock().early.len() <= MAX_EARLY_SEGS);

        let helper = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let _cli = std::net::TcpStream::connect(helper.local_addr().unwrap()).unwrap();
        let (accepted_srv, client_addr) = helper.accept().unwrap();
        accepted_srv.set_nonblocking(true).unwrap();

        let hello_seg = b"\x16\x03\x01\x00\x05hello";
        let early_pkt = build_packet(&Segment {
            src_ip: client_addr.ip(),
            dst_ip: listen_addr.ip(),
            src_port: client_addr.port(),
            dst_port: listen_addr.port(),
            seq: 5000,
            ack: 1,
            flags: FLAG_ACK,
            window: 65535,
            ttl: 64,
            id: 2,
            label: 0,
            options: &[],
            payload: hello_seg,
            whole_tcp: &[],
        })
        .unwrap();
        fam.on_raw_packet(&early_pkt);
        assert!(!fam.state.lock().peers.contains_key(&client_addr));
        assert!(fam.ready_queue.lock().is_empty());

        let recv_task = tokio::spawn({
            let fam = Arc::clone(&fam);
            async move { fam.recv_next().await.unwrap() }
        });
        tokio::task::yield_now().await;

        fam.register_accepted(OwnedFd::from(accepted_srv), client_addr, listen_addr);
        let item = tokio::time::timeout(Duration::from_secs(1), recv_task)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(item.peer, client_addr);
        assert_eq!(item.data, hello_seg);
    }

    #[tokio::test]
    async fn take_over_closed_socket_and_evict_oldest_reclaim_fds_and_slots() {
        let (fam, listen_addr) = make_test_family(None);

        let helper = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let cli = std::net::TcpStream::connect(helper.local_addr().unwrap()).unwrap();
        let (accepted_srv, client_addr) = helper.accept().unwrap();
        accepted_srv.set_nonblocking(true).unwrap();

        let linger = libc::linger {
            l_onoff: 1,
            l_linger: 0,
        };
        unsafe {
            let _ = libc::setsockopt(
                cli.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_LINGER,
                (&linger as *const libc::linger).cast::<libc::c_void>(),
                std::mem::size_of::<libc::linger>() as libc::socklen_t,
            );
        }
        drop(cli);
        std::thread::sleep(Duration::from_millis(10));

        fam.register_accepted(OwnedFd::from(accepted_srv), client_addr, listen_addr);
        let peer_ref = fam.lookup_peer(client_addr).unwrap();
        fam.mark_mine(client_addr);

        assert_eq!(peer_ref.state.load(Ordering::Acquire), PEER_GONE);
        assert!(peer_ref.inner.lock().fd.is_none());
        assert!(fam.lookup_peer(client_addr).is_none());

        let a_ours: SocketAddr = "127.0.0.1:41001".parse().unwrap();
        let a_sys: SocketAddr = "127.0.0.1:41002".parse().unwrap();
        let a_gone: SocketAddr = "127.0.0.1:41003".parse().unwrap();
        let p_ours = Arc::new(PeerEntry::new(a_ours, listen_addr));
        p_ours.state.store(PEER_OURS, Ordering::Release);
        p_ours.heard_ns.store(10, Ordering::Release);
        let p_sys = Arc::new(PeerEntry::new(a_sys, listen_addr));
        p_sys.state.store(PEER_THE_SYSTEMS, Ordering::Release);
        p_sys.heard_ns.store(20, Ordering::Release);
        let p_gone = Arc::new(PeerEntry::new(a_gone, listen_addr));
        p_gone.state.store(PEER_GONE, Ordering::Release);
        p_gone.heard_ns.store(30, Ordering::Release);

        {
            let mut st = fam.state.lock();
            st.peers.insert(a_ours, Arc::clone(&p_ours));
            st.peers.insert(a_sys, Arc::clone(&p_sys));
            st.peers.insert(a_gone, Arc::clone(&p_gone));

            assert!(FamilyListener::evict_oldest(&mut st));
            assert!(!st.peers.contains_key(&a_gone));
            assert!(FamilyListener::evict_oldest(&mut st));
            assert!(!st.peers.contains_key(&a_sys));
            assert!(FamilyListener::evict_oldest(&mut st));
            assert!(!st.peers.contains_key(&a_ours));
        }

        let cli2 = std::net::TcpStream::connect(helper.local_addr().unwrap()).unwrap();
        let (srv2, addr2) = helper.accept().unwrap();
        srv2.set_nonblocking(true).unwrap();
        fam.register_accepted(OwnedFd::from(srv2), addr2, listen_addr);
        let p2 = fam.lookup_peer(addr2).unwrap();
        p2.state.store(PEER_OURS, Ordering::Release);
        fam.drop_owned_peer(addr2);
        assert!(p2.inner.lock().fd.is_none());
        assert!(fam.lookup_peer(addr2).is_none());
        drop(cli2);
    }

    #[test]
    fn bpf_port_filter_and_ipv6_pktinfo_cmsg_enforce_bounds() {
        let ok_ports: Vec<u16> = (0..120u16).map(|i| 10_000 + i * 2).collect();
        assert!(build_port_filter_prog(&ok_ports, false).is_ok());

        let too_many_single: Vec<u16> = (0..300u16).map(|i| 10_000 + i * 2).collect();
        let err = build_port_filter_prog(&too_many_single, false).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);

        let too_many_ranges: Vec<u16> = (0..140u16)
            .flat_map(|i| [10_000 + i * 4, 10_001 + i * 4])
            .collect();
        let err_ranges = build_port_filter_prog(&too_many_ranges, true).unwrap_err();
        assert_eq!(err_ranges.kind(), io::ErrorKind::InvalidInput);

        let mut cmsg_space = [0u64; 12];
        let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
        msg.msg_control = cmsg_space.as_mut_ptr().cast::<libc::c_void>();
        msg.msg_controllen = std::mem::size_of_val(&cmsg_space) as _;

        let expected = [
            0x26, 0x06, 0x47, 0x00, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x11, 0x11,
        ];
        unsafe {
            let hdr = libc::CMSG_FIRSTHDR(&msg);
            assert!(!hdr.is_null());
            (*hdr).cmsg_level = libc::IPPROTO_IPV6;
            (*hdr).cmsg_type = libc::IPV6_PKTINFO;
            (*hdr).cmsg_len =
                libc::CMSG_LEN(std::mem::size_of::<libc::in6_pktinfo>() as libc::c_uint) as _;
            let mut info: libc::in6_pktinfo = std::mem::zeroed();
            info.ipi6_addr.s6_addr = expected;
            std::ptr::write_unaligned(libc::CMSG_DATA(hdr).cast::<libc::in6_pktinfo>(), info);
        }
        assert_eq!(parse_ipv6_pktinfo_cmsg(&msg), Some(expected));

        msg.msg_flags = libc::MSG_CTRUNC;
        assert_eq!(parse_ipv6_pktinfo_cmsg(&msg), None);
        msg.msg_flags = 0;

        unsafe {
            let hdr = libc::CMSG_FIRSTHDR(&msg);
            (*hdr).cmsg_len =
                libc::CMSG_LEN((std::mem::size_of::<libc::in6_pktinfo>() - 1) as libc::c_uint) as _;
        }
        assert_eq!(parse_ipv6_pktinfo_cmsg(&msg), None);
    }
}
