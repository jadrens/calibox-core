//! Pure-Rust Linux/Android `NETLINK_ROUTE` client for FIB policy rules, routing tables,
//! local route/address discovery, and live network-change multicast monitoring.
//! Zero reliance on `iproute2` (`ip` binary) or stdout/stderr text parsing.

use std::{
    ffi::CString,
    fs, io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    os::fd::{AsRawFd, FromRawFd, OwnedFd},
    sync::atomic::{AtomicU32, Ordering},
};

use ipnet::{IpNet, Ipv4Net, Ipv6Net};

const NLMSG_NOOP: u16 = 0x1;
const NLMSG_ERROR: u16 = 0x2;
const NLMSG_DONE: u16 = 0x3;

const NLM_F_REQUEST: u16 = 0x001;
const NLM_F_ACK: u16 = 0x004;
const NLM_F_ROOT: u16 = 0x100;
const NLM_F_MATCH: u16 = 0x200;
const NLM_F_DUMP: u16 = NLM_F_ROOT | NLM_F_MATCH;
const NLM_F_EXCL: u16 = 0x200;
const NLM_F_CREATE: u16 = 0x400;
const NLM_F_REPLACE: u16 = 0x100;

const RTM_NEWADDR: u16 = 20;
const RTM_GETADDR: u16 = 22;
const RTM_NEWROUTE: u16 = 24;
const RTM_DELROUTE: u16 = 25;
const RTM_GETROUTE: u16 = 26;
const RTM_NEWRULE: u16 = 32;
const RTM_DELRULE: u16 = 33;
const RTM_GETRULE: u16 = 34;

const IFA_ADDRESS: u16 = 1;
const IFA_LOCAL: u16 = 2;

pub(crate) const RT_TABLE_DEFAULT: u32 = 253;
pub(crate) const RT_TABLE_MAIN: u32 = 254;
pub(crate) const RT_TABLE_LOCAL: u32 = 255;

const RTPROT_UNSPEC: u8 = 0;
const RTPROT_BOOT: u8 = 3;

const RT_SCOPE_UNIVERSE: u8 = 0;
const RT_SCOPE_LINK: u8 = 253;
const RT_SCOPE_NOWHERE: u8 = 255;

const RTN_UNICAST: u8 = 1;
const RTN_LOCAL: u8 = 2;
const RTN_BROADCAST: u8 = 3;
const RTN_ANYCAST: u8 = 4;
const RTN_MULTICAST: u8 = 5;
const RTN_UNREACHABLE: u8 = 7;
const RTN_THROW: u8 = 9;

const RTA_DST: u16 = 1;
const RTA_IIF: u16 = 3;
const RTA_OIF: u16 = 4;
const RTA_GATEWAY: u16 = 5;
const RTA_PRIORITY: u16 = 6;
const RTA_PREFSRC: u16 = 7;
const RTA_TABLE: u16 = 15;

const FR_ACT_TO_TBL: u8 = 1;
const FR_ACT_GOTO: u8 = 2;
const FR_ACT_NOP: u8 = 3;

const FIB_RULE_INVERT: u32 = 0x0000_0002;

const FRA_DST: u16 = 1;
const FRA_IIFNAME: u16 = 3;
const FRA_GOTO: u16 = 4;
const FRA_PRIORITY: u16 = 6;
const FRA_FWMARK: u16 = 10;
const FRA_SUPPRESS_PREFIXLEN: u16 = 14;
const FRA_TABLE: u16 = 15;
const FRA_FWMASK: u16 = 16;
const FRA_OIFNAME: u16 = 17;
const FRA_UID_RANGE: u16 = 20;
const FRA_IP_PROTO: u16 = 22;
const FRA_DPORT_RANGE: u16 = 24;

// Multicast groups for live route/address/link monitoring.
const RTMGRP_LINK: u32 = 0x1;
const RTMGRP_IPV4_IFADDR: u32 = 0x10;
const RTMGRP_IPV4_ROUTE: u32 = 0x40;
const RTMGRP_IPV6_IFADDR: u32 = 0x100;
const RTMGRP_IPV6_ROUTE: u32 = 0x400;

static SEQ: AtomicU32 = AtomicU32::new(1);

fn next_seq() -> u32 {
    SEQ.fetch_add(1, Ordering::Relaxed)
}

#[inline]
const fn nlmsg_align(len: usize) -> usize {
    (len + 3) & !3
}

pub(crate) fn if_index(name: &str) -> io::Result<u32> {
    let c_name = CString::new(name).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("invalid interface name {name:?}"),
        )
    })?;
    // SAFETY: c_name is a valid NUL-terminated string.
    let idx = unsafe { libc::if_nametoindex(c_name.as_ptr()) };
    if idx == 0 {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            format!("interface {name:?} not found"),
        ));
    }
    Ok(idx)
}

pub(crate) fn resolve_table_id(name: &str) -> io::Result<u32> {
    match name {
        "local" => return Ok(RT_TABLE_LOCAL),
        "main" => return Ok(RT_TABLE_MAIN),
        "default" => return Ok(RT_TABLE_DEFAULT),
        _ => {}
    }
    if let Ok(num) = name.parse::<u32>() {
        return Ok(num);
    }
    for path in [
        "/data/misc/net/rt_tables",
        "/etc/iproute2/rt_tables",
        "/system/etc/iproute2/rt_tables",
    ] {
        if let Ok(contents) = fs::read_to_string(path)
            && let Some(id) = parse_rt_tables(&contents, name)
        {
            return Ok(id);
        }
    }
    if name == "local_network" {
        return Ok(97);
    }
    Err(io::Error::new(
        io::ErrorKind::NotFound,
        format!("unknown routing table {name:?}"),
    ))
}

fn parse_rt_tables(contents: &str, target: &str) -> Option<u32> {
    for line in contents.lines() {
        let trimmed = line.split('#').next().unwrap_or("").trim();
        if trimmed.is_empty() {
            continue;
        }
        let mut parts = trimmed.split_ascii_whitespace();
        let id: u32 = parts.next()?.parse().ok()?;
        let name = parts.next()?;
        if name == target {
            return Some(id);
        }
    }
    None
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum RuleAction {
    Lookup(u32),
    Goto(u32),
    Nop,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct RuleSpec {
    pub family: u8,
    pub priority: u32,
    pub invert: bool,
    pub dst: Option<IpNet>,
    pub iifname: Option<String>,
    pub oifname: Option<String>,
    pub uid_range: Option<(u32, u32)>,
    pub fwmark: Option<(u32, Option<u32>)>,
    pub ipproto: Option<u8>,
    pub dport_range: Option<(u16, u16)>,
    pub suppress_prefixlen: Option<i32>,
    pub action: RuleAction,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum RouteKind {
    UnicastDev(u32),
    Throw,
    Unreachable,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct RouteSpec {
    pub family: u8,
    pub table: u32,
    pub dst: Option<IpNet>,
    pub kind: RouteKind,
}

pub(crate) fn put_attr(buf: &mut Vec<u8>, rta_type: u16, payload: &[u8]) {
    let rta_len = (4 + payload.len()) as u16;
    buf.extend_from_slice(&rta_len.to_ne_bytes());
    buf.extend_from_slice(&rta_type.to_ne_bytes());
    buf.extend_from_slice(payload);
    let pad = nlmsg_align(payload.len()) - payload.len();
    if pad > 0 {
        buf.resize(buf.len() + pad, 0);
    }
}

fn put_attr_u32(buf: &mut Vec<u8>, rta_type: u16, val: u32) {
    put_attr(buf, rta_type, &val.to_ne_bytes());
}

fn put_attr_str(buf: &mut Vec<u8>, rta_type: u16, s: &str) {
    let mut bytes = Vec::with_capacity(s.len() + 1);
    bytes.extend_from_slice(s.as_bytes());
    bytes.push(0);
    put_attr(buf, rta_type, &bytes);
}

struct AttrIter<'a> {
    rem: &'a [u8],
}

impl<'a> AttrIter<'a> {
    fn new(rem: &'a [u8]) -> Self {
        Self { rem }
    }
}

impl<'a> Iterator for AttrIter<'a> {
    type Item = (u16, &'a [u8]);

    fn next(&mut self) -> Option<Self::Item> {
        if self.rem.len() < 4 {
            return None;
        }
        let rta_len = u16::from_ne_bytes([self.rem[0], self.rem[1]]) as usize;
        let rta_type = u16::from_ne_bytes([self.rem[2], self.rem[3]]) & 0x3fff;
        if rta_len < 4 || rta_len > self.rem.len() {
            self.rem = &[];
            return None;
        }
        let payload = &self.rem[4..rta_len];
        let step = nlmsg_align(rta_len).min(self.rem.len());
        self.rem = &self.rem[step..];
        Some((rta_type, payload))
    }
}

pub(crate) struct NetlinkRoute {
    fd: OwnedFd,
}

impl NetlinkRoute {
    pub(crate) fn open() -> io::Result<Self> {
        // SAFETY: standard AF_NETLINK socket creation.
        let raw = unsafe {
            libc::socket(
                libc::AF_NETLINK,
                libc::SOCK_RAW | libc::SOCK_CLOEXEC,
                libc::NETLINK_ROUTE,
            )
        };
        if raw < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: raw is a newly opened descriptor owned exclusively here.
        let fd = unsafe { OwnedFd::from_raw_fd(raw) };

        let tv = libc::timeval {
            tv_sec: 2,
            tv_usec: 0,
        };
        // SAFETY: valid timeval on live socket.
        unsafe {
            libc::setsockopt(
                fd.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_RCVTIMEO,
                (&tv as *const libc::timeval).cast(),
                size_of::<libc::timeval>() as libc::socklen_t,
            );
        }

        // SAFETY: sockaddr_nl is plain C data safe to zero-init.
        let mut local: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
        local.nl_family = libc::AF_NETLINK as libc::sa_family_t;
        // SAFETY: binding kernel-assigned nl_pid.
        if unsafe {
            libc::bind(
                fd.as_raw_fd(),
                (&local as *const libc::sockaddr_nl).cast(),
                size_of::<libc::sockaddr_nl>() as libc::socklen_t,
            )
        } < 0
        {
            return Err(io::Error::last_os_error());
        }
        Ok(Self { fd })
    }

    fn send_and_ack(&self, msg: &mut [u8], seq: u32) -> io::Result<()> {
        let total = msg.len() as u32;
        msg[0..4].copy_from_slice(&total.to_ne_bytes());
        msg[8..12].copy_from_slice(&seq.to_ne_bytes());

        // SAFETY: sockaddr_nl targeting kernel (nl_pid = 0).
        let mut kernel: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
        kernel.nl_family = libc::AF_NETLINK as libc::sa_family_t;

        // SAFETY: fd is live and msg/kernel buffers are valid.
        let sent = unsafe {
            libc::sendto(
                self.fd.as_raw_fd(),
                msg.as_ptr().cast(),
                msg.len(),
                0,
                (&kernel as *const libc::sockaddr_nl).cast(),
                size_of::<libc::sockaddr_nl>() as libc::socklen_t,
            )
        };
        if sent < 0 {
            return Err(io::Error::last_os_error());
        }

        let mut rx = vec![0u8; 16384];
        loop {
            // SAFETY: fd is live and rx is valid writable memory.
            let n = unsafe { libc::recv(self.fd.as_raw_fd(), rx.as_mut_ptr().cast(), rx.len(), 0) };
            if n < 0 {
                let err = io::Error::last_os_error();
                if err.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                return Err(err);
            }
            let n = n as usize;
            let mut off = 0usize;
            while off + 16 <= n {
                let len = u32::from_ne_bytes(rx[off..off + 4].try_into().unwrap()) as usize;
                if len < 16 || off + len > n {
                    break;
                }
                let nl_type = u16::from_ne_bytes(rx[off + 4..off + 6].try_into().unwrap());
                let nl_seq = u32::from_ne_bytes(rx[off + 8..off + 12].try_into().unwrap());
                if nl_seq == seq {
                    if nl_type == NLMSG_ERROR {
                        if len < 20 {
                            return Err(io::Error::other("truncated NLMSG_ERROR"));
                        }
                        let code = i32::from_ne_bytes(rx[off + 16..off + 20].try_into().unwrap());
                        if code == 0 {
                            return Ok(());
                        }
                        return Err(io::Error::from_raw_os_error(-code));
                    }
                    if nl_type == NLMSG_DONE {
                        return Ok(());
                    }
                }
                off += nlmsg_align(len);
            }
        }
    }

    fn dump(&self, nl_type: u16, family: u8, hdr_len: usize) -> io::Result<Vec<(u16, Vec<u8>)>> {
        let seq = next_seq();
        let mut req = vec![0u8; 16 + hdr_len];
        req[4..6].copy_from_slice(&nl_type.to_ne_bytes());
        let flags = NLM_F_REQUEST | NLM_F_DUMP;
        req[6..8].copy_from_slice(&flags.to_ne_bytes());
        req[16] = family;
        let total = req.len() as u32;
        req[0..4].copy_from_slice(&total.to_ne_bytes());
        req[8..12].copy_from_slice(&seq.to_ne_bytes());

        // SAFETY: sockaddr_nl targeting kernel.
        let mut kernel: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
        kernel.nl_family = libc::AF_NETLINK as libc::sa_family_t;

        // SAFETY: fd is live and req/kernel are valid.
        let sent = unsafe {
            libc::sendto(
                self.fd.as_raw_fd(),
                req.as_ptr().cast(),
                req.len(),
                0,
                (&kernel as *const libc::sockaddr_nl).cast(),
                size_of::<libc::sockaddr_nl>() as libc::socklen_t,
            )
        };
        if sent < 0 {
            return Err(io::Error::last_os_error());
        }

        let mut out = Vec::new();
        let mut rx = vec![0u8; 65536];
        loop {
            // SAFETY: fd is live and rx is valid writable memory.
            let n = unsafe { libc::recv(self.fd.as_raw_fd(), rx.as_mut_ptr().cast(), rx.len(), 0) };
            if n < 0 {
                let err = io::Error::last_os_error();
                if err.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                return Err(err);
            }
            let n = n as usize;
            if n == 0 {
                break;
            }
            let mut off = 0usize;
            while off + 16 <= n {
                let len = u32::from_ne_bytes(rx[off..off + 4].try_into().unwrap()) as usize;
                if len < 16 || off + len > n {
                    break;
                }
                let msg_type = u16::from_ne_bytes(rx[off + 4..off + 6].try_into().unwrap());
                let msg_seq = u32::from_ne_bytes(rx[off + 8..off + 12].try_into().unwrap());
                if msg_seq == seq {
                    if msg_type == NLMSG_DONE {
                        return Ok(out);
                    }
                    if msg_type == NLMSG_ERROR {
                        if len < 20 {
                            return Err(io::Error::other("truncated NLMSG_ERROR in dump"));
                        }
                        let code = i32::from_ne_bytes(rx[off + 16..off + 20].try_into().unwrap());
                        if code == 0 {
                            return Ok(out);
                        }
                        return Err(io::Error::from_raw_os_error(-code));
                    }
                    if msg_type != NLMSG_NOOP {
                        out.push((msg_type, rx[off + 16..off + len].to_vec()));
                    }
                }
                off += nlmsg_align(len);
            }
        }
        Ok(out)
    }

    fn encode_rule(&self, nl_type: u16, flags: u16, spec: &RuleSpec) -> Vec<u8> {
        let mut msg = Vec::with_capacity(128);
        msg.resize(16 + 12, 0);
        msg[4..6].copy_from_slice(&nl_type.to_ne_bytes());
        msg[6..8].copy_from_slice(&flags.to_ne_bytes());

        // struct fib_rule_hdr (12 bytes at offset 16..28)
        msg[16] = spec.family;
        msg[17] = spec.dst.map_or(0, |d| d.prefix_len());
        msg[18] = 0; // src_len
        msg[19] = 0; // tos
        let (table_hdr, action, table_attr, goto_attr) = match spec.action {
            RuleAction::Lookup(tbl) => (
                if tbl < 256 { tbl as u8 } else { 0 },
                FR_ACT_TO_TBL,
                Some(tbl),
                None,
            ),
            RuleAction::Goto(target) => (0, FR_ACT_GOTO, None, Some(target)),
            RuleAction::Nop => (0, FR_ACT_NOP, None, None),
        };
        msg[20] = table_hdr;
        msg[23] = action;
        let rule_flags: u32 = if spec.invert { FIB_RULE_INVERT } else { 0 };
        msg[24..28].copy_from_slice(&rule_flags.to_ne_bytes());

        put_attr_u32(&mut msg, FRA_PRIORITY, spec.priority);
        if let Some(dst) = spec.dst {
            match dst.addr() {
                IpAddr::V4(v4) => put_attr(&mut msg, FRA_DST, &v4.octets()),
                IpAddr::V6(v6) => put_attr(&mut msg, FRA_DST, &v6.octets()),
            }
        }
        if let Some(iif) = &spec.iifname {
            put_attr_str(&mut msg, FRA_IIFNAME, iif);
        }
        if let Some(oif) = &spec.oifname {
            put_attr_str(&mut msg, FRA_OIFNAME, oif);
        }
        if let Some((start, end)) = spec.uid_range {
            let mut range = [0u8; 8];
            range[0..4].copy_from_slice(&start.to_ne_bytes());
            range[4..8].copy_from_slice(&end.to_ne_bytes());
            put_attr(&mut msg, FRA_UID_RANGE, &range);
        }
        if let Some((mark, mask)) = spec.fwmark {
            put_attr_u32(&mut msg, FRA_FWMARK, mark);
            if let Some(mask) = mask {
                put_attr_u32(&mut msg, FRA_FWMASK, mask);
            }
        }
        if let Some(proto) = spec.ipproto {
            put_attr(&mut msg, FRA_IP_PROTO, &[proto]);
        }
        if let Some((start, end)) = spec.dport_range {
            let mut ports = [0u8; 4];
            ports[0..2].copy_from_slice(&start.to_ne_bytes());
            ports[2..4].copy_from_slice(&end.to_ne_bytes());
            put_attr(&mut msg, FRA_DPORT_RANGE, &ports);
        }
        if let Some(prefixlen) = spec.suppress_prefixlen {
            put_attr(&mut msg, FRA_SUPPRESS_PREFIXLEN, &prefixlen.to_ne_bytes());
        }
        if let Some(tbl) = table_attr
            && tbl >= 256
        {
            put_attr_u32(&mut msg, FRA_TABLE, tbl);
        }
        if let Some(target) = goto_attr {
            put_attr_u32(&mut msg, FRA_GOTO, target);
        }
        msg
    }

    pub(crate) fn add_rule(&self, spec: &RuleSpec) -> io::Result<()> {
        let mut msg = self.encode_rule(
            RTM_NEWRULE,
            NLM_F_REQUEST | NLM_F_ACK | NLM_F_EXCL | NLM_F_CREATE,
            spec,
        );
        self.send_and_ack(&mut msg, next_seq())
    }

    pub(crate) fn del_rule(&self, spec: &RuleSpec) -> io::Result<()> {
        let mut msg = self.encode_rule(RTM_DELRULE, NLM_F_REQUEST | NLM_F_ACK, spec);
        self.send_and_ack(&mut msg, next_seq())
    }

    pub(crate) fn purge_rules_by_priorities(
        &self,
        family: u8,
        reserved: &[u32],
    ) -> io::Result<usize> {
        let dumped = self.dump(RTM_GETRULE, family, 12)?;
        let mut removed = 0usize;
        for (msg_type, payload) in dumped {
            if msg_type != RTM_NEWRULE || payload.len() < 12 {
                continue;
            }
            let mut prio = None;
            for (attr_type, val) in AttrIter::new(&payload[12..]) {
                if attr_type == FRA_PRIORITY && val.len() == 4 {
                    prio = Some(u32::from_ne_bytes(val.try_into().unwrap()));
                    break;
                }
            }
            let Some(p) = prio else { continue };
            if !reserved.contains(&p) {
                continue;
            }
            // Replay exact rule payload into RTM_DELRULE so goto/uidrange/fwmark rules delete cleanly.
            let mut del = Vec::with_capacity(16 + payload.len());
            del.resize(16, 0);
            del[4..6].copy_from_slice(&RTM_DELRULE.to_ne_bytes());
            let flags = NLM_F_REQUEST | NLM_F_ACK;
            del[6..8].copy_from_slice(&flags.to_ne_bytes());
            del.extend_from_slice(&payload);
            match self.send_and_ack(&mut del, next_seq()) {
                Ok(()) => removed += 1,
                Err(err) if err.raw_os_error() == Some(libc::ENOENT) => {}
                Err(err) => return Err(err),
            }
        }
        Ok(removed)
    }

    fn encode_route(&self, nl_type: u16, flags: u16, spec: &RouteSpec, is_del: bool) -> Vec<u8> {
        let mut msg = Vec::with_capacity(96);
        msg.resize(16 + 12, 0);
        msg[4..6].copy_from_slice(&nl_type.to_ne_bytes());
        msg[6..8].copy_from_slice(&flags.to_ne_bytes());

        // struct rtmsg (12 bytes at offset 16..28)
        msg[16] = spec.family;
        msg[17] = spec.dst.map_or(0, |d| d.prefix_len());
        msg[18] = 0;
        msg[19] = 0;
        msg[20] = if spec.table < 256 {
            spec.table as u8
        } else {
            0
        };
        msg[21] = if is_del { RTPROT_UNSPEC } else { RTPROT_BOOT };
        let (scope, rtn_type, oif) = match spec.kind {
            RouteKind::UnicastDev(ifindex) => (
                if is_del {
                    RT_SCOPE_NOWHERE
                } else if spec.family == libc::AF_INET as u8 {
                    RT_SCOPE_LINK
                } else {
                    RT_SCOPE_UNIVERSE
                },
                RTN_UNICAST,
                Some(ifindex),
            ),
            RouteKind::Throw => (
                if is_del {
                    RT_SCOPE_NOWHERE
                } else {
                    RT_SCOPE_UNIVERSE
                },
                RTN_THROW,
                None,
            ),
            RouteKind::Unreachable => (
                if is_del {
                    RT_SCOPE_NOWHERE
                } else {
                    RT_SCOPE_UNIVERSE
                },
                RTN_UNREACHABLE,
                None,
            ),
        };
        msg[22] = scope;
        msg[23] = rtn_type;

        if spec.table >= 256 {
            put_attr_u32(&mut msg, RTA_TABLE, spec.table);
        }
        match spec.dst {
            Some(IpNet::V4(v4)) => put_attr(&mut msg, RTA_DST, &v4.network().octets()),
            Some(IpNet::V6(v6)) => put_attr(&mut msg, RTA_DST, &v6.network().octets()),
            None => {
                // Match iproute2 behavior: include zeroed RTA_DST on /0 default routes (required for IPv6 unreachable default).
                if spec.family == libc::AF_INET6 as u8 {
                    put_attr(&mut msg, RTA_DST, &[0u8; 16]);
                } else {
                    put_attr(&mut msg, RTA_DST, &[0u8; 4]);
                }
            }
        }
        if let Some(ifindex) = oif {
            put_attr_u32(&mut msg, RTA_OIF, ifindex);
        }
        msg
    }

    pub(crate) fn add_route(&self, spec: &RouteSpec) -> io::Result<()> {
        let mut msg = self.encode_route(
            RTM_NEWROUTE,
            NLM_F_REQUEST | NLM_F_ACK | NLM_F_CREATE | NLM_F_REPLACE,
            spec,
            false,
        );
        self.send_and_ack(&mut msg, next_seq())
    }

    pub(crate) fn del_route(&self, spec: &RouteSpec) -> io::Result<()> {
        let mut msg = self.encode_route(RTM_DELROUTE, NLM_F_REQUEST | NLM_F_ACK, spec, true);
        match self.send_and_ack(&mut msg, next_seq()) {
            Ok(()) => Ok(()),
            Err(err)
                if matches!(
                    err.raw_os_error(),
                    Some(libc::ESRCH | libc::ENOENT | libc::ENODEV)
                ) =>
            {
                Ok(())
            }
            Err(err) => Err(err),
        }
    }

    pub(crate) fn flush_table(&self, family: u8, table_id: u32) -> io::Result<usize> {
        let dumped = match self.dump(RTM_GETROUTE, family, 12) {
            Ok(d) => d,
            Err(err)
                if matches!(
                    err.raw_os_error(),
                    Some(libc::ENOENT | libc::EAFNOSUPPORT | libc::EOPNOTSUPP)
                ) =>
            {
                return Ok(0);
            }
            Err(err) => return Err(err),
        };
        let mut flushed = 0usize;
        for (msg_type, payload) in dumped {
            if msg_type != RTM_NEWROUTE || payload.len() < 12 {
                continue;
            }
            let rtm_table = payload[4] as u32;
            let mut eff_table = rtm_table;
            for (attr_type, val) in AttrIter::new(&payload[12..]) {
                if attr_type == RTA_TABLE && val.len() == 4 {
                    eff_table = u32::from_ne_bytes(val.try_into().unwrap());
                    break;
                }
            }
            if eff_table != table_id {
                continue;
            }
            let mut del = Vec::with_capacity(16 + payload.len());
            del.resize(16, 0);
            del[4..6].copy_from_slice(&RTM_DELROUTE.to_ne_bytes());
            let flags = NLM_F_REQUEST | NLM_F_ACK;
            del[6..8].copy_from_slice(&flags.to_ne_bytes());
            del.extend_from_slice(&payload[..12]);
            for (attr_type, val) in AttrIter::new(&payload[12..]) {
                if matches!(
                    attr_type,
                    RTA_DST
                        | RTA_OIF
                        | RTA_IIF
                        | RTA_GATEWAY
                        | RTA_PRIORITY
                        | RTA_PREFSRC
                        | RTA_TABLE
                ) {
                    put_attr(&mut del, attr_type, val);
                }
            }
            match self.send_and_ack(&mut del, next_seq()) {
                Ok(()) => flushed += 1,
                Err(err)
                    if matches!(
                        err.raw_os_error(),
                        Some(libc::ESRCH | libc::ENOENT | libc::ENODEV)
                    ) => {}
                Err(err) => return Err(err),
            }
        }
        Ok(flushed)
    }

    pub(crate) fn discover_local_routes(
        &self,
        tun_device: &str,
        ipv6: bool,
        tables: &[u32],
        fake_ip_ranges: &[IpNet],
    ) -> io::Result<Vec<IpNet>> {
        let family = if ipv6 {
            libc::AF_INET6 as u8
        } else {
            libc::AF_INET as u8
        };
        let dumped = self.dump(RTM_GETROUTE, family, 12)?;
        let tun_idx = if_index(tun_device).ok();
        let lo_idx = if_index("lo").ok();
        let default_fake = IpNet::V4(Ipv4Net::new(Ipv4Addr::new(198, 18, 0, 0), 15).unwrap());
        let active_fakes: &[IpNet] = if fake_ip_ranges.is_empty() {
            std::slice::from_ref(&default_fake)
        } else {
            fake_ip_ranges
        };

        let mut out = Vec::new();
        for (msg_type, payload) in dumped {
            if msg_type != RTM_NEWROUTE || payload.len() < 12 {
                continue;
            }
            if payload[0] != family {
                continue;
            }
            let dst_len = payload[1];
            if dst_len == 0 {
                continue;
            }
            let rtm_type = payload[7];
            if rtm_type != RTN_UNICAST {
                continue;
            }
            let mut eff_table = payload[4] as u32;
            let mut dst_ip: Option<IpAddr> = None;
            let mut oif: Option<u32> = None;
            for (attr_type, val) in AttrIter::new(&payload[12..]) {
                match attr_type {
                    RTA_TABLE if val.len() == 4 => {
                        eff_table = u32::from_ne_bytes(val.try_into().unwrap());
                    }
                    RTA_DST => {
                        if !ipv6 && val.len() == 4 {
                            let octets: [u8; 4] = val.try_into().unwrap();
                            dst_ip = Some(IpAddr::V4(Ipv4Addr::from(octets)));
                        } else if ipv6 && val.len() == 16 {
                            let octets: [u8; 16] = val.try_into().unwrap();
                            dst_ip = Some(IpAddr::V6(Ipv6Addr::from(octets)));
                        }
                    }
                    RTA_OIF if val.len() == 4 => {
                        oif = Some(u32::from_ne_bytes(val.try_into().unwrap()));
                    }
                    _ => {}
                }
            }
            if !tables.contains(&eff_table) {
                continue;
            }
            if let Some(idx) = oif
                && (Some(idx) == tun_idx || Some(idx) == lo_idx)
            {
                continue;
            }
            let Some(ip) = dst_ip else { continue };
            let net = match ip {
                IpAddr::V4(v4) => IpNet::V4(match Ipv4Net::new(v4, dst_len) {
                    Ok(n) => n.trunc(),
                    Err(_) => continue,
                }),
                IpAddr::V6(v6) => IpNet::V6(match Ipv6Net::new(v6, dst_len) {
                    Ok(n) => n.trunc(),
                    Err(_) => continue,
                }),
            };
            if active_fakes.iter().any(|fake| nets_overlap(*fake, net)) {
                continue;
            }
            if !out.contains(&net) {
                out.push(net);
            }
        }
        Ok(out)
    }

    pub(crate) fn discover_local_table_addresses(&self, ipv6: bool) -> io::Result<Vec<IpNet>> {
        let family = if ipv6 {
            libc::AF_INET6 as u8
        } else {
            libc::AF_INET as u8
        };
        let dumped = self.dump(RTM_GETROUTE, family, 12)?;
        let mut out = Vec::new();
        for (msg_type, payload) in dumped {
            if msg_type != RTM_NEWROUTE || payload.len() < 12 || payload[0] != family {
                continue;
            }
            let dst_len = payload[1];
            if dst_len == 0 {
                continue;
            }
            let rtm_type = payload[7];
            if !matches!(
                rtm_type,
                RTN_LOCAL | RTN_BROADCAST | RTN_ANYCAST | RTN_MULTICAST
            ) {
                continue;
            }
            let mut eff_table = payload[4] as u32;
            let mut dst_ip: Option<IpAddr> = None;
            for (attr_type, val) in AttrIter::new(&payload[12..]) {
                match attr_type {
                    RTA_TABLE if val.len() == 4 => {
                        eff_table = u32::from_ne_bytes(val.try_into().unwrap());
                    }
                    RTA_DST => {
                        if !ipv6 && val.len() == 4 {
                            let octets: [u8; 4] = val.try_into().unwrap();
                            dst_ip = Some(IpAddr::V4(Ipv4Addr::from(octets)));
                        } else if ipv6 && val.len() == 16 {
                            let octets: [u8; 16] = val.try_into().unwrap();
                            dst_ip = Some(IpAddr::V6(Ipv6Addr::from(octets)));
                        }
                    }
                    _ => {}
                }
            }
            if eff_table != RT_TABLE_LOCAL {
                continue;
            }
            let Some(ip) = dst_ip else { continue };
            let net = match ip {
                IpAddr::V4(v4) => IpNet::V4(match Ipv4Net::new(v4, dst_len) {
                    Ok(n) => n.trunc(),
                    Err(_) => continue,
                }),
                IpAddr::V6(v6) => IpNet::V6(match Ipv6Net::new(v6, dst_len) {
                    Ok(n) => n.trunc(),
                    Err(_) => continue,
                }),
            };
            if !out.contains(&net) {
                out.push(net);
            }
        }
        Ok(out)
    }

    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    pub(crate) fn interface_addresses(&self, target_ifindex: u32) -> io::Result<Vec<IpNet>> {
        let dumped = self.dump(RTM_GETADDR, libc::AF_UNSPEC as u8, 8)?;
        let mut out = Vec::new();
        for (msg_type, payload) in dumped {
            if msg_type != RTM_NEWADDR || payload.len() < 8 {
                continue;
            }
            let family = payload[0] as libc::c_int;
            let prefix_len = payload[1];
            let ifindex = u32::from_ne_bytes(payload[4..8].try_into().unwrap());
            if ifindex != target_ifindex {
                continue;
            }
            let mut ifa_addr: Option<IpAddr> = None;
            let mut ifa_local: Option<IpAddr> = None;
            for (attr_type, val) in AttrIter::new(&payload[8..]) {
                match attr_type {
                    IFA_ADDRESS => {
                        if family == libc::AF_INET && val.len() == 4 {
                            let octets: [u8; 4] = val.try_into().unwrap();
                            ifa_addr = Some(IpAddr::V4(Ipv4Addr::from(octets)));
                        } else if family == libc::AF_INET6 && val.len() == 16 {
                            let octets: [u8; 16] = val.try_into().unwrap();
                            ifa_addr = Some(IpAddr::V6(Ipv6Addr::from(octets)));
                        }
                    }
                    IFA_LOCAL => {
                        if family == libc::AF_INET && val.len() == 4 {
                            let octets: [u8; 4] = val.try_into().unwrap();
                            ifa_local = Some(IpAddr::V4(Ipv4Addr::from(octets)));
                        } else if family == libc::AF_INET6 && val.len() == 16 {
                            let octets: [u8; 16] = val.try_into().unwrap();
                            ifa_local = Some(IpAddr::V6(Ipv6Addr::from(octets)));
                        }
                    }
                    _ => {}
                }
            }
            let Some(ip) = ifa_local.or(ifa_addr) else {
                continue;
            };
            if let Ok(net) = IpNet::new(ip, prefix_len)
                && !out.contains(&net)
            {
                out.push(net);
            }
        }
        Ok(out)
    }
}

pub(crate) fn nets_overlap(a: IpNet, b: IpNet) -> bool {
    match (a, b) {
        (IpNet::V4(a), IpNet::V4(b)) => a.contains(&b.network()) || b.contains(&a.network()),
        (IpNet::V6(a), IpNet::V6(b)) => a.contains(&b.network()) || b.contains(&a.network()),
        _ => false,
    }
}

/// Open a non-blocking `NETLINK_ROUTE` multicast listener subscribed to link, address, and route events.
pub(crate) fn open_route_monitor() -> io::Result<tokio::io::unix::AsyncFd<OwnedFd>> {
    // SAFETY: standard non-blocking netlink route socket.
    let raw = unsafe {
        libc::socket(
            libc::AF_NETLINK,
            libc::SOCK_RAW | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC,
            libc::NETLINK_ROUTE,
        )
    };
    if raw < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: raw is freshly created and uniquely owned.
    let fd = unsafe { OwnedFd::from_raw_fd(raw) };

    // SAFETY: sockaddr_nl is plain C struct.
    let mut local: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
    local.nl_family = libc::AF_NETLINK as libc::sa_family_t;
    local.nl_groups = RTMGRP_LINK
        | RTMGRP_IPV4_IFADDR
        | RTMGRP_IPV4_ROUTE
        | RTMGRP_IPV6_IFADDR
        | RTMGRP_IPV6_ROUTE;
    // SAFETY: bind multicast groups on live socket.
    if unsafe {
        libc::bind(
            fd.as_raw_fd(),
            (&local as *const libc::sockaddr_nl).cast(),
            size_of::<libc::sockaddr_nl>() as libc::socklen_t,
        )
    } < 0
    {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `fd` is an `OwnedFd` exclusively owned by `AsyncFd` for its entire lifetime.
    Ok(unsafe { tokio::io::unix::AsyncFd::register(fd) }?)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn uapi_constants_match_linux_headers() {
        assert_eq!(FR_ACT_TO_TBL, 1);
        assert_eq!(FR_ACT_GOTO, 2);
        assert_eq!(FR_ACT_NOP, 3);
        assert_eq!(RT_SCOPE_UNIVERSE, 0);
        assert_eq!(RT_SCOPE_LINK, 253);
        assert_eq!(RT_SCOPE_NOWHERE, 255);
    }
}
