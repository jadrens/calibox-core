use std::collections::HashMap;
use std::ffi::CStr;
use std::fs;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant, SystemTime};

/// Find the executable that owns a local TCP or UDP source socket.
///
/// Queries the kernel directly via `NETLINK_SOCK_DIAG` (falling back to procfs
/// only if `NETLINK_SOCK_DIAG` is blocked by sandbox policy) and looks for the
/// socket in `/proc/<pid>/fd`, first of the processes found by recent lookups.
pub fn process(source: SocketAddr, network: &str) -> Option<PathBuf> {
    socket_owner(source, None, network, true)?.path
}

/// The kernel can expose the socket UID even when the process directory is private.
#[derive(Debug)]
pub struct SocketOwner {
    pub uid: u32,
    /// Always `None` on Android, where the name identifies the app.
    pub path: Option<PathBuf>,
    pub name: Option<String>,
    /// Effective group of the process.
    pub gid: Option<u32>,
    /// `SO_MARK` of the socket. Needs `CAP_NET_ADMIN`.
    pub mark: Option<u32>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Socket {
    inode: u64,
    uid: u32,
    mark: u32,
}

const NETLINK_SOCK_DIAG: libc::c_int = 4;
/// Older request whose dump covers both address families of TCP in one pass.
const TCPDIAG_GETSOCK: u16 = 18;
const SOCK_DIAG_BY_FAMILY: u16 = 20;
const INET_DIAG_MARK: u16 = 15;
const NLMSG_ERROR: u16 = 0x2;
const NLMSG_DONE: u16 = 0x3;
const NLM_F_REQUEST: u16 = 0x001;
const NLM_F_DUMP: u16 = 0x300;

// Linux TCP states matching `"0A" | "06" | "07"` in `/proc/net/tcp*`.
const TCP_TIME_WAIT: u8 = 6;
const TCP_CLOSE: u8 = 7;
const TCP_LISTEN: u8 = 10;
const TCP_BOUND_INACTIVE: u8 = 13;
/// Without the unwanted states the kernel skips its tables of listening and of bound sockets.
const TCP_STATES: u32 =
    !(1 << TCP_TIME_WAIT | 1 << TCP_CLOSE | 1 << TCP_LISTEN | 1 << TCP_BOUND_INACTIVE);

static DIAG_DENIED: AtomicBool = AtomicBool::new(false);
static DIAG_SEQ: AtomicU32 = AtomicU32::new(1);

/// A 32-bit netlink attribute, or 0.
fn attribute(mut data: &[u8], kind: u16) -> u32 {
    while data.len() >= 4 {
        let len = u16::from_ne_bytes([data[0], data[1]]) as usize;
        if len < 4 || len > data.len() {
            break;
        }
        if u16::from_ne_bytes([data[2], data[3]]) == kind && len == 8 {
            return u32::from_ne_bytes(data[4..8].try_into().unwrap());
        }
        data = data.get((len + 3) & !3..).unwrap_or_default();
    }
    0
}

/// `struct inet_diag_sockid` for a local port or a whole connection.
fn socket_id(port: u16, ends: Option<(SocketAddr, SocketAddr)>, interface: u32) -> [u8; 48] {
    let mut id = [0u8; 48];
    id[0..2].copy_from_slice(&port.to_be_bytes()); // idiag_sport
    if let Some((source, target)) = ends {
        let mut put = |at: usize, ip: IpAddr| match ip {
            IpAddr::V4(ip) => id[at..at + 4].copy_from_slice(&ip.octets()),
            IpAddr::V6(ip) => id[at..at + 16].copy_from_slice(&ip.octets()),
        };
        put(4, source.ip()); // idiag_src
        put(20, target.ip()); // idiag_dst
        id[2..4].copy_from_slice(&target.port().to_be_bytes()); // idiag_dport
    }
    id[36..40].copy_from_slice(&interface.to_ne_bytes()); // idiag_if
    id[40..48].fill(0xff); // INET_DIAG_NOCOOKIE
    id
}

/// Without the scope and flow label, and with IPv4-mapped addresses as IPv4.
fn canonical(addr: SocketAddr) -> SocketAddr {
    SocketAddr::new(addr.ip().to_canonical(), addr.port())
}

/// `struct inet_diag_msg` with canonical addresses.
struct Found {
    state: u8,
    source: SocketAddr,
    target: SocketAddr,
    socket: Socket,
}

impl Found {
    fn parse(data: &[u8]) -> Option<Self> {
        let (msg, attributes) = data.split_at_checked(72)?;
        let addr = |ip: usize, port: usize| {
            let ip = match msg[0] as libc::c_int {
                libc::AF_INET => IpAddr::from(<[u8; 4]>::try_from(&msg[ip..ip + 4]).unwrap()),
                libc::AF_INET6 => {
                    IpAddr::from(<[u8; 16]>::try_from(&msg[ip..ip + 16]).unwrap()).to_canonical()
                }
                _ => return None,
            };
            Some(SocketAddr::new(
                ip,
                u16::from_be_bytes([msg[port], msg[port + 1]]),
            ))
        };
        Some(Self {
            state: msg[1],
            source: addr(8, 4)?,
            target: addr(24, 6)?,
            socket: Socket {
                uid: u32::from_ne_bytes(msg[64..68].try_into().unwrap()),
                inode: u32::from_ne_bytes(msg[68..72].try_into().unwrap()) as u64,
                mark: attribute(attributes, INET_DIAG_MARK),
            },
        })
    }

    /// The socket, if a process can still have it open and it can have sent traffic.
    fn owned(&self, udp: bool) -> Option<Socket> {
        let closed = matches!(self.state, TCP_LISTEN | TCP_TIME_WAIT | TCP_CLOSE);
        ((udp || !closed) && self.socket.inode != 0).then_some(self.socket)
    }
}

struct DiagClient {
    fd: OwnedFd,
}

impl DiagClient {
    fn open() -> io::Result<Self> {
        // SAFETY: standard AF_NETLINK NETLINK_SOCK_DIAG raw socket.
        let raw = unsafe {
            libc::socket(
                libc::AF_NETLINK,
                libc::SOCK_RAW | libc::SOCK_CLOEXEC,
                NETLINK_SOCK_DIAG,
            )
        };
        if raw < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: raw is newly opened and owned uniquely here.
        let fd = unsafe { OwnedFd::from_raw_fd(raw) };

        let tv = libc::timeval {
            tv_sec: 0,
            tv_usec: 250_000,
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

        // SAFETY: sockaddr_nl is plain C struct safe to zero-init.
        let mut local: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
        local.nl_family = libc::AF_NETLINK as libc::sa_family_t;
        // SAFETY: bind kernel-assigned port id.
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

    /// Adds the sockets with the port of `source`. `AF_UNSPEC` is only valid for TCP.
    fn dump(
        &self,
        family: libc::c_int,
        protocol: u8,
        source: SocketAddr,
        udp: bool,
        candidates: &mut Candidates,
    ) -> io::Result<()> {
        let ip = source.ip().to_canonical();
        let id = socket_id(source.port(), None, 0);
        let states = if udp { u32::MAX } else { TCP_STATES };
        self.request(family, protocol, states, NLM_F_DUMP, &id, |found| {
            if found.source.port() == source.port()
                && let Some(socket) = found.owned(udp)
            {
                candidates.record(found.source.ip(), socket, ip, udp);
            }
        })
    }

    /// The kernel looks up the TCP connection in its hash table instead of walking it.
    fn exact(&self, source: SocketAddr, target: SocketAddr) -> Option<Socket> {
        let ends = (canonical(source), canonical(target));
        // The table for AF_INET also has the IPv4 connections of dual-stack sockets.
        let family = match ends {
            (SocketAddr::V4(_), SocketAddr::V4(_)) => libc::AF_INET,
            (SocketAddr::V6(_), SocketAddr::V6(_)) => libc::AF_INET6,
            _ => return None,
        };
        // A socket bound to an interface, as all link-local ones, only matches with its index.
        let scope = [source, target].iter().find_map(|addr| match addr {
            SocketAddr::V6(addr) => Some(addr.scope_id()).filter(|scope| *scope != 0),
            SocketAddr::V4(_) => None,
        });
        let id = socket_id(source.port(), Some(ends), scope.unwrap_or(0));
        let mut socket = None;
        self.request(family, libc::IPPROTO_TCP as u8, u32::MAX, 0, &id, |found| {
            // Without such a connection the kernel answers with a listener on the source port.
            if (found.source, found.target) == ends {
                socket = found.owned(false);
            }
        })
        .ok()?;
        socket
    }

    fn request(
        &self,
        family: libc::c_int,
        protocol: u8,
        states: u32,
        flags: u16,
        id: &[u8; 48],
        mut each: impl FnMut(Found),
    ) -> io::Result<()> {
        let seq = DIAG_SEQ.fetch_add(1, Ordering::Relaxed);
        let kind = if family == libc::AF_UNSPEC {
            TCPDIAG_GETSOCK
        } else {
            SOCK_DIAG_BY_FAMILY
        };

        // nlmsghdr (16 bytes) + inet_diag_req or inet_diag_req_v2 (56 bytes each) = 72 bytes.
        let mut req = [0u8; 72];
        req[0..4].copy_from_slice(&(72u32).to_ne_bytes());
        req[4..6].copy_from_slice(&kind.to_ne_bytes());
        req[6..8].copy_from_slice(&(NLM_F_REQUEST | flags).to_ne_bytes());
        req[8..12].copy_from_slice(&seq.to_ne_bytes());
        if kind == TCPDIAG_GETSOCK {
            req[20..68].copy_from_slice(id);
            req[68..72].copy_from_slice(&states.to_ne_bytes()); // idiag_states
        } else {
            req[16] = family as u8;
            req[17] = protocol;
            req[20..24].copy_from_slice(&states.to_ne_bytes()); // idiag_states
            req[24..72].copy_from_slice(id);
        }

        // SAFETY: sockaddr_nl targeting kernel (nl_pid = 0).
        let mut kernel: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
        kernel.nl_family = libc::AF_NETLINK as libc::sa_family_t;

        // SAFETY: fd is live and req/kernel are valid stack storage.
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

        let mut rx = [0u8; 16384];
        loop {
            // SAFETY: fd is live and rx is valid writable stack storage.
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
                        return Ok(());
                    }
                    if msg_type == NLMSG_ERROR {
                        if len < 20 {
                            return Err(io::Error::other("truncated NLMSG_ERROR in sock_diag"));
                        }
                        let code = i32::from_ne_bytes(rx[off + 16..off + 20].try_into().unwrap());
                        if code == 0 {
                            return Ok(());
                        }
                        return Err(io::Error::from_raw_os_error(-code));
                    }
                    if msg_type == kind && len >= 16 + 72 {
                        if let Some(found) = Found::parse(&rx[off + 16..off + len]) {
                            each(found);
                        }
                        if flags & NLM_F_DUMP == 0 {
                            return Ok(());
                        }
                    }
                }
                off += (len + 3) & !3;
            }
        }
        Ok(())
    }
}

thread_local! {
    static THREAD_DIAG: std::cell::RefCell<Option<DiagClient>> = const { std::cell::RefCell::new(None) };
}

fn query_sock_diag(
    source: SocketAddr,
    target: Option<SocketAddr>,
    protocol: u8,
    udp: bool,
) -> Option<Candidates> {
    with_sock_diag(|client| {
        let mut candidates = Candidates::default();
        if !udp
            && let Some(target) = target
            && let Some(socket) = client.exact(source, target)
        {
            candidates.exact = Some(socket);
            return Ok(candidates);
        }
        let mut dump = |family| client.dump(family, protocol, source, udp, &mut candidates);
        // An IPv4 socket cannot have an IPv6 source, and one request covers all of TCP.
        let single = if source.ip().to_canonical().is_ipv6() {
            Some(libc::AF_INET6)
        } else {
            (!udp).then_some(libc::AF_UNSPEC)
        };
        if single.is_some_and(|family| dump(family).is_ok()) {
            return Ok(candidates);
        }
        let r4 = dump(libc::AF_INET);
        let r6 = match dump(libc::AF_INET6) {
            Err(err)
                if matches!(
                    err.raw_os_error(),
                    Some(libc::EAFNOSUPPORT | libc::ENOENT | libc::EOPNOTSUPP)
                ) =>
            {
                Ok(())
            }
            result => result,
        };
        r4.and(r6).map(|()| candidates)
    })
}

/// `None` if the kernel does not answer such requests.
fn with_sock_diag<T>(ask: impl FnOnce(&DiagClient) -> io::Result<T>) -> Option<T> {
    if DIAG_DENIED.load(Ordering::Relaxed) {
        return None;
    }
    THREAD_DIAG.with(|cell| {
        let mut slot = cell.borrow_mut();
        if slot.is_none() {
            match DiagClient::open() {
                Ok(client) => *slot = Some(client),
                Err(err) => {
                    if matches!(
                        err.raw_os_error(),
                        Some(
                            libc::EPERM | libc::EACCES | libc::EPROTONOSUPPORT | libc::EAFNOSUPPORT
                        )
                    ) {
                        DIAG_DENIED.store(true, Ordering::Relaxed);
                    }
                    return None;
                }
            }
        }
        let res = { ask(slot.as_ref().unwrap()) };
        match res {
            Ok(found) => Some(found),
            Err(err) => {
                *slot = None;
                if matches!(
                    err.raw_os_error(),
                    Some(libc::EPERM | libc::EACCES | libc::EPROTONOSUPPORT | libc::ENOENT)
                ) {
                    DIAG_DENIED.store(true, Ordering::Relaxed);
                }
                None
            }
        }
    })
}

/// The answer of [`socket_owner`] if it takes only a few microseconds: the kernel finds the TCP
/// connection by both addresses, and a process that was found before has it. `None` means that the
/// full search is needed, which can take milliseconds.
#[cfg(target_os = "linux")]
pub fn socket_owner_quick(
    source: SocketAddr,
    target: SocketAddr,
    network: &str,
    inspect_process: bool,
) -> Option<SocketOwner> {
    if network != "tcp" || source.port() == 0 || source.ip().to_canonical().is_unspecified() {
        return None;
    }
    let socket = with_sock_diag(|client| Ok(client.exact(source, target)))??;
    if socket.inode == 0 {
        return None;
    }
    let mut info = SocketOwner {
        uid: socket.uid,
        path: None,
        name: None,
        gid: None,
        mark: Some(socket.mark).filter(|mark| *mark != 0),
    };
    let link = format!("socket:[{}]", socket.inode);
    (!inspect_process
        || known_process(
            socket.inode,
            socket.uid,
            &link,
            SEARCH_QUICK,
            &mut info,
            &mut Vec::new(),
        ))
    .then_some(info)
}

/// `source` and `target` are the local and the remote address of the socket. The target only
/// makes the search for TCP faster and more exact; a connection to a proxy has the proxy's
/// address, not the destination that the client asked for.
///
/// Skip the per-PID scan when only UID rules are present.
pub fn socket_owner(
    source: SocketAddr,
    target: Option<SocketAddr>,
    network: &str,
    inspect_process: bool,
) -> Option<SocketOwner> {
    let (protocol, udp, tables) = match network {
        "tcp" => (
            libc::IPPROTO_TCP as u8,
            false,
            ["/proc/net/tcp", "/proc/net/tcp6"],
        ),
        "udp" => (
            libc::IPPROTO_UDP as u8,
            true,
            ["/proc/net/udp", "/proc/net/udp6"],
        ),
        _ => return None,
    };

    let ip = source.ip().to_canonical();
    if source.port() == 0 || ip.is_unspecified() {
        return None;
    }

    let matches = if let Some(diag_matches) = query_sock_diag(source, target, protocol, udp) {
        diag_matches
    } else {
        #[cfg(target_os = "android")]
        let denied_flag = if udp {
            static PROC_UDP_DENIED: AtomicBool = AtomicBool::new(false);
            &PROC_UDP_DENIED
        } else {
            static PROC_TCP_DENIED: AtomicBool = AtomicBool::new(false);
            &PROC_TCP_DENIED
        };
        #[cfg(target_os = "android")]
        if denied_flag.load(Ordering::Relaxed) {
            return None;
        }

        let mut proc_matches = Candidates::default();
        #[cfg(target_os = "android")]
        let (mut any_ok, mut saw_denied) = (false, false);
        for table in tables {
            match fs::read_to_string(table) {
                Ok(contents) => {
                    #[cfg(target_os = "android")]
                    {
                        any_ok = true;
                    }
                    proc_matches.scan(&contents, source, udp);
                }
                Err(err) if err.kind() == io::ErrorKind::PermissionDenied => {
                    #[cfg(target_os = "android")]
                    {
                        saw_denied = true;
                    }
                    #[cfg(not(target_os = "android"))]
                    let _ = err;
                }
                Err(_) => {}
            }
        }
        #[cfg(target_os = "android")]
        if !any_ok && saw_denied {
            denied_flag.store(true, Ordering::Relaxed);
            return None;
        }
        proc_matches
    };

    let socket = matches.unique(ip)?;
    let mut info = SocketOwner {
        uid: socket.uid,
        path: None,
        name: None,
        gid: None,
        mark: Some(socket.mark).filter(|mark| *mark != 0),
    };
    if inspect_process {
        // The package identifies an app, and its primary group has the number of its UID.
        #[cfg(target_os = "android")]
        if is_app_uid(info.uid)
            && let Some(package) = android_package_for_uid(info.uid)
        {
            info.name = Some(package);
            info.gid = Some(info.uid);
            return Some(info);
        }
        populate_process(socket.inode, socket.uid, &mut info);
        #[cfg(target_os = "android")]
        if info.name.is_none() {
            info.name = android_package_for_uid(info.uid);
        }
    }
    Some(info)
}

// A UDP socket bound to a wildcard address can send from a concrete IP.
// Retain only unique matches at the most specific level.
#[derive(Default)]
struct Candidates {
    exact: Option<Socket>,
    wildcard: Option<Socket>,
    dual_stack_wildcard: Option<Socket>,
}

impl Candidates {
    fn record(&mut self, addr: IpAddr, socket: Socket, ip: IpAddr, udp: bool) {
        let slot = if addr == ip {
            &mut self.exact
        } else if udp && addr.is_unspecified() {
            if addr.is_ipv4() == ip.is_ipv4() {
                &mut self.wildcard
            } else if ip.is_ipv4() && addr.is_ipv6() {
                &mut self.dual_stack_wildcard
            } else {
                return;
            }
        } else {
            return;
        };
        // Kernel inode 0 is excluded by callers, so it denotes ambiguity.
        if slot.is_some_and(|previous| previous != socket) {
            *slot = Some(Socket { inode: 0, ..socket });
        } else {
            *slot = Some(socket);
        }
    }

    #[cfg_attr(test, allow(dead_code))]
    fn scan(&mut self, table: &str, source: SocketAddr, udp: bool) {
        let ip = source.ip().to_canonical();
        for line in table.lines() {
            let Some((addr, socket)) = socket(line, source.port(), udp) else {
                continue;
            };
            self.record(addr, socket, ip, udp);
        }
    }

    fn unique(&self, ip: IpAddr) -> Option<Socket> {
        if let Some(socket) = self.exact {
            return (socket.inode != 0).then_some(socket);
        }
        // A remote client can use the same port as an unrelated wildcard
        // socket on this machine. Require a local source before attributing it.
        let socket = if let Some(socket) = self.wildcard {
            (socket.inode != 0).then_some(socket)?
        } else {
            self.dual_stack_wildcard.filter(|s| s.inode != 0)?
        };
        let local = ip.is_loopback() || calibox_transport::net::is_local_ip(ip);
        local.then_some(socket)
    }
}

fn socket(line: &str, port: u16, udp: bool) -> Option<(IpAddr, Socket)> {
    let mut fields = line.split_ascii_whitespace();
    let (address, hex_port) = fields.nth(1)?.split_once(':')?;
    if u16::from_str_radix(hex_port, 16).ok()? != port {
        return None;
    }
    let state = fields.nth(1)?;
    if !udp && matches!(state, "0A" | "06" | "07") {
        return None; // LISTEN, TIME_WAIT, CLOSE
    }
    // After state: queues, timer, retransmits, UID, timeout, inode.
    let uid = fields.nth(3)?.parse().ok()?;
    let inode = fields.nth(1)?.parse().ok()?;
    if inode == 0 {
        return None;
    }
    Some((
        parse_ip(address)?.to_canonical(),
        Socket {
            inode,
            uid,
            mark: 0,
        },
    ))
}

// Linux prints each 32-bit word in host byte order, including in tcp6/udp6.
fn parse_ip(hex: &str) -> Option<IpAddr> {
    let word = |part| u32::from_str_radix(part, 16).ok().map(u32::to_ne_bytes);
    match hex.len() {
        8 => Some(Ipv4Addr::from(word(hex)?).into()),
        32 if hex.is_ascii() => {
            let mut bytes = [0; 16];
            for index in 0..4 {
                let start = index * 8;
                bytes[index * 4..index * 4 + 4].copy_from_slice(&word(&hex[start..start + 8])?);
            }
            Some(Ipv6Addr::from(bytes).into())
        }
        _ => None,
    }
}

const MAX_INODE_CACHE_ENTRIES: usize = 4096;

#[derive(Clone)]
struct CachedInodeOwner {
    fd_link_path: PathBuf,
    path: Option<PathBuf>,
    name: Option<String>,
    gid: Option<u32>,
}

fn inode_cache() -> &'static Mutex<HashMap<u64, CachedInodeOwner>> {
    static CACHE: OnceLock<Mutex<HashMap<u64, CachedInodeOwner>>> = OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(HashMap::new()))
}

/// A process that owned a socket. Never trusted: a hit needs the descriptor to have the inode.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Recent {
    /// Of the socket, like the one that the next lookup knows.
    uid: u32,
    pid: u32,
    fd: u32,
}

const MAX_RECENT: usize = 64;

/// How many of the recent processes to check, and how many descriptors of each. A new socket is
/// mostly close to the last one, so a short look at many processes comes first.
const SEARCH_RECENT: &[(usize, usize)] = &[(MAX_RECENT, 32), (8, 512)];
/// The same for a lookup that must not take long.
#[cfg(target_os = "linux")]
const SEARCH_QUICK: &[(usize, usize)] = &[(4, 32)];

/// Latest first.
static RECENT: Mutex<Vec<Recent>> = Mutex::new(Vec::new());

fn remember(list: &mut Vec<Recent>, found: Recent) {
    list.retain(|recent| (recent.uid, recent.pid) != (found.uid, found.pid));
    list.truncate(MAX_RECENT - 1);
    list.insert(0, found);
}

/// Whether one of the processes found before has the socket. `limits` is like [`SEARCH_RECENT`].
/// Processes that do not have it are added to `searched`.
fn known_process(
    inode: u64,
    expected_uid: u32,
    target: &str,
    limits: &[(usize, usize)],
    info: &mut SocketOwner,
    searched: &mut Vec<u32>,
) -> bool {
    // Fast path: O(1) race-free verification via a single readlink on the cached `/proc/<pid>/fd/<n>`.
    let cached = {
        let guard = inode_cache().lock().unwrap_or_else(|e| e.into_inner());
        guard.get(&inode).cloned()
    };
    if let Some(entry) = cached {
        if links_to(&entry.fd_link_path, target) {
            info.path = entry.path;
            info.name = entry.name;
            info.gid = entry.gid;
            return true;
        }
        let mut guard = inode_cache().lock().unwrap_or_else(|e| e.into_inner());
        guard.remove(&inode);
    }

    let mut recent = RECENT.lock().unwrap_or_else(|e| e.into_inner()).clone();
    recent.retain(|r| r.uid == expected_uid);
    for &(processes, fds) in limits {
        for &Recent { pid, fd, .. } in recent.iter().take(processes) {
            if searched.contains(&pid) {
                continue;
            }
            match search_fds(pid, target, fd, fds) {
                Search::Found(fd) => {
                    let (pid, fd, status) = first_holder(pid, fd, |parent| {
                        links_to(&fd_link(parent, fd), target).then_some(fd)
                    });
                    if inspect_pid(pid, fd, &status, inode, expected_uid, target, info) {
                        return true;
                    }
                }
                Search::Missing => searched.push(pid),
                Search::Unfinished => {}
            }
        }
    }
    false
}

fn populate_process(inode: u64, expected_uid: u32, info: &mut SocketOwner) {
    let target = format!("socket:[{inode}]");
    let mut searched = Vec::new();
    if known_process(
        inode,
        expected_uid,
        &target,
        SEARCH_RECENT,
        info,
        &mut searched,
    ) {
        return;
    }

    let Ok(entries) = fs::read_dir("/proc") else {
        return;
    };
    let mut inspect = |pid| {
        let Search::Found(fd) = search_fds(pid, &target, 0, usize::MAX) else {
            return false;
        };
        let (pid, fd, status) = first_holder(pid, fd, |parent| {
            match search_fds(parent, &target, fd, 512) {
                Search::Found(fd) => Some(fd),
                _ => None,
            }
        });
        inspect_pid(pid, fd, &status, inode, expected_uid, &target, info)
    };
    let mut pids: Vec<_> = entries
        .flatten()
        .filter_map(|entry| entry.file_name().to_str()?.parse().ok())
        .filter(|pid| !searched.contains(pid))
        .collect();
    newest_first(&mut pids, last_pid().unwrap_or(u32::MAX));
    let mut fallback_pids = Vec::new();
    for pid in pids {
        // Prioritize processes matching the socket's kernel UID before inspecting other UIDs.
        if fs::metadata(format!("/proc/{pid}")).is_ok_and(|m| m.uid() != expected_uid) {
            fallback_pids.push(pid);
        } else if inspect(pid) {
            return;
        }
    }
    for pid in fallback_pids {
        if inspect(pid) {
            return;
        }
    }
}

/// PIDs count up and start again from the lowest, so those above `last` are the oldest. A process
/// that no recent lookup found has often just started.
fn newest_first(pids: &mut [u32], last: u32) {
    pids.sort_unstable_by_key(|pid| (*pid > last, std::cmp::Reverse(*pid)));
}

/// The PID that the kernel gave out last.
fn last_pid() -> Option<u32> {
    let load = fs::read_to_string("/proc/loadavg").ok()?;
    load.split_ascii_whitespace().last()?.parse().ok()
}

fn fd_link(pid: u32, fd: u32) -> PathBuf {
    PathBuf::from(format!("/proc/{pid}/fd/{fd}"))
}

fn links_to(link: &Path, target: &str) -> bool {
    fs::read_link(link).is_ok_and(|link| link.as_os_str() == target)
}

/// Processes share a socket after a fork. The owner is the oldest ancestor that still has it,
/// for which `held` returns the descriptor. Also returns its status.
fn first_holder(
    mut pid: u32,
    mut fd: u32,
    held: impl Fn(u32) -> Option<u32>,
) -> (u32, u32, String) {
    loop {
        let status = process_status(pid);
        let Some(parent) = status_field(&status, "PPid:", 0) else {
            return (pid, fd, status);
        };
        let Some(parent_fd) = held(parent) else {
            return (pid, fd, status);
        };
        (pid, fd) = (parent, parent_fd);
    }
}

fn inspect_pid(
    pid: u32,
    fd: u32,
    status: &str,
    inode: u64,
    expected_uid: u32,
    target: &str,
    info: &mut SocketOwner,
) -> bool {
    let dir = PathBuf::from(format!("/proc/{pid}"));
    let path = fs::read_link(dir.join("exe")).ok().map(normalize_exe_path);
    let name = process_name(&dir, path.as_deref());
    // Effective group.
    let gid = status_field(status, "Gid:", 1);
    let fd_link_path = fd_link(pid, fd);
    // The process may have exited or reused the descriptor during lookup.
    if (path.is_none() && name.is_none()) || !links_to(&fd_link_path, target) {
        return false;
    }
    // Only needed for the name.
    #[cfg(target_os = "android")]
    let path = None;
    let mut guard = inode_cache().lock().unwrap_or_else(|e| e.into_inner());
    if guard.len() >= MAX_INODE_CACHE_ENTRIES {
        guard.clear();
    }
    guard.insert(
        inode,
        CachedInodeOwner {
            fd_link_path,
            path: path.clone(),
            name: name.clone(),
            gid,
        },
    );
    drop(guard);
    let found = Recent {
        uid: expected_uid,
        pid,
        fd,
    };
    remember(&mut RECENT.lock().unwrap_or_else(|e| e.into_inner()), found);
    info.path = path;
    info.name = name;
    info.gid = gid;
    true
}

/// The beginning, which has the IDs. The kernel writes it for one large read at once.
fn process_status(pid: u32) -> String {
    let mut text = [0; 2048];
    let len = fs::File::open(format!("/proc/{pid}/status"))
        .and_then(|mut file| io::Read::read(&mut file, &mut text))
        .unwrap_or_default();
    String::from_utf8_lossy(&text[..len]).into_owned()
}

fn status_field(status: &str, key: &str, index: usize) -> Option<u32> {
    let line = status.lines().find_map(|line| line.strip_prefix(key))?;
    line.split_ascii_whitespace().nth(index)?.parse().ok()
}

fn normalize_exe_path(path: PathBuf) -> PathBuf {
    if let Some(raw) = path.to_str()
        && let Some(stripped) = raw.strip_suffix(" (deleted)")
    {
        return PathBuf::from(stripped);
    }
    path
}

fn linux_fallback_name(pid: &Path) -> Option<String> {
    if let Ok(comm) = fs::read_to_string(pid.join("comm")) {
        let name = comm.trim();
        if !name.is_empty() {
            return Some(name.to_owned());
        }
    }
    let raw = fs::read(pid.join("cmdline")).ok()?;
    let end = raw.iter().position(|b| *b == 0).unwrap_or(raw.len());
    let arg0 = std::str::from_utf8(&raw[..end]).ok()?.trim();
    if arg0.is_empty() {
        return None;
    }
    Path::new(arg0)
        .file_name()
        .and_then(|n| n.to_str())
        .map(str::to_owned)
        .or_else(|| Some(arg0.to_owned()))
}

fn process_name(pid: &Path, path: Option<&Path>) -> Option<String> {
    #[cfg(target_os = "android")]
    if path.is_none_or(is_android_runtime) {
        return android_name(pid);
    }
    path.and_then(|p| p.file_name()?.to_str().map(str::to_owned))
        .or_else(|| linux_fallback_name(pid))
}

#[cfg(any(target_os = "android", test))]
fn is_android_runtime(path: &Path) -> bool {
    matches!(
        path.file_name().and_then(|v| v.to_str()),
        Some("app_process" | "app_process32" | "app_process64")
    )
}

#[cfg(target_os = "android")]
fn android_name(pid: &Path) -> Option<String> {
    use std::io::{BufRead, BufReader, Read};
    // Android sets argv[0] to the full application process name. comm truncates it.
    let file = fs::File::open(pid.join("cmdline")).ok()?;
    let mut first = Vec::new();
    BufReader::new(file.take(1024))
        .read_until(0, &mut first)
        .ok()?;
    application_name(&first).map(str::to_owned)
}

#[cfg(any(target_os = "android", test))]
fn application_name(first: &[u8]) -> Option<&str> {
    let end = first.iter().position(|b| *b == 0)?;
    let name = std::str::from_utf8(&first[..end]).ok()?;
    if name.is_empty() || name.contains('/') || name.chars().any(char::is_whitespace) {
        return None;
    }
    Some(name)
}

#[derive(Debug, PartialEq, Eq)]
enum Search {
    Found(u32),
    Missing,
    /// `limit` descriptors were read and there are more.
    Unfinished,
}

/// Looks for the socket from a few descriptors below `near` upwards, then from 0. A new socket
/// gets the lowest free descriptor, which mostly is close to the one before.
fn search_fds(pid: u32, target: &str, near: u32, limit: usize) -> Search {
    let start = near.saturating_sub(16);
    let mut left = limit;
    match search_fd_range(pid, target, start, u32::MAX, &mut left) {
        Search::Missing if start > 0 => search_fd_range(pid, target, 0, start, &mut left),
        result => result,
    }
}

/// Reads the links relative to the open directory, which saves a path lookup for each of them.
fn search_fd_range(pid: u32, target: &str, start: u32, end: u32, left: &mut usize) -> Search {
    let Ok(dir) = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY)
        .open(format!("/proc/{pid}/fd"))
    else {
        return Search::Missing;
    };
    let dir = dir.as_raw_fd();
    if start > 0 {
        // The entry of descriptor `n` is at position `n + 2`, after `.` and `..`.
        // SAFETY: only moves the position of the open directory.
        unsafe { libc::lseek64(dir, i64::from(start) + 2, libc::SEEK_SET) };
    }
    // Small, so that little is listed in vain when the socket is among the first.
    let mut entries = [0u8; 1024];
    let mut link = [0u8; 32];
    loop {
        // SAFETY: the kernel writes at most `entries.len()` bytes.
        let read = unsafe {
            libc::syscall(
                libc::SYS_getdents64,
                dir,
                entries.as_mut_ptr(),
                entries.len(),
            )
        };
        if read <= 0 {
            return Search::Missing;
        }
        let mut rest = &entries[..read as usize];
        // struct linux_dirent64: the length is at offset 16 and the name at 19.
        while rest.len() > 19 {
            let len = u16::from_ne_bytes([rest[16], rest[17]]) as usize;
            let Some((entry, next)) = rest.split_at_checked(len) else {
                break;
            };
            rest = next;
            let Ok(name) = CStr::from_bytes_until_nul(entry.get(19..).unwrap_or_default()) else {
                break;
            };
            let Some(fd) = name.to_str().ok().and_then(|name| name.parse::<u32>().ok()) else {
                continue;
            };
            if fd >= end {
                return Search::Missing;
            }
            if *left == 0 {
                return Search::Unfinished;
            }
            *left -= 1;
            // SAFETY: the name is terminated and the kernel writes at most `link.len()` bytes.
            let len = unsafe {
                libc::readlinkat(dir, name.as_ptr(), link.as_mut_ptr().cast(), link.len())
            };
            if usize::try_from(len).is_ok_and(|len| &link[..len] == target.as_bytes()) {
                return Search::Found(fd);
            }
        }
    }
}

const PACKAGES_LIST_PATH: &str = "/data/system/packages.list";
const PACKAGES_ERROR_COOLDOWN: Duration = Duration::from_secs(5);

#[derive(Default)]
struct PackagesCache {
    stamp: Option<(SystemTime, u64)>,
    map: HashMap<u32, String>,
    retry_after: Option<Instant>,
}

fn packages_cache() -> &'static Mutex<PackagesCache> {
    static CACHE: OnceLock<Mutex<PackagesCache>> = OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(PackagesCache::default()))
}

fn parse_packages_list(contents: &str) -> HashMap<u32, String> {
    let mut map: HashMap<u32, String> = HashMap::new();
    for line in contents.lines() {
        if line.is_empty() || line.starts_with(char::is_whitespace) {
            continue;
        }
        let mut fields = line.split_ascii_whitespace();
        let (Some(pkg), Some(uid_str)) = (fields.next(), fields.next()) else {
            continue;
        };
        if !pkg.bytes().next().is_some_and(|b| b.is_ascii_alphabetic()) {
            continue;
        }
        let Ok(uid) = uid_str.parse::<u32>() else {
            continue;
        };
        match map.get_mut(&uid) {
            Some(existing) if pkg < existing.as_str() => {
                *existing = pkg.to_owned();
            }
            Some(_) => {}
            None => {
                map.insert(uid, pkg.to_owned());
            }
        }
    }
    map
}

/// Lower UIDs belong to root, the shell and system services, which run many programs each.
#[cfg(any(target_os = "android", test))]
fn is_app_uid(uid: u32) -> bool {
    uid % 100_000 >= 10_000
}

fn well_known_android_uid(uid: u32) -> Option<&'static str> {
    match uid {
        0 => Some("root"),
        1000 => Some("android.uid.system"),
        2000 => Some("com.android.shell"),
        _ => None,
    }
}

fn lookup_in_packages_map(map: &HashMap<u32, String>, uid: u32) -> Option<String> {
    if let Some(pkg) = map.get(&uid) {
        return Some(pkg.clone());
    }
    if uid >= 100_000
        && let Some(pkg) = map.get(&(uid % 100_000))
    {
        return Some(pkg.clone());
    }
    well_known_android_uid(uid).map(str::to_owned)
}

/// Resolve an Android UID to a package name via `/data/system/packages.list`
/// (with multi-user `uid % 100000` and well-known system UID fallbacks).
pub fn android_package_for_uid(uid: u32) -> Option<String> {
    let mut cache = packages_cache().lock().unwrap_or_else(|e| e.into_inner());
    let now = Instant::now();
    if cache.retry_after.is_some_and(|until| now < until) {
        return lookup_in_packages_map(&cache.map, uid);
    }

    let meta = match fs::metadata(PACKAGES_LIST_PATH) {
        Ok(meta) => meta,
        Err(_) => {
            cache.retry_after = Some(now + PACKAGES_ERROR_COOLDOWN);
            return lookup_in_packages_map(&cache.map, uid);
        }
    };
    let stamp = meta.modified().ok().map(|mtime| (mtime, meta.len()));
    if stamp.is_none() || cache.stamp != stamp {
        match fs::read_to_string(PACKAGES_LIST_PATH) {
            Ok(contents) => {
                cache.map = parse_packages_list(&contents);
                cache.stamp = stamp;
                cache.retry_after = None;
            }
            Err(_) => {
                cache.retry_after = Some(now + PACKAGES_ERROR_COOLDOWN);
            }
        }
    } else {
        cache.retry_after = None;
    }

    lookup_in_packages_map(&cache.map, uid)
}

#[derive(Clone, Debug, Default)]
pub struct ProcessInfo {
    pub path: Option<PathBuf>,
    pub name: Option<String>,
}

/// The program that a process runs now. Fails for kernel threads.
pub fn process_by_pid(pid: u32) -> io::Result<ProcessInfo> {
    let dir = PathBuf::from(format!("/proc/{pid}"));
    let path = normalize_exe_path(fs::read_link(dir.join("exe"))?);
    let name = process_name(&dir, Some(&path));
    Ok(ProcessInfo {
        path: Some(path),
        name,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{TcpListener, TcpStream, UdpSocket};

    #[test]
    fn android_name_keeps_secondary_process_and_ignores_arguments() {
        assert!(is_android_runtime(Path::new("/system/bin/app_process64")));
        assert!(!is_android_runtime(Path::new("/system/bin/toybox")));
        assert_eq!(
            application_name(b"org.example.longname:service\0other\0"),
            Some("org.example.longname:service")
        );
        for invalid in [b"/system/bin/app_process\0".as_slice(), b"\0", b"truncated"] {
            assert_eq!(application_name(invalid), None);
        }
    }

    #[test]
    fn local_tcp_and_udp_owners() {
        let exe = std::env::current_exe().unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let tcp = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let source = tcp.local_addr().unwrap();
        assert_eq!(process(source, "tcp").as_ref(), Some(&exe));
        // Second call hits the race-verified inode cache via a single readlink syscall.
        assert_eq!(process(source, "tcp").as_ref(), Some(&exe));
        let uid_only = socket_owner(source, None, "tcp", false).unwrap();
        assert!(uid_only.path.is_none() && uid_only.name.is_none());
        assert_eq!(
            uid_only.uid,
            MetadataExt::uid(&fs::metadata("/proc/self").unwrap())
        );
        let mapped = SocketAddr::new(Ipv4Addr::LOCALHOST.to_ipv6_mapped().into(), source.port());
        assert_eq!(process(mapped, "tcp").as_ref(), Some(&exe));
        assert_eq!(process(listener.local_addr().unwrap(), "tcp"), None);
        assert_eq!(process(source, "unknown"), None);

        let udp = UdpSocket::bind("0.0.0.0:0").unwrap();
        let source = SocketAddr::from((Ipv4Addr::LOCALHOST, udp.local_addr().unwrap().port()));
        assert_eq!(process(source, "udp"), Some(exe.clone()));
        let owner = socket_owner(source, None, "udp", true).unwrap();
        assert_eq!(owner.name.as_deref(), exe.file_name().unwrap().to_str());
        drop(udp);
        assert!(socket_owner(source, None, "udp", true).is_none());
    }

    #[test]
    fn local_ipv6_owner_when_enabled() {
        let Ok(udp) = UdpSocket::bind("[::1]:0") else {
            return;
        };
        assert_eq!(
            process(udp.local_addr().unwrap(), "udp"),
            std::env::current_exe().ok()
        );
    }

    fn exact(source: SocketAddr, target: SocketAddr) -> Option<Socket> {
        DiagClient::open().unwrap().exact(source, target)
    }

    fn inode_of(socket: &impl AsRawFd) -> u64 {
        fs::metadata(format!("/proc/self/fd/{}", socket.as_raw_fd()))
            .unwrap()
            .ino()
    }

    #[test]
    fn exact_lookup_finds_only_the_connection() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let server = listener.local_addr().unwrap();
        let client = TcpStream::connect(server).unwrap();
        let source = client.local_addr().unwrap();
        let found = exact(source, server).unwrap();
        assert_eq!(found.inode, inode_of(&client));
        // The accepted socket has the ends the other way round.
        let (accepted, _) = listener.accept().unwrap();
        assert_eq!(exact(server, source).unwrap().inode, inode_of(&accepted));
        let mapped = |addr: SocketAddr| match addr.ip() {
            IpAddr::V4(ip) => SocketAddr::new(ip.to_ipv6_mapped().into(), addr.port()),
            IpAddr::V6(_) => addr,
        };
        assert_eq!(exact(mapped(source), mapped(server)), Some(found));

        // The kernel answers with the listener here.
        let other = SocketAddr::from((Ipv4Addr::LOCALHOST, 9));
        assert_eq!(exact(server, other), None);
        assert_eq!(exact(source, other), None);
        assert_eq!(
            exact(
                source,
                SocketAddr::from((Ipv6Addr::LOCALHOST, server.port()))
            ),
            None
        );

        // A wrong or no target still finds the owner.
        let exe = std::env::current_exe().ok();
        for target in [Some(server), Some(other), None] {
            assert_eq!(socket_owner(source, target, "tcp", true).unwrap().path, exe);
        }
        let idle = TcpListener::bind("127.0.0.1:0").unwrap();
        assert!(socket_owner(idle.local_addr().unwrap(), Some(other), "tcp", true).is_none());

        // TIME_WAIT: closed first by the client.
        drop(client);
        drop(accepted);
        // A child process that another test is starting can hold them a little longer.
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        while exact(source, server).is_some() && std::time::Instant::now() < deadline {
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
        assert_eq!(exact(source, server), None);
        assert!(socket_owner(source, Some(server), "tcp", true).is_none());
    }

    #[test]
    fn exact_lookup_of_ipv6_and_dual_stack_sockets() {
        let Ok(listener) = TcpListener::bind("[::1]:0") else {
            return;
        };
        let server = listener.local_addr().unwrap();
        let client = TcpStream::connect(server).unwrap();
        let source = client.local_addr().unwrap();
        assert_eq!(exact(source, server).unwrap().inode, inode_of(&client));
        assert_eq!(
            exact(server, SocketAddr::from((Ipv6Addr::LOCALHOST, 9))),
            None
        );

        // An AF_INET6 socket connected to an IPv4 address.
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let server = listener.local_addr().unwrap();
        let mapped = SocketAddr::from((Ipv4Addr::LOCALHOST.to_ipv6_mapped(), server.port()));
        let client = TcpStream::connect(mapped).unwrap();
        let source = client.local_addr().unwrap();
        assert!(source.is_ipv6());
        for source in [source, canonical(source)] {
            assert_eq!(exact(source, server).unwrap().inode, inode_of(&client));
            // Also by the search for the port only.
            let owner = socket_owner(source, None, "tcp", true).unwrap();
            assert_eq!(owner.path, std::env::current_exe().ok());
        }
    }

    #[test]
    fn both_connections_that_share_a_source_port_have_an_owner() {
        let listeners = [0, 0].map(|_| TcpListener::bind("127.0.0.1:0").unwrap());
        let servers = listeners.each_ref().map(|l| l.local_addr().unwrap());
        // SAFETY: plain socket calls on descriptors that are open and valid storage.
        let connect = |source: SocketAddr, target: SocketAddr| unsafe {
            let addr = |addr: SocketAddr| libc::sockaddr_in {
                sin_family: libc::AF_INET as _,
                sin_port: addr.port().to_be(),
                sin_addr: libc::in_addr {
                    s_addr: Ipv4Addr::LOCALHOST.to_bits().to_be(),
                },
                sin_zero: [0; 8],
            };
            let raw = libc::socket(libc::AF_INET, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0);
            let fd = OwnedFd::from_raw_fd(raw);
            let len = size_of::<libc::sockaddr_in>() as libc::socklen_t;
            let one = 1i32;
            let reuse = libc::SO_REUSEADDR;
            libc::setsockopt(raw, libc::SOL_SOCKET, reuse, (&raw const one).cast(), 4);
            assert_eq!(
                libc::bind(raw, (&addr(source) as *const libc::sockaddr_in).cast(), len),
                0
            );
            assert_eq!(
                libc::connect(raw, (&addr(target) as *const libc::sockaddr_in).cast(), len),
                0
            );
            TcpStream::from(fd)
        };
        let first = connect(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)), servers[0]);
        let source = first.local_addr().unwrap();
        let second = connect(source, servers[1]);
        assert_eq!(exact(source, servers[0]).unwrap().inode, inode_of(&first));
        assert_eq!(exact(source, servers[1]).unwrap().inode, inode_of(&second));
        // Ambiguous by the port alone.
        assert!(socket_owner(source, None, "tcp", false).is_none());
    }

    #[test]
    fn search_of_descriptors_starts_near_the_last_one_and_covers_all() {
        let sockets: Vec<_> = (0..60)
            .map(|_| UdpSocket::bind("127.0.0.1:0").unwrap())
            .collect();
        let me = std::process::id();
        for socket in [&sockets[0], &sockets[30], &sockets[59]] {
            let target = format!("socket:[{}]", inode_of(socket));
            let fd = socket.as_raw_fd() as u32;
            for near in [0, fd - 1, fd, fd + 1, fd + 40, 100_000, u32::MAX] {
                assert_eq!(search_fds(me, &target, near, usize::MAX), Search::Found(fd));
            }
            assert_eq!(search_fds(me, &target, fd, 40), Search::Found(fd));
        }
        assert_eq!(search_fds(me, "socket:[0]", 9, usize::MAX), Search::Missing);
        assert_eq!(search_fds(me, "socket:[0]", 9, 40), Search::Unfinished);
    }

    #[test]
    fn recent_processes_are_bounded_and_latest_first() {
        let recent = |uid, pid, fd| Recent { uid, pid, fd };
        let mut list = Vec::new();
        for pid in 0..100 {
            remember(&mut list, recent(1, pid, 3));
        }
        assert_eq!(list.len(), MAX_RECENT);
        remember(&mut list, recent(1, 65, 9));
        assert_eq!(list[..2], [recent(1, 65, 9), recent(1, 99, 3)]);
        assert_eq!(list.len(), MAX_RECENT);
        assert_eq!(list.iter().filter(|r| r.pid == 65).count(), 1);
    }

    #[test]
    fn full_search_starts_with_the_newest_process() {
        let mut pids = [1, 20, 300, 4000, 50_000];
        newest_first(&mut pids, 310);
        assert_eq!(pids, [300, 20, 1, 50_000, 4000]);
        newest_first(&mut pids, u32::MAX);
        assert_eq!(pids, [50_000, 4000, 300, 20, 1]);
        assert!(last_pid().is_some());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn quick_search_agrees_with_the_full_one_or_gives_up() {
        let server = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let target = server.local_addr().unwrap();
        let connect = || std::net::TcpStream::connect(target).unwrap();
        let first = connect();
        let full = socket_owner(first.local_addr().unwrap(), Some(target), "tcp", true).unwrap();
        // A new connection of the same process. Other tests may push it out of the list.
        let agrees = (0..20).any(|_| {
            let next = connect();
            let source = next.local_addr().unwrap();
            socket_owner(source, Some(target), "tcp", true);
            let quick = socket_owner_quick(source, target, "tcp", true);
            if let Some(quick) = &quick {
                assert_eq!((quick.uid, quick.gid), (full.uid, full.gid));
                assert_eq!((&quick.path, &quick.name), (&full.path, &full.name));
            }
            quick.is_some()
        });
        assert!(agrees);
        let source = first.local_addr().unwrap();
        let uid = socket_owner_quick(source, target, "tcp", false).unwrap();
        assert_eq!((uid.uid, uid.path), (full.uid, None));
        assert!(socket_owner_quick(source, target, "udp", false).is_none());
        drop(first);
        assert!(socket_owner_quick(source, target, "tcp", false).is_none());
    }

    #[test]
    fn stale_recent_processes_do_not_change_the_owner() {
        // SAFETY: getuid has no preconditions.
        let uid = unsafe { libc::getuid() };
        // `sleep` stands for a process that got the PID of an earlier client; the other has exited.
        let spawn = || {
            std::process::Command::new("sleep")
                .arg("60")
                .spawn()
                .unwrap()
        };
        let (mut reused, mut exited) = (spawn(), spawn());
        exited.kill().unwrap();
        exited.wait().unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let server = listener.local_addr().unwrap();
        for _ in 0..3 {
            let client = TcpStream::connect(server).unwrap();
            for pid in [exited.id(), reused.id()] {
                let fd = client.as_raw_fd() as u32;
                remember(&mut RECENT.lock().unwrap(), Recent { uid, pid, fd });
            }
            let source = client.local_addr().unwrap();
            let owner = socket_owner(source, Some(server), "tcp", true).unwrap();
            assert_eq!(owner.path, std::env::current_exe().ok());
        }
        reused.kill().unwrap();
        reused.wait().unwrap();
    }

    #[test]
    fn a_socket_shared_after_a_fork_belongs_to_the_parent() {
        let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
        let fd = socket.as_raw_fd();
        // A child gets the socket only without the close-on-exec flag.
        // SAFETY: only changes the flag of an open descriptor.
        unsafe { libc::fcntl(fd, libc::F_SETFD, 0) };
        let mut child = std::process::Command::new("sleep")
            .arg("60")
            .spawn()
            .unwrap();
        // SAFETY: as above.
        unsafe { libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC) };
        let target = format!("socket:[{}]", inode_of(&socket));
        let found = search_fds(child.id(), &target, 0, usize::MAX);
        let source = socket.local_addr().unwrap();
        // Found by the full search, the cache of inodes, and as a recent process.
        let mut owners = vec![process(source, "udp"), process(source, "udp")];
        inode_cache().lock().unwrap().clear();
        // SAFETY: getuid has no preconditions.
        let uid = unsafe { libc::getuid() };
        let recent = Recent {
            uid,
            pid: child.id(),
            fd: fd as u32,
        };
        remember(&mut RECENT.lock().unwrap(), recent);
        owners.push(process(source, "udp"));
        child.kill().unwrap();
        child.wait().unwrap();
        assert_eq!(found, Search::Found(fd as u32));
        assert_eq!(owners, vec![std::env::current_exe().ok(); 3]);
    }

    fn row(ip: Ipv4Addr, state: &str, inode: u64) -> String {
        let addr = u32::from_ne_bytes(ip.octets());
        format!("0: {addr:08X}:1F90 00000000:0000 {state} 0:0 0:0 0 1000 0 {inode} 2")
    }

    #[test]
    fn prefer_exact_and_reject_ambiguous_sockets() {
        let mut matches = Candidates::default();
        let source = SocketAddr::from((Ipv4Addr::LOCALHOST, 8080));
        matches.scan(&row(Ipv4Addr::UNSPECIFIED, "07", 1), source, true);
        assert_eq!(matches.unique(source.ip()).map(|s| s.inode), Some(1));
        matches.scan(&row(Ipv4Addr::LOCALHOST, "07", 2), source, true);
        assert_eq!(matches.unique(source.ip()).map(|s| s.inode), Some(2));
        matches.scan(&row(Ipv4Addr::LOCALHOST, "07", 3), source, true);
        assert_eq!(matches.unique(source.ip()).map(|s| s.inode), None);
    }

    #[test]
    fn ignore_malformed_closed_listening_and_unrelated_sockets() {
        let source = SocketAddr::from((Ipv4Addr::LOCALHOST, 8080));
        let mut matches = Candidates::default();
        for state in ["0A", "06", "07"] {
            matches.scan(&row(Ipv4Addr::LOCALHOST, state, 1), source, false);
        }
        matches.scan("malformed", source, false);
        matches.scan(&row(Ipv4Addr::LOCALHOST, "01", 0), source, false);
        matches.scan(&row(Ipv4Addr::UNSPECIFIED, "01", 1), source, false);
        matches.scan(&row(Ipv4Addr::BROADCAST, "01", 1), source, false);
        assert_eq!(matches.unique(source.ip()).map(|s| s.inode), None);
        assert_eq!(socket(&row(Ipv4Addr::LOCALHOST, "01", 1), 80, false), None);
    }

    #[test]
    fn dual_stack_wildcard_matches_ipv4_udp_and_strips_deleted_suffix() {
        let mut matches = Candidates::default();
        let source = SocketAddr::from((Ipv4Addr::LOCALHOST, 8080));
        let v6_wildcard = "0: 00000000000000000000000000000000:1F90 00000000000000000000000000000000:0000 07 0:0 0:0 0 1000 0 99 2";
        matches.scan(v6_wildcard, source, true);
        assert_eq!(matches.unique(source.ip()).map(|s| s.inode), Some(99));

        assert_eq!(
            normalize_exe_path(PathBuf::from("/usr/bin/curl (deleted)")),
            PathBuf::from("/usr/bin/curl")
        );
    }

    #[test]
    fn packages_list_lookup_supports_exact_multiuser_shared_and_system_uids() {
        let sample = "\
tw.nekomimi.nekogram 10475 0 /data/user/0/tw.nekomimi.nekogram default:targetSdkVersion=36 3003 0 74210 1 com.rosan.dhizuku
com.example.zeta 10200 0 /data/user/0/com.example.zeta default 3003
com.example.alpha 10200 0 /data/user/0/com.example.alpha default 3003
malformed line without uid
com.example.broken not_a_uid 0 /data/user/0/broken
 10333 0 /data/user/0/empty
";
        let map = parse_packages_list(sample);
        assert_eq!(
            lookup_in_packages_map(&map, 10475).as_deref(),
            Some("tw.nekomimi.nekogram")
        );
        // Dual-app / secondary user UID falls back to uid % 100000.
        assert_eq!(
            lookup_in_packages_map(&map, 999_10475).as_deref(),
            Some("tw.nekomimi.nekogram")
        );
        // Shared UID resolves deterministically to the lexicographically smallest package.
        assert_eq!(
            lookup_in_packages_map(&map, 10200).as_deref(),
            Some("com.example.alpha")
        );
        assert_eq!(lookup_in_packages_map(&map, 10333), None);
        // Well-known Android system UIDs.
        assert_eq!(lookup_in_packages_map(&map, 0).as_deref(), Some("root"));
        assert_eq!(
            lookup_in_packages_map(&map, 1000).as_deref(),
            Some("android.uid.system")
        );
        assert_eq!(
            lookup_in_packages_map(&map, 2000).as_deref(),
            Some("com.android.shell")
        );
        assert_eq!(lookup_in_packages_map(&map, 99999), None);
        // An isolated process has no package, so the search of /proc has to name it.
        assert_eq!(lookup_in_packages_map(&map, 1_099_001), None);

        assert!(
            [10_000, 10_475, 99_001, 1_010_475]
                .into_iter()
                .all(is_app_uid)
        );
        assert!(![0, 1000, 2000, 9999, 1_001_000].into_iter().any(is_app_uid));
    }
}
