use std::collections::HashMap;
use std::fs;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant, SystemTime};

/// Find the executable that owns a local TCP or UDP source socket.
///
/// Queries the kernel directly via `NETLINK_SOCK_DIAG` (falling back to procfs
/// only if `NETLINK_SOCK_DIAG` is blocked by sandbox policy) and resolves the
/// owning process using a race-verified `(inode -> /proc/<pid>/fd/<n>)` cache.
pub fn process(source: SocketAddr, network: &str) -> Option<PathBuf> {
    socket_owner(source, network, true)?.path
}

/// The kernel can expose the socket UID even when the process directory is private.
#[derive(Debug)]
pub struct SocketOwner {
    pub uid: u32,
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
const SOCK_DIAG_BY_FAMILY: u16 = 20;
const INET_DIAG_MARK: u16 = 15;
const NLMSG_NOOP: u16 = 0x1;
const NLMSG_ERROR: u16 = 0x2;
const NLMSG_DONE: u16 = 0x3;
const NLM_F_REQUEST: u16 = 0x001;
const NLM_F_DUMP: u16 = 0x300;

// Linux TCP states matching `"0A" | "06" | "07"` in `/proc/net/tcp*`.
const TCP_TIME_WAIT: u8 = 6;
const TCP_CLOSE: u8 = 7;
const TCP_LISTEN: u8 = 10;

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

    fn query_family(
        &self,
        family: u8,
        protocol: u8,
        source: SocketAddr,
        udp: bool,
        candidates: &mut Candidates,
    ) -> io::Result<()> {
        let seq = DIAG_SEQ.fetch_add(1, Ordering::Relaxed);
        let sport = source.port();
        let target_ip = source.ip().to_canonical();

        // nlmsghdr (16 bytes) + inet_diag_req_v2 (56 bytes) = 72 bytes.
        let mut req = [0u8; 72];
        req[0..4].copy_from_slice(&(72u32).to_ne_bytes());
        req[4..6].copy_from_slice(&SOCK_DIAG_BY_FAMILY.to_ne_bytes());
        req[6..8].copy_from_slice(&(NLM_F_REQUEST | NLM_F_DUMP).to_ne_bytes());
        req[8..12].copy_from_slice(&seq.to_ne_bytes());

        // struct inet_diag_req_v2 at offset 16..72
        req[16] = family;
        req[17] = protocol;
        req[18] = 0; // idiag_ext
        req[19] = 0; // pad
        req[20..24].copy_from_slice(&u32::MAX.to_ne_bytes()); // idiag_states
        // struct inet_diag_sockid at offset 24..72
        req[24..26].copy_from_slice(&sport.to_be_bytes()); // idiag_sport
        // idiag_dport (26..28), idiag_src (28..44), idiag_dst (44..60), idiag_if (60..64) remain 0
        req[64..72].fill(0xff); // INET_DIAG_NOCOOKIE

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
                    if msg_type == SOCK_DIAG_BY_FAMILY && len >= 16 + 72 {
                        let msg = &rx[off + 16..off + 16 + 72];
                        let idiag_family = msg[0];
                        let idiag_state = msg[1];
                        let idiag_sport = u16::from_be_bytes([msg[4], msg[5]]);
                        if idiag_sport == sport
                            && (udp
                                || !matches!(
                                    idiag_state,
                                    TCP_LISTEN | TCP_TIME_WAIT | TCP_CLOSE
                                ))
                        {
                            let uid = u32::from_ne_bytes(msg[64..68].try_into().unwrap());
                            let inode = u32::from_ne_bytes(msg[68..72].try_into().unwrap()) as u64;
                            let mark = attribute(&rx[off + 16 + 72..off + len], INET_DIAG_MARK);
                            if inode != 0 {
                                let addr = if idiag_family == libc::AF_INET as u8 {
                                    Some(IpAddr::V4(Ipv4Addr::new(
                                        msg[8], msg[9], msg[10], msg[11],
                                    )))
                                } else if idiag_family == libc::AF_INET6 as u8 {
                                    let octets: [u8; 16] = msg[8..24].try_into().unwrap();
                                    Some(IpAddr::V6(Ipv6Addr::from(octets)).to_canonical())
                                } else {
                                    None
                                };
                                if let Some(addr) = addr {
                                    candidates.record(
                                        addr,
                                        Socket { inode, uid, mark },
                                        target_ip,
                                        udp,
                                    );
                                }
                            }
                        }
                    } else if msg_type != NLMSG_NOOP {
                        // Ignore unrelated nlmsg types.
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

fn query_sock_diag(source: SocketAddr, protocol: u8, udp: bool) -> Option<Candidates> {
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
                        Some(libc::EPERM | libc::EACCES | libc::EPROTONOSUPPORT | libc::EAFNOSUPPORT)
                    ) {
                        DIAG_DENIED.store(true, Ordering::Relaxed);
                    }
                    return None;
                }
            }
        }
        let mut candidates = Candidates::default();
        let res = {
            let client = slot.as_ref().unwrap();
            let r4 = client.query_family(libc::AF_INET as u8, protocol, source, udp, &mut candidates);
            let r6 = match client.query_family(
                libc::AF_INET6 as u8,
                protocol,
                source,
                udp,
                &mut candidates,
            ) {
                Ok(()) => Ok(()),
                Err(err)
                    if matches!(
                        err.raw_os_error(),
                        Some(libc::EAFNOSUPPORT | libc::ENOENT | libc::EOPNOTSUPP)
                    ) =>
                {
                    Ok(())
                }
                Err(err) => Err(err),
            };
            r4.and(r6)
        };
        match res {
            Ok(()) => Some(candidates),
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

/// Skip the per-PID scan when only UID rules are present.
pub fn socket_owner(
    source: SocketAddr,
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

    let matches = if let Some(diag_matches) = query_sock_diag(source, protocol, udp) {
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
    Some((parse_ip(address)?.to_canonical(), Socket { inode, uid, mark: 0 }))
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

fn populate_process(inode: u64, expected_uid: u32, info: &mut SocketOwner) {
    let target = PathBuf::from(format!("socket:[{inode}]"));

    // Fast path: O(1) race-free verification via a single readlink on the cached `/proc/<pid>/fd/<n>`.
    let cached = {
        let guard = inode_cache().lock().unwrap_or_else(|e| e.into_inner());
        guard.get(&inode).cloned()
    };
    if let Some(entry) = cached {
        if fs::read_link(&entry.fd_link_path).is_ok_and(|link| link == target) {
            info.path = entry.path;
            info.name = entry.name;
            info.gid = entry.gid;
            return;
        }
        let mut guard = inode_cache().lock().unwrap_or_else(|e| e.into_inner());
        guard.remove(&inode);
    }

    let Ok(entries) = fs::read_dir("/proc") else {
        return;
    };
    let mut fallback_pids = Vec::new();
    for entry in entries.flatten() {
        if !entry
            .file_name()
            .as_encoded_bytes()
            .iter()
            .all(u8::is_ascii_digit)
        {
            continue;
        }
        let pid = entry.path();
        // Prioritize processes matching the socket's kernel UID before inspecting other UIDs.
        if entry.metadata().is_ok_and(|m| m.uid() != expected_uid) {
            fallback_pids.push(pid);
            continue;
        }
        if try_inspect_pid(&pid, inode, &target, info) {
            return;
        }
    }
    for pid in fallback_pids {
        if try_inspect_pid(&pid, inode, &target, info) {
            return;
        }
    }
}

fn try_inspect_pid(pid: &Path, inode: u64, target: &Path, info: &mut SocketOwner) -> bool {
    let Some(fd) = socket_fd(pid, target) else {
        return false;
    };
    let path = fs::read_link(pid.join("exe")).ok().map(normalize_exe_path);
    let name = process_name(pid, path.as_deref());
    let gid = effective_gid(pid);
    // The process may have exited or reused the descriptor during lookup.
    if (path.is_some() || name.is_some()) && fs::read_link(&fd).is_ok_and(|link| link == target) {
        let mut guard = inode_cache().lock().unwrap_or_else(|e| e.into_inner());
        if guard.len() >= MAX_INODE_CACHE_ENTRIES {
            guard.clear();
        }
        guard.insert(
            inode,
            CachedInodeOwner {
                fd_link_path: fd,
                path: path.clone(),
                name: name.clone(),
                gid,
            },
        );
        info.path = path;
        info.name = name;
        info.gid = gid;
        return true;
    }
    false
}

fn effective_gid(pid: &Path) -> Option<u32> {
    let status = fs::read_to_string(pid.join("status")).ok()?;
    let line = status.lines().find_map(|line| line.strip_prefix("Gid:"))?;
    line.split_ascii_whitespace().nth(1)?.parse().ok()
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

fn socket_fd(pid: &Path, target: &Path) -> Option<PathBuf> {
    fs::read_dir(pid.join("fd"))
        .ok()?
        .flatten()
        .map(|fd| fd.path())
        .find(|fd| fs::read_link(fd).is_ok_and(|link| link == target))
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
        let uid_only = socket_owner(source, "tcp", false).unwrap();
        assert!(uid_only.path.is_none() && uid_only.name.is_none());
        assert_eq!(uid_only.uid, MetadataExt::uid(&fs::metadata("/proc/self").unwrap()));
        let mapped = SocketAddr::new(Ipv4Addr::LOCALHOST.to_ipv6_mapped().into(), source.port());
        assert_eq!(process(mapped, "tcp").as_ref(), Some(&exe));
        assert_eq!(process(listener.local_addr().unwrap(), "tcp"), None);
        assert_eq!(process(source, "unknown"), None);

        let udp = UdpSocket::bind("0.0.0.0:0").unwrap();
        let source = SocketAddr::from((Ipv4Addr::LOCALHOST, udp.local_addr().unwrap().port()));
        assert_eq!(process(source, "udp"), Some(exe.clone()));
        let owner = socket_owner(source, "udp", true).unwrap();
        assert_eq!(owner.name.as_deref(), exe.file_name().unwrap().to_str());
        drop(udp);
        assert!(socket_owner(source, "udp", true).is_none());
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
        let v6_wildcard =
            "0: 00000000000000000000000000000000:1F90 00000000000000000000000000000000:0000 07 0:0 0:0 0 1000 0 99 2";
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
    }
}
