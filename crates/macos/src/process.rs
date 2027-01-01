//! Process and UID ownership lookup for local TCP/UDP sockets via macOS `libproc`.
#![cfg_attr(not(target_os = "macos"), allow(dead_code))]

#[cfg(target_os = "macos")]
use std::{
    collections::{HashMap, HashSet, VecDeque},
    ffi::{CStr, c_int, c_void},
    mem::{MaybeUninit, size_of},
    sync::OnceLock,
    time::{Duration, Instant},
};
use std::{
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    path::PathBuf,
};

#[cfg(target_os = "macos")]
use parking_lot::Mutex;

#[cfg(target_os = "macos")]
const TUPLE_CACHE_TTL: Duration = Duration::from_secs(2);
#[cfg(target_os = "macos")]
const MAX_TUPLE_CACHE: usize = 1024;
#[cfg(target_os = "macos")]
const MAX_MRU_PIDS: usize = 24;
#[cfg(target_os = "macos")]
const MAX_PID_META_CACHE: usize = 512;

const SOCK_KIND_TCP: u8 = 1;
const SOCK_KIND_UDP: u8 = 2;
const VFLAG_IPV4: u8 = 1;
const VFLAG_IPV6: u8 = 2;

#[repr(C)]
struct RawSocketInfo {
    kind: u8,
    is_v6: u8,
    vflags: u8,
    tcp_listen: u8,
    local_port: u16,
    remote_port: u16,
    local_ip: [u8; 16],
    remote_ip: [u8; 16],
    uid: u32,
    gid: u32,
}

#[cfg(target_os = "macos")]
unsafe extern "C" {
    fn calibox_macos_fd_socket(pid: c_int, fd: i32, out: *mut RawSocketInfo) -> c_int;
}

/// Owner metadata for a local TCP or UDP socket.
#[derive(Clone, Debug)]
pub struct SocketOwner {
    pub uid: u32,
    pub path: Option<PathBuf>,
    pub name: Option<String>,
    pub gid: Option<u32>,
    pub mark: Option<u32>,
}

#[cfg(target_os = "macos")]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
struct TupleKey {
    proto: u8,
    source: SocketAddr,
    target: Option<SocketAddr>,
}

#[cfg(target_os = "macos")]
#[derive(Clone)]
struct CachedTuple {
    owner: SocketOwner,
    has_process: bool,
    recorded_at: Instant,
}

#[cfg(target_os = "macos")]
#[derive(Clone)]
struct PidMeta {
    uid: u32,
    gid: u32,
    name: Option<String>,
    path: Option<PathBuf>,
}

#[cfg(target_os = "macos")]
struct LookupState {
    tuples: HashMap<TupleKey, CachedTuple>,
    mru_pids: VecDeque<i32>,
    pid_meta: HashMap<(i32, u64, u64), PidMeta>,
}

#[cfg(target_os = "macos")]
impl LookupState {
    fn new() -> Self {
        let mut mru_pids = VecDeque::with_capacity(MAX_MRU_PIDS);
        mru_pids.push_front(std::process::id() as i32);
        Self {
            tuples: HashMap::new(),
            mru_pids,
            pid_meta: HashMap::new(),
        }
    }

    fn promote_pid(&mut self, pid: i32) {
        if let Some(pos) = self.mru_pids.iter().position(|&p| p == pid) {
            self.mru_pids.remove(pos);
        }
        self.mru_pids.push_front(pid);
        while self.mru_pids.len() > MAX_MRU_PIDS {
            self.mru_pids.pop_back();
        }
    }

    fn get_tuple(&self, key: &TupleKey, need_process: bool) -> Option<SocketOwner> {
        let entry = self.tuples.get(key)?;
        if entry.recorded_at.elapsed() > TUPLE_CACHE_TTL {
            return None;
        }
        if need_process && !entry.has_process {
            return None;
        }
        Some(entry.owner.clone())
    }

    fn insert_tuple(&mut self, key: TupleKey, owner: SocketOwner, has_process: bool) {
        if self.tuples.len() >= MAX_TUPLE_CACHE {
            let now = Instant::now();
            self.tuples
                .retain(|_, v| now.duration_since(v.recorded_at) <= TUPLE_CACHE_TTL);
            if self.tuples.len() >= MAX_TUPLE_CACHE {
                self.tuples.clear();
            }
        }
        self.tuples.insert(
            key,
            CachedTuple {
                owner,
                has_process,
                recorded_at: Instant::now(),
            },
        );
    }

    fn get_meta(&self, key: (i32, u64, u64)) -> Option<PidMeta> {
        self.pid_meta.get(&key).cloned()
    }

    fn insert_meta(&mut self, key: (i32, u64, u64), meta: PidMeta) {
        if self.pid_meta.len() >= MAX_PID_META_CACHE {
            self.pid_meta.clear();
        }
        self.pid_meta.insert(key, meta);
    }
}

#[cfg(target_os = "macos")]
fn state() -> &'static Mutex<LookupState> {
    static STATE: OnceLock<Mutex<LookupState>> = OnceLock::new();
    STATE.get_or_init(|| Mutex::new(LookupState::new()))
}

fn canonical_addr(addr: SocketAddr) -> SocketAddr {
    SocketAddr::new(addr.ip().to_canonical(), addr.port())
}

fn decode_ip(v6: u8, raw: &[u8; 16]) -> IpAddr {
    if v6 != 0 {
        IpAddr::V6(Ipv6Addr::from(*raw)).to_canonical()
    } else {
        let octets: [u8; 4] = [raw[0], raw[1], raw[2], raw[3]];
        IpAddr::V4(Ipv4Addr::from(octets))
    }
}

fn parse_proto(network: &str) -> Option<u8> {
    match network {
        "tcp" => Some(SOCK_KIND_TCP),
        "udp" => Some(SOCK_KIND_UDP),
        _ => None,
    }
}

/// Fast non-blocking cache lookup for a recently resolved socket owner.
#[cfg(target_os = "macos")]
pub fn socket_owner_quick(
    source: SocketAddr,
    target: Option<SocketAddr>,
    network: &str,
    need_process: bool,
) -> Option<SocketOwner> {
    let proto = parse_proto(network)?;
    let key = TupleKey {
        proto,
        source: canonical_addr(source),
        target: target.map(canonical_addr),
    };
    let guard = state().try_lock()?;
    guard.get_tuple(&key, need_process)
}

/// Look up the process and UID/GID owning `source` (and optionally connected to `target`).
#[cfg(target_os = "macos")]
pub fn socket_owner(
    source: SocketAddr,
    target: Option<SocketAddr>,
    network: &str,
    need_process: bool,
) -> Option<SocketOwner> {
    let proto = parse_proto(network)?;
    let source = canonical_addr(source);
    let target = target.map(canonical_addr);
    let key = TupleKey {
        proto,
        source,
        target,
    };

    let mru_snapshot: Vec<i32> = {
        let guard = state().lock();
        if let Some(cached) = guard.get_tuple(&key, need_process) {
            return Some(cached);
        }
        guard.mru_pids.iter().copied().collect()
    };

    let mut seen_pids = HashSet::with_capacity(mru_snapshot.len());
    let mut wildcard_match: Option<(i32, u32, u32)> = None;

    for pid in mru_snapshot {
        if pid <= 0 || !seen_pids.insert(pid) {
            continue;
        }
        match scan_pid(pid, proto, source, target) {
            MatchKind::Exact(uid, gid) => {
                let owner = build_owner(pid, uid, gid, need_process);
                let mut guard = state().lock();
                guard.promote_pid(pid);
                guard.insert_tuple(key, owner.clone(), need_process);
                return Some(owner);
            }
            MatchKind::Wildcard(uid, gid) if wildcard_match.is_none() => {
                wildcard_match = Some((pid, uid, gid));
            }
            _ => {}
        }
    }

    for pid in list_all_pids() {
        if pid <= 0 || !seen_pids.insert(pid) {
            continue;
        }
        match scan_pid(pid, proto, source, target) {
            MatchKind::Exact(uid, gid) => {
                let owner = build_owner(pid, uid, gid, need_process);
                let mut guard = state().lock();
                guard.promote_pid(pid);
                guard.insert_tuple(key, owner.clone(), need_process);
                return Some(owner);
            }
            MatchKind::Wildcard(uid, gid) if wildcard_match.is_none() => {
                wildcard_match = Some((pid, uid, gid));
            }
            _ => {}
        }
    }

    if let Some((pid, uid, gid)) = wildcard_match {
        let owner = build_owner(pid, uid, gid, need_process);
        let mut guard = state().lock();
        guard.promote_pid(pid);
        guard.insert_tuple(key, owner.clone(), need_process);
        return Some(owner);
    }

    None
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum MatchKind {
    None,
    Wildcard(u32, u32),
    Exact(u32, u32),
}

fn match_raw_socket(
    proto: u8,
    source: SocketAddr,
    target: Option<SocketAddr>,
    sock: &RawSocketInfo,
) -> MatchKind {
    if sock.kind != proto || sock.local_port != source.port() {
        return MatchKind::None;
    }
    let local_ip = decode_ip(sock.is_v6, &sock.local_ip);
    if proto == SOCK_KIND_TCP {
        if sock.tcp_listen != 0 || local_ip != source.ip() {
            return MatchKind::None;
        }
        if let Some(dst) = target {
            let remote_ip = decode_ip(sock.is_v6, &sock.remote_ip);
            if sock.remote_port != dst.port() || remote_ip != dst.ip() {
                return MatchKind::None;
            }
        }
        MatchKind::Exact(sock.uid, sock.gid)
    } else if local_ip == source.ip() {
        MatchKind::Exact(sock.uid, sock.gid)
    } else if local_ip.is_unspecified() {
        let family_ok = if source.is_ipv4() {
            (sock.vflags & VFLAG_IPV4) != 0
        } else {
            (sock.vflags & VFLAG_IPV6) != 0
        };
        if family_ok {
            MatchKind::Wildcard(sock.uid, sock.gid)
        } else {
            MatchKind::None
        }
    } else {
        MatchKind::None
    }
}

#[cfg(target_os = "macos")]
fn list_all_pids() -> Vec<i32> {
    // SAFETY: passing null buffer queries the required byte capacity.
    let needed = unsafe { libc::proc_listallpids(std::ptr::null_mut(), 0) };
    if needed <= 0 {
        return Vec::new();
    }
    let cap = (needed as usize).saturating_add(64);
    let mut pids = vec![0i32; cap];
    let bytes = (pids.len() * size_of::<i32>()) as c_int;
    // SAFETY: `pids` is writable for `bytes`.
    let ret = unsafe { libc::proc_listallpids(pids.as_mut_ptr().cast::<c_void>(), bytes) };
    if ret <= 0 {
        return Vec::new();
    }
    let count = (ret as usize).min(pids.len());
    pids.truncate(count);
    pids
}

#[cfg(target_os = "macos")]
fn scan_pid(pid: i32, proto: u8, source: SocketAddr, target: Option<SocketAddr>) -> MatchKind {
    // SAFETY: null buffer queries the byte size needed for the process FD table.
    let needed =
        unsafe { libc::proc_pidinfo(pid, libc::PROC_PIDLISTFDS, 0, std::ptr::null_mut(), 0) };
    if needed <= 0 {
        return MatchKind::None;
    }
    let fd_size = size_of::<libc::proc_fdinfo>();
    let count_est = ((needed as usize) / fd_size).saturating_add(16).min(16_384);
    let mut fds = vec![
        libc::proc_fdinfo {
            proc_fd: 0,
            proc_fdtype: 0
        };
        count_est
    ];
    let bytes = (fds.len() * fd_size) as c_int;
    // SAFETY: `fds` is writable for `bytes`.
    let ret = unsafe {
        libc::proc_pidinfo(
            pid,
            libc::PROC_PIDLISTFDS,
            0,
            fds.as_mut_ptr().cast::<c_void>(),
            bytes,
        )
    };
    if ret <= 0 {
        return MatchKind::None;
    }
    let count = ((ret as usize) / fd_size).min(fds.len());
    let mut wildcard = None;

    for info in &fds[..count] {
        if info.proc_fdtype != libc::PROX_FDTYPE_SOCKET as u32 {
            continue;
        }
        let mut raw = MaybeUninit::<RawSocketInfo>::uninit();
        // SAFETY: `raw` points to valid stack storage of `RawSocketInfo`.
        let rc = unsafe { calibox_macos_fd_socket(pid, info.proc_fd, raw.as_mut_ptr()) };
        if rc != 0 {
            continue;
        }
        // SAFETY: `calibox_macos_fd_socket` returned 0 after initializing all fields.
        let sock = unsafe { raw.assume_init() };
        match match_raw_socket(proto, source, target, &sock) {
            MatchKind::Exact(uid, gid) => return MatchKind::Exact(uid, gid),
            MatchKind::Wildcard(uid, gid) if wildcard.is_none() => {
                wildcard = Some((uid, gid));
            }
            _ => {}
        }
    }

    match wildcard {
        Some((uid, gid)) => MatchKind::Wildcard(uid, gid),
        None => MatchKind::None,
    }
}

#[cfg(target_os = "macos")]
fn c_chars_to_string(chars: &[libc::c_char]) -> Option<String> {
    let nul = chars.iter().position(|&c| c == 0).unwrap_or(chars.len());
    if nul == 0 {
        return None;
    }
    let bytes: Vec<u8> = chars[..nul].iter().map(|&c| c as u8).collect();
    let s = String::from_utf8_lossy(&bytes).into_owned();
    (!s.is_empty()).then_some(s)
}

#[cfg(target_os = "macos")]
fn read_pid_meta(pid: i32, fallback_uid: u32, fallback_gid: u32) -> PidMeta {
    let mut bsd = MaybeUninit::<libc::proc_bsdinfo>::zeroed();
    // SAFETY: `bsd` is writable for `size_of::<proc_bsdinfo>()`.
    let rc = unsafe {
        libc::proc_pidinfo(
            pid,
            libc::PROC_PIDTBSDINFO,
            0,
            bsd.as_mut_ptr().cast::<c_void>(),
            size_of::<libc::proc_bsdinfo>() as c_int,
        )
    };
    if rc == size_of::<libc::proc_bsdinfo>() as c_int {
        // SAFETY: kernel filled the full `proc_bsdinfo` struct.
        let bsd = unsafe { bsd.assume_init() };
        let key = (pid, bsd.pbi_start_tvsec, bsd.pbi_start_tvusec);
        if let Some(cached) = state().lock().get_meta(key) {
            return cached;
        }
        let path = read_pid_path(pid);
        let name = path
            .as_ref()
            .and_then(|p| p.file_name())
            .map(|n| n.to_string_lossy().into_owned())
            .or_else(|| c_chars_to_string(&bsd.pbi_name))
            .or_else(|| c_chars_to_string(&bsd.pbi_comm));
        let meta = PidMeta {
            uid: bsd.pbi_uid,
            gid: bsd.pbi_gid,
            name,
            path,
        };
        state().lock().insert_meta(key, meta.clone());
        return meta;
    }
    let path = read_pid_path(pid);
    let name = path
        .as_ref()
        .and_then(|p| p.file_name())
        .map(|n| n.to_string_lossy().into_owned());
    PidMeta {
        uid: fallback_uid,
        gid: fallback_gid,
        name,
        path,
    }
}

#[cfg(target_os = "macos")]
fn read_pid_path(pid: i32) -> Option<PathBuf> {
    let mut buf = vec![0u8; libc::PROC_PIDPATHINFO_MAXSIZE as usize];
    // SAFETY: `buf` is writable for `buf.len()` bytes.
    let len =
        unsafe { libc::proc_pidpath(pid, buf.as_mut_ptr().cast::<c_void>(), buf.len() as u32) };
    if len <= 0 {
        return None;
    }
    let slice = &buf[..(len as usize).min(buf.len())];
    let text = if slice.contains(&0) {
        CStr::from_bytes_until_nul(slice)
            .ok()?
            .to_string_lossy()
            .into_owned()
    } else {
        String::from_utf8_lossy(slice).into_owned()
    };
    (!text.is_empty()).then(|| PathBuf::from(text))
}

#[cfg(target_os = "macos")]
fn build_owner(pid: i32, sock_uid: u32, sock_gid: u32, need_process: bool) -> SocketOwner {
    if !need_process {
        let meta = read_pid_meta(pid, sock_uid, sock_gid);
        return SocketOwner {
            uid: meta.uid,
            path: None,
            name: None,
            gid: Some(meta.gid),
            mark: None,
        };
    }
    let meta = read_pid_meta(pid, sock_uid, sock_gid);
    SocketOwner {
        uid: meta.uid,
        path: meta.path,
        name: meta.name,
        gid: Some(meta.gid),
        mark: None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wildcard_udp_matches_only_compatible_ip_families() {
        let port = 5353u16;
        let q4: SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();
        let q6: SocketAddr = format!("[::1]:{port}").parse().unwrap();

        let v4_wildcard = RawSocketInfo {
            kind: SOCK_KIND_UDP,
            is_v6: 0,
            vflags: VFLAG_IPV4,
            tcp_listen: 0,
            local_port: port,
            remote_port: 0,
            local_ip: [0; 16],
            remote_ip: [0; 16],
            uid: 501,
            gid: 20,
        };
        assert_eq!(
            match_raw_socket(SOCK_KIND_UDP, q4, None, &v4_wildcard),
            MatchKind::Wildcard(501, 20)
        );
        assert_eq!(
            match_raw_socket(SOCK_KIND_UDP, q6, None, &v4_wildcard),
            MatchKind::None,
            "IPv4 0.0.0.0 socket cannot send IPv6 packets"
        );

        let v6_only_wildcard = RawSocketInfo {
            is_v6: 1,
            vflags: VFLAG_IPV6,
            uid: 502,
            ..v4_wildcard
        };
        assert_eq!(
            match_raw_socket(SOCK_KIND_UDP, q6, None, &v6_only_wildcard),
            MatchKind::Wildcard(502, 20)
        );
        assert_eq!(
            match_raw_socket(SOCK_KIND_UDP, q4, None, &v6_only_wildcard),
            MatchKind::None,
            "IPV6_V6ONLY [::] socket cannot send IPv4 packets"
        );

        let dual_stack_wildcard = RawSocketInfo {
            is_v6: 1,
            vflags: VFLAG_IPV4 | VFLAG_IPV6,
            uid: 503,
            ..v4_wildcard
        };
        assert_eq!(
            match_raw_socket(SOCK_KIND_UDP, q4, None, &dual_stack_wildcard),
            MatchKind::Wildcard(503, 20)
        );
        assert_eq!(
            match_raw_socket(SOCK_KIND_UDP, q6, None, &dual_stack_wildcard),
            MatchKind::Wildcard(503, 20)
        );
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn resolves_current_process_for_tcp_and_udp_v4_v6_and_caches() {
        use std::net::{TcpListener, TcpStream, UdpSocket};
        let exe = std::env::current_exe().unwrap();
        let exe_name = exe.file_name().unwrap().to_string_lossy().into_owned();
        let my_uid = unsafe { libc::geteuid() };
        let my_gid = unsafe { libc::getegid() };

        let check_owner = |owner: SocketOwner, label: &str| {
            assert_eq!(owner.uid, my_uid, "{label} uid");
            assert_eq!(owner.gid, Some(my_gid), "{label} gid");
            assert_eq!(
                owner.name.as_deref(),
                Some(exe_name.as_str()),
                "{label} name"
            );
            assert_eq!(owner.path.as_deref(), Some(exe.as_path()), "{label} path");
            assert_eq!(owner.mark, None, "{label} mark");
        };

        // IPv4 TCP
        let l4 = TcpListener::bind("127.0.0.1:0").unwrap();
        let s4 = l4.local_addr().unwrap();
        let c4 = TcpStream::connect(s4).unwrap();
        let (_a4, peer4) = l4.accept().unwrap();
        check_owner(
            socket_owner(peer4, Some(s4), "tcp", true).expect("ipv4 tcp owner"),
            "ipv4 tcp",
        );
        check_owner(
            socket_owner_quick(peer4, Some(s4), "tcp", true).expect("ipv4 tcp quick cache"),
            "ipv4 tcp quick",
        );
        drop(c4);

        // IPv6 TCP (skip only if IPv6 loopback is unavailable)
        if let Ok(l6) = TcpListener::bind("[::1]:0") {
            let s6 = l6.local_addr().unwrap();
            let c6 = TcpStream::connect(s6).unwrap();
            let (_a6, peer6) = l6.accept().unwrap();
            check_owner(
                socket_owner(peer6, Some(s6), "tcp", true).expect("ipv6 tcp owner"),
                "ipv6 tcp",
            );
            drop(c6);
        }

        // Dual-stack `[::]` TCP connected over IPv4 loopback and IPv6 loopback
        if let Ok(ls) = socket2::Socket::new(socket2::Domain::IPV6, socket2::Type::STREAM, None)
            && ls.set_only_v6(false).is_ok()
            && ls
                .bind(&"[::]:0".parse::<SocketAddr>().unwrap().into())
                .is_ok()
            && ls.listen(16).is_ok()
        {
            let port = ls.local_addr().unwrap().as_socket().unwrap().port();
            let dst4: SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();
            let _cd4 = TcpStream::connect(dst4).unwrap();
            let (_ad4, peer_ds4) = ls.accept().unwrap();
            let peer_ds4 = canonical_addr(peer_ds4.as_socket().unwrap());
            check_owner(
                socket_owner(peer_ds4, Some(dst4), "tcp", true).expect("dual-stack v4 tcp owner"),
                "dual-stack v4 tcp",
            );

            let dst6: SocketAddr = format!("[::1]:{port}").parse().unwrap();
            if let Ok(_cd6) = TcpStream::connect(dst6) {
                let (_ad6, peer_ds6) = ls.accept().unwrap();
                let peer_ds6 = canonical_addr(peer_ds6.as_socket().unwrap());
                check_owner(
                    socket_owner(peer_ds6, Some(dst6), "tcp", true)
                        .expect("dual-stack v6 tcp owner"),
                    "dual-stack v6 tcp",
                );
            }
        }

        // Bound IPv4 UDP
        let u4 = UdpSocket::bind("127.0.0.1:0").unwrap();
        let u4_addr = u4.local_addr().unwrap();
        check_owner(
            socket_owner(u4_addr, None, "udp", true).expect("bound ipv4 udp owner"),
            "bound ipv4 udp",
        );

        // Wildcard IPv4 UDP queried with concrete 127.0.0.1 source IP
        let uw = UdpSocket::bind("0.0.0.0:0").unwrap();
        let uw_port = uw.local_addr().unwrap().port();
        let uw_query: SocketAddr = format!("127.0.0.1:{uw_port}").parse().unwrap();
        check_owner(
            socket_owner(uw_query, None, "udp", true).expect("wildcard ipv4 udp owner"),
            "wildcard ipv4 udp",
        );
        check_owner(
            socket_owner_quick(uw_query, None, "udp", true).expect("wildcard udp quick cache"),
            "wildcard udp quick",
        );

        // Dual-stack wildcard `[::]:0` UDP queried with `[::1]` and `127.0.0.1`
        if let Ok(uds) = socket2::Socket::new(socket2::Domain::IPV6, socket2::Type::DGRAM, None)
            && uds.set_only_v6(false).is_ok()
            && uds
                .bind(&"[::]:0".parse::<SocketAddr>().unwrap().into())
                .is_ok()
        {
            let uds_port = uds.local_addr().unwrap().as_socket().unwrap().port();
            let uds_query6: SocketAddr = format!("[::1]:{uds_port}").parse().unwrap();
            check_owner(
                socket_owner(uds_query6, None, "udp", true).expect("dual-stack v6 udp owner"),
                "dual-stack v6 udp",
            );
            let uds_query4: SocketAddr = format!("127.0.0.1:{uds_port}").parse().unwrap();
            check_owner(
                socket_owner(uds_query4, None, "udp", true).expect("dual-stack v4 udp owner"),
                "dual-stack v4 udp",
            );
        }

        // IPv6-only wildcard `[::]` UDP must not match an IPv4 source on the same port.
        if let Ok(p4) = UdpSocket::bind("127.0.0.1:0") {
            let port = p4.local_addr().unwrap().port();
            if let Ok(uv6) = socket2::Socket::new(socket2::Domain::IPV6, socket2::Type::DGRAM, None)
                && uv6.set_only_v6(true).is_ok()
                && uv6
                    .bind(&format!("[::]:{port}").parse::<SocketAddr>().unwrap().into())
                    .is_ok()
            {
                drop(p4);
                let q4: SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();
                let q6: SocketAddr = format!("[::1]:{port}").parse().unwrap();
                assert!(socket_owner(q4, None, "udp", true).is_none());
                check_owner(
                    socket_owner(q6, None, "udp", true).expect("v6-only wildcard udp owner"),
                    "v6-only wildcard udp",
                );
            }
        }

        // IPv6 UDP
        if let Ok(u6) = UdpSocket::bind("[::1]:0") {
            let u6_addr = u6.local_addr().unwrap();
            check_owner(
                socket_owner(u6_addr, None, "udp", true).expect("ipv6 udp owner"),
                "ipv6 udp",
            );
        }
    }
}
