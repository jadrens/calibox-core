//! Process ownership lookup for local TCP/UDP sockets via `iphlpapi`.

use std::{
    collections::HashMap,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    path::PathBuf,
    sync::{Mutex, OnceLock},
};

use windows_sys::Win32::{
    Foundation::{CloseHandle, ERROR_INSUFFICIENT_BUFFER, FILETIME, HANDLE, NO_ERROR},
    NetworkManagement::IpHelper::{
        GetExtendedTcpTable, GetExtendedUdpTable, MIB_TCP6ROW_OWNER_PID, MIB_TCP6TABLE_OWNER_PID,
        MIB_TCPROW_OWNER_PID, MIB_TCPTABLE_OWNER_PID, MIB_UDP6ROW_OWNER_PID,
        MIB_UDP6TABLE_OWNER_PID, MIB_UDPROW_OWNER_PID, MIB_UDPTABLE_OWNER_PID,
        TCP_TABLE_OWNER_PID_ALL, TCP_TABLE_OWNER_PID_CONNECTIONS, UDP_TABLE_OWNER_PID,
    },
    Networking::WinSock::{AF_INET, AF_INET6},
    System::Threading::{
        GetProcessTimes, OpenProcess, PROCESS_NAME_WIN32, PROCESS_QUERY_LIMITED_INFORMATION,
        QueryFullProcessImageNameW,
    },
};

const MAX_PID_CACHE: usize = 512;

/// Owner metadata for a local TCP or UDP socket.
#[derive(Clone, Debug)]
pub struct SocketOwner {
    pub uid: u32,
    pub path: Option<PathBuf>,
    pub name: Option<String>,
    pub gid: Option<u32>,
    pub mark: Option<u32>,
}

type PidCacheEntry = (Option<String>, Option<PathBuf>);

fn pid_cache() -> &'static Mutex<HashMap<(u32, u64), PidCacheEntry>> {
    static CACHE: OnceLock<Mutex<HashMap<(u32, u64), PidCacheEntry>>> = OnceLock::new();
    CACHE.get_or_init(Default::default)
}

struct ProcessHandle(HANDLE);
impl Drop for ProcessHandle {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: handle was opened by OpenProcess.
            unsafe {
                CloseHandle(self.0);
            }
        }
    }
}

/// Look up the process owning `source` (and optionally connected to `target`).
pub fn socket_owner(
    source: SocketAddr,
    target: Option<SocketAddr>,
    network: &str,
    inspect_process: bool,
) -> Option<SocketOwner> {
    let pid = find_owning_pid(source, target, network)?;
    if pid == 0 {
        return None;
    }
    if !inspect_process {
        return Some(SocketOwner {
            uid: 0,
            path: None,
            name: None,
            gid: None,
            mark: None,
        });
    }
    let (name, path) = resolve_pid_image(pid)?;
    Some(SocketOwner {
        uid: 0,
        path,
        name,
        gid: None,
        mark: None,
    })
}

fn find_owning_pid(source: SocketAddr, target: Option<SocketAddr>, network: &str) -> Option<u32> {
    let src_ip = source.ip().to_canonical();
    let src_port = source.port();
    let dst = target.map(|t| (t.ip().to_canonical(), t.port()));
    if network.eq_ignore_ascii_case("tcp") {
        find_tcp_pid(src_ip, src_port, dst)
    } else if network.eq_ignore_ascii_case("udp") {
        find_udp_pid(src_ip, src_port)
    } else {
        None
    }
}

#[inline]
fn decode_port(raw_dw_port: u32) -> u16 {
    u16::from_be(raw_dw_port as u16)
}

fn query_extended_table(is_tcp: bool, family: u32, tcp_class: i32) -> Option<Vec<u64>> {
    let mut size: u32 = 16 * 1024;
    for _ in 0..5 {
        let mut buf: Vec<u64> = vec![0u64; (size as usize).div_ceil(8)];
        let rc = if is_tcp {
            // SAFETY: `buf` is 8-byte aligned and holds at least `size` writable bytes.
            unsafe {
                GetExtendedTcpTable(buf.as_mut_ptr().cast(), &mut size, 0, family, tcp_class, 0)
            }
        } else {
            // SAFETY: `buf` is 8-byte aligned and holds at least `size` writable bytes.
            unsafe {
                GetExtendedUdpTable(
                    buf.as_mut_ptr().cast(),
                    &mut size,
                    0,
                    family,
                    UDP_TABLE_OWNER_PID,
                    0,
                )
            }
        };
        if rc == NO_ERROR {
            return Some(buf);
        }
        if rc != ERROR_INSUFFICIENT_BUFFER {
            return None;
        }
        // Grow slightly to avoid racing with newly opened sockets.
        size = size.saturating_add(4096);
    }
    None
}

fn find_tcp_pid(src_ip: IpAddr, src_port: u16, target: Option<(IpAddr, u16)>) -> Option<u32> {
    if let IpAddr::V4(src_v4) = src_ip {
        for class in [TCP_TABLE_OWNER_PID_CONNECTIONS, TCP_TABLE_OWNER_PID_ALL] {
            if let Some(pid) = scan_tcp_v4(src_v4, src_port, target, class) {
                return Some(pid);
            }
        }
        // Dual-stack IPv6 sockets may hold IPv4-mapped peers.
        for class in [TCP_TABLE_OWNER_PID_CONNECTIONS, TCP_TABLE_OWNER_PID_ALL] {
            if let Some(pid) = scan_tcp_v6(src_ip, src_port, target, class) {
                return Some(pid);
            }
        }
        return None;
    }
    for class in [TCP_TABLE_OWNER_PID_CONNECTIONS, TCP_TABLE_OWNER_PID_ALL] {
        if let Some(pid) = scan_tcp_v6(src_ip, src_port, target, class) {
            return Some(pid);
        }
    }
    None
}

fn scan_tcp_v4(
    src_v4: Ipv4Addr,
    src_port: u16,
    target: Option<(IpAddr, u16)>,
    class: i32,
) -> Option<u32> {
    let buf = query_extended_table(true, u32::from(AF_INET), class)?;
    if buf.is_empty() {
        return None;
    }
    // SAFETY: `buf` contains a valid MIB_TCPTABLE_OWNER_PID header followed by `dwNumEntries` rows.
    let table = unsafe { &*(buf.as_ptr().cast::<MIB_TCPTABLE_OWNER_PID>()) };
    let count = table.dwNumEntries as usize;
    let max_rows = (buf.len() * 8)
        .saturating_sub(std::mem::offset_of!(MIB_TCPTABLE_OWNER_PID, table))
        / size_of::<MIB_TCPROW_OWNER_PID>();
    let rows = unsafe { std::slice::from_raw_parts(table.table.as_ptr(), count.min(max_rows)) };

    let mut local_match: Option<u32> = None;
    let mut ambiguous = false;
    for row in rows {
        if row.dwOwningPid == 0 || decode_port(row.dwLocalPort) != src_port {
            continue;
        }
        let local_ip = Ipv4Addr::from(u32::from_be(row.dwLocalAddr));
        if local_ip != src_v4 && !local_ip.is_unspecified() {
            continue;
        }
        if let Some((IpAddr::V4(dst_v4), dst_port)) = target {
            let remote_ip = Ipv4Addr::from(u32::from_be(row.dwRemoteAddr));
            let remote_port = decode_port(row.dwRemotePort);
            if remote_ip == dst_v4 && remote_port == dst_port {
                return Some(row.dwOwningPid);
            }
        }
        match local_match {
            None => local_match = Some(row.dwOwningPid),
            Some(prev) if prev != row.dwOwningPid => ambiguous = true,
            _ => {}
        }
    }
    (!ambiguous).then_some(local_match).flatten()
}

fn scan_tcp_v6(
    src_ip: IpAddr,
    src_port: u16,
    target: Option<(IpAddr, u16)>,
    class: i32,
) -> Option<u32> {
    let buf = query_extended_table(true, u32::from(AF_INET6), class)?;
    if buf.is_empty() {
        return None;
    }
    // SAFETY: `buf` contains a valid MIB_TCP6TABLE_OWNER_PID header followed by `dwNumEntries` rows.
    let table = unsafe { &*(buf.as_ptr().cast::<MIB_TCP6TABLE_OWNER_PID>()) };
    let count = table.dwNumEntries as usize;
    let max_rows = (buf.len() * 8)
        .saturating_sub(std::mem::offset_of!(MIB_TCP6TABLE_OWNER_PID, table))
        / size_of::<MIB_TCP6ROW_OWNER_PID>();
    let rows = unsafe { std::slice::from_raw_parts(table.table.as_ptr(), count.min(max_rows)) };

    let mut local_match: Option<u32> = None;
    let mut ambiguous = false;
    for row in rows {
        if row.dwOwningPid == 0 || decode_port(row.dwLocalPort) != src_port {
            continue;
        }
        let local_ip = IpAddr::V6(Ipv6Addr::from(row.ucLocalAddr)).to_canonical();
        if local_ip != src_ip && !local_ip.is_unspecified() {
            continue;
        }
        if let Some((dst_ip, dst_port)) = target {
            let remote_ip = IpAddr::V6(Ipv6Addr::from(row.ucRemoteAddr)).to_canonical();
            let remote_port = decode_port(row.dwRemotePort);
            if remote_ip == dst_ip && remote_port == dst_port {
                return Some(row.dwOwningPid);
            }
        }
        match local_match {
            None => local_match = Some(row.dwOwningPid),
            Some(prev) if prev != row.dwOwningPid => ambiguous = true,
            _ => {}
        }
    }
    (!ambiguous).then_some(local_match).flatten()
}

fn find_udp_pid(src_ip: IpAddr, src_port: u16) -> Option<u32> {
    if let IpAddr::V4(src_v4) = src_ip
        && let Some(pid) = scan_udp_v4(src_v4, src_port)
    {
        return Some(pid);
    }
    scan_udp_v6(src_ip, src_port)
}

fn scan_udp_v4(src_v4: Ipv4Addr, src_port: u16) -> Option<u32> {
    let buf = query_extended_table(false, u32::from(AF_INET), 0)?;
    if buf.is_empty() {
        return None;
    }
    // SAFETY: `buf` contains a valid MIB_UDPTABLE_OWNER_PID header followed by `dwNumEntries` rows.
    let table = unsafe { &*(buf.as_ptr().cast::<MIB_UDPTABLE_OWNER_PID>()) };
    let count = table.dwNumEntries as usize;
    let max_rows = (buf.len() * 8)
        .saturating_sub(std::mem::offset_of!(MIB_UDPTABLE_OWNER_PID, table))
        / size_of::<MIB_UDPROW_OWNER_PID>();
    let rows = unsafe { std::slice::from_raw_parts(table.table.as_ptr(), count.min(max_rows)) };

    let mut wildcard_match: Option<u32> = None;
    for row in rows {
        if row.dwOwningPid == 0 || decode_port(row.dwLocalPort) != src_port {
            continue;
        }
        let local_ip = Ipv4Addr::from(u32::from_be(row.dwLocalAddr));
        if local_ip == src_v4 {
            return Some(row.dwOwningPid);
        }
        if local_ip.is_unspecified() && wildcard_match.is_none() {
            wildcard_match = Some(row.dwOwningPid);
        }
    }
    wildcard_match
}

fn scan_udp_v6(src_ip: IpAddr, src_port: u16) -> Option<u32> {
    let buf = query_extended_table(false, u32::from(AF_INET6), 0)?;
    if buf.is_empty() {
        return None;
    }
    // SAFETY: `buf` contains a valid MIB_UDP6TABLE_OWNER_PID header followed by `dwNumEntries` rows.
    let table = unsafe { &*(buf.as_ptr().cast::<MIB_UDP6TABLE_OWNER_PID>()) };
    let count = table.dwNumEntries as usize;
    let max_rows = (buf.len() * 8)
        .saturating_sub(std::mem::offset_of!(MIB_UDP6TABLE_OWNER_PID, table))
        / size_of::<MIB_UDP6ROW_OWNER_PID>();
    let rows = unsafe { std::slice::from_raw_parts(table.table.as_ptr(), count.min(max_rows)) };

    let mut wildcard_match: Option<u32> = None;
    for row in rows {
        if row.dwOwningPid == 0 || decode_port(row.dwLocalPort) != src_port {
            continue;
        }
        let local_ip = IpAddr::V6(Ipv6Addr::from(row.ucLocalAddr)).to_canonical();
        if local_ip == src_ip {
            return Some(row.dwOwningPid);
        }
        if local_ip.is_unspecified() && wildcard_match.is_none() {
            wildcard_match = Some(row.dwOwningPid);
        }
    }
    wildcard_match
}

fn resolve_pid_image(pid: u32) -> Option<PidCacheEntry> {
    if pid == 4 {
        return Some((Some("System".to_owned()), None));
    }
    // SAFETY: OpenProcess returns null on error (e.g. ERROR_ACCESS_DENIED on protected processes).
    let raw = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
    if raw.is_null() {
        return None;
    }
    let handle = ProcessHandle(raw);
    let mut create = FILETIME {
        dwLowDateTime: 0,
        dwHighDateTime: 0,
    };
    let mut exit = create;
    let mut kernel = create;
    let mut user = create;
    // SAFETY: handle is valid and FILETIME pointers are valid writable stack slots.
    let creation_key = if unsafe {
        GetProcessTimes(handle.0, &mut create, &mut exit, &mut kernel, &mut user)
    } != 0
    {
        Some((u64::from(create.dwHighDateTime) << 32) | u64::from(create.dwLowDateTime))
    } else {
        None
    };

    if let Some(ct) = creation_key
        && let Ok(guard) = pid_cache().lock()
        && let Some(cached) = guard.get(&(pid, ct))
    {
        return Some(cached.clone());
    }

    let mut wide = vec![0u16; 1024];
    let mut len = wide.len() as u32;
    // SAFETY: `wide` holds `len` writable UTF-16 code units.
    if unsafe {
        QueryFullProcessImageNameW(handle.0, PROCESS_NAME_WIN32, wide.as_mut_ptr(), &mut len)
    } == 0
    {
        return None;
    }
    let path = PathBuf::from(String::from_utf16_lossy(&wide[..len as usize]));
    let name = path.file_name().map(|n| n.to_string_lossy().into_owned());
    let entry = (name, Some(path));

    if let Some(ct) = creation_key
        && let Ok(mut guard) = pid_cache().lock()
    {
        if guard.len() >= MAX_PID_CACHE {
            guard.clear();
        }
        guard.insert((pid, ct), entry.clone());
    }
    Some(entry)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{TcpListener, TcpStream, UdpSocket};

    #[test]
    fn decode_port_uses_network_byte_order() {
        assert_eq!(decode_port(u32::from(443u16.to_be())), 443);
        assert_eq!(decode_port(u32::from(7890u16.to_be())), 7890);
        assert_eq!(decode_port(u32::from(53u16.to_be())), 53);
    }

    #[test]
    fn socket_owner_resolves_current_process_for_tcp_and_udp() {
        let exe = std::env::current_exe().unwrap();
        let exe_name = exe.file_name().unwrap().to_string_lossy().to_lowercase();

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let server_addr = listener.local_addr().unwrap();
        let client = TcpStream::connect(server_addr).unwrap();
        let (_accepted, client_addr) = listener.accept().unwrap();

        let tcp_owner = socket_owner(client_addr, Some(server_addr), "tcp", true)
            .expect("should resolve TCP socket owner");
        assert!(
            tcp_owner
                .name
                .as_deref()
                .is_some_and(|n| n.to_lowercase() == exe_name),
            "unexpected TCP owner: {tcp_owner:?}, expected {exe_name}"
        );
        assert!(tcp_owner.path.is_some());

        // Inspect without process image returns Some with empty name/path.
        let quick = socket_owner(client_addr, Some(server_addr), "tcp", false)
            .expect("should detect TCP socket without process info");
        assert!(quick.name.is_none());
        drop(client);

        let udp = UdpSocket::bind("127.0.0.1:0").unwrap();
        let udp_addr = udp.local_addr().unwrap();
        let udp_owner =
            socket_owner(udp_addr, None, "udp", true).expect("should resolve UDP socket owner");
        assert!(
            udp_owner
                .name
                .as_deref()
                .is_some_and(|n| n.to_lowercase() == exe_name),
            "unexpected UDP owner: {udp_owner:?}, expected {exe_name}"
        );
    }
}
