//! Process ownership lookup for local TCP/UDP sockets via `iphlpapi`.

use std::{
    collections::HashMap,
    net::SocketAddr,
    path::PathBuf,
    sync::{Mutex, OnceLock},
};

use windows_sys::Win32::{
    Foundation::{CloseHandle, FILETIME, HANDLE},
    System::Threading::{
        GetProcessTimes, OpenProcess, PROCESS_NAME_WIN32, PROCESS_QUERY_LIMITED_INFORMATION,
        QueryFullProcessImageNameW,
    },
};

use crate::sockets::{tcp_owner, udp_owner};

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

/// Look up the process owning `source` (and optionally connected to `target`). Name and path stay
/// empty if the process may not be opened, as with those of other users.
pub fn socket_owner(
    source: SocketAddr,
    target: Option<SocketAddr>,
    network: &str,
) -> Option<SocketOwner> {
    let pid = match network {
        "tcp" => tcp_owner(source, target)?,
        "udp" => udp_owner(source)?,
        _ => return None,
    };
    let (name, path) = resolve_pid_image(pid).unwrap_or_default();
    Some(SocketOwner {
        uid: 0,
        path,
        name,
        gid: None,
        mark: None,
    })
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
    fn socket_owner_resolves_current_process_for_tcp_and_udp() {
        let exe = std::env::current_exe().unwrap();
        let exe_name = exe.file_name().unwrap().to_string_lossy().to_lowercase();

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let server_addr = listener.local_addr().unwrap();
        let client = TcpStream::connect(server_addr).unwrap();
        let (_accepted, client_addr) = listener.accept().unwrap();

        let tcp_owner = socket_owner(client_addr, Some(server_addr), "tcp")
            .expect("should resolve TCP socket owner");
        assert!(
            tcp_owner
                .name
                .as_deref()
                .is_some_and(|n| n.to_lowercase() == exe_name),
            "unexpected TCP owner: {tcp_owner:?}, expected {exe_name}"
        );
        assert!(tcp_owner.path.is_some());

        drop(client);

        let udp = UdpSocket::bind("127.0.0.1:0").unwrap();
        let udp_addr = udp.local_addr().unwrap();
        let udp_owner =
            socket_owner(udp_addr, None, "udp").expect("should resolve UDP socket owner");
        assert!(
            udp_owner
                .name
                .as_deref()
                .is_some_and(|n| n.to_lowercase() == exe_name),
            "unexpected UDP owner: {udp_owner:?}, expected {exe_name}"
        );
    }
}
