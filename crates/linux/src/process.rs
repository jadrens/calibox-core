use std::fs;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::{Path, PathBuf};

/// Find the executable that owns a local TCP or UDP source socket.
///
/// This scans procfs synchronously. Unknown protocols, ambiguous sockets and
/// processes that disappear or cannot be inspected yield `None`.
pub fn process(source: SocketAddr, network: &str) -> Option<PathBuf> {
    socket_owner(source, network, true)?.path
}

/// The kernel can expose the socket UID even when the process directory is private.
#[derive(Debug)]
pub struct SocketOwner {
    pub uid: u32,
    pub path: Option<PathBuf>,
    pub name: Option<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Socket {
    inode: u64,
    uid: u32,
}

/// Skip the per-PID scan when only UID rules are present.
pub fn socket_owner(
    source: SocketAddr,
    network: &str,
    inspect_process: bool,
) -> Option<SocketOwner> {
    let tables = match network {
        "tcp" => ["/proc/net/tcp", "/proc/net/tcp6"],
        "udp" => ["/proc/net/udp", "/proc/net/udp6"],
        _ => return None,
    };
    let ip = source.ip().to_canonical();
    if source.port() == 0 || ip.is_unspecified() {
        return None;
    }

    let mut matches = Candidates::default();
    for table in tables {
        if let Ok(contents) = fs::read_to_string(table) {
            matches.scan(&contents, source, network == "udp");
        }
    }
    let socket = matches.unique(ip)?;
    let mut info = SocketOwner {
        uid: socket.uid,
        path: None,
        name: None,
    };
    if inspect_process {
        populate_process(socket.inode, &mut info);
    }
    Some(info)
}

// A UDP socket bound to a wildcard address can send from a concrete IP.
// Retain only unique matches at the most specific level.
#[derive(Default)]
struct Candidates {
    exact: Option<Socket>,
    wildcard: Option<Socket>,
}

impl Candidates {
    fn scan(&mut self, table: &str, source: SocketAddr, udp: bool) {
        let ip = source.ip().to_canonical();
        for line in table.lines() {
            let Some((addr, socket)) = socket(line, source.port(), udp) else {
                continue;
            };
            let slot = if addr == ip {
                &mut self.exact
            } else if udp && addr.is_unspecified() && addr.is_ipv4() == ip.is_ipv4() {
                &mut self.wildcard
            } else {
                continue;
            };
            // Kernel inode 0 is excluded by socket(), so it denotes ambiguity.
            if slot.is_some_and(|previous| previous != socket) {
                *slot = Some(Socket { inode: 0, ..socket });
            } else {
                *slot = Some(socket);
            }
        }
    }

    fn unique(&self, ip: IpAddr) -> Option<Socket> {
        if let Some(socket) = self.exact {
            return (socket.inode != 0).then_some(socket);
        }
        // A remote client can use the same port as an unrelated wildcard
        // socket on this machine. Require a local source before attributing it.
        let socket = self.wildcard.filter(|s| s.inode != 0)?;
        let local = ip.is_loopback()
            || if_addrs::get_if_addrs()
                .is_ok_and(|interfaces| interfaces.iter().any(|iface| iface.ip() == ip));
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
    Some((parse_ip(address)?.to_canonical(), Socket { inode, uid }))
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

fn populate_process(inode: u64, info: &mut SocketOwner) {
    let target = PathBuf::from(format!("socket:[{inode}]"));
    let Ok(entries) = fs::read_dir("/proc") else {
        return;
    };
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
        let Some(fd) = socket_fd(&pid, &target) else {
            continue;
        };
        let path = fs::read_link(pid.join("exe")).ok();
        let name = process_name(&pid, path.as_deref());
        // The process may have exited or reused the descriptor during lookup.
        if (path.is_some() || name.is_some()) && fs::read_link(fd).is_ok_and(|link| link == target)
        {
            info.path = path;
            info.name = name;
            break;
        }
    }
}

fn process_name(_pid: &Path, path: Option<&Path>) -> Option<String> {
    #[cfg(target_os = "android")]
    if path.is_none_or(is_android_runtime) {
        return android_name(_pid);
    }
    Some(path?.file_name()?.to_str()?.to_owned())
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
        let uid_only = socket_owner(source, "tcp", false).unwrap();
        assert!(uid_only.path.is_none() && uid_only.name.is_none());
        assert_eq!(
            uid_only.uid,
            std::os::unix::fs::MetadataExt::uid(&fs::metadata("/proc/self").unwrap())
        );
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
}
