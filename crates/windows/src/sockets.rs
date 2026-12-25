//! Which process owns a local socket. The system only hands out whole tables of sockets, which
//! takes milliseconds with thousands of them, so lookups that wait for each other share one.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::ops::ControlFlow::{self, Break, Continue};
use std::sync::Mutex;
use std::time::Instant;

use windows_sys::Win32::{
    Foundation::{ERROR_INSUFFICIENT_BUFFER, NO_ERROR},
    NetworkManagement::IpHelper::{
        GetExtendedTcpTable, GetExtendedUdpTable, MIB_TCP6ROW_OWNER_PID, MIB_TCPROW_OWNER_PID,
        MIB_UDP6ROW_OWNER_PID, MIB_UDPROW_OWNER_PID, TCP_TABLE_OWNER_PID_CONNECTIONS,
        UDP_TABLE_OWNER_PID,
    },
    Networking::WinSock::{AF_INET, AF_INET6},
};

static TCP4: Table<MIB_TCPROW_OWNER_PID> = Table::new();
static TCP6: Table<MIB_TCP6ROW_OWNER_PID> = Table::new();
static UDP4: Table<MIB_UDPROW_OWNER_PID> = Table::new();
static UDP6: Table<MIB_UDP6ROW_OWNER_PID> = Table::new();

/// The process with the TCP connection from `source`, to `target` if it is known.
pub(crate) fn tcp_owner(source: SocketAddr, target: Option<SocketAddr>) -> Option<u32> {
    let (source, target) = (canonical(source), target.map(canonical));
    // Connections over IPv4 are in its table, also those of sockets that can do both.
    if source.is_ipv4() {
        TCP4.find(source, target)
    } else {
        TCP6.find(source, target)
    }
}

/// The process with the UDP socket at `source`.
pub(crate) fn udp_owner(source: SocketAddr) -> Option<u32> {
    let source = canonical(source);
    // Sockets that can do both are in both tables.
    if source.is_ipv4() {
        UDP4.find(source, None)
    } else {
        UDP6.find(source, None)
    }
}

fn canonical(address: SocketAddr) -> SocketAddr {
    SocketAddr::new(address.ip().to_canonical(), address.port())
}

struct Socket {
    local: SocketAddr,
    /// `None` for UDP.
    remote: Option<SocketAddr>,
    /// 0 for connections that outlived their process.
    pid: u32,
}

/// How well a socket fits what is searched for.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Fit {
    /// Bound to all addresses.
    AnyAddress,
    Address,
    /// A connection, but not to the target.
    Connection,
}

/// Picks the owner out of all sockets. Of several processes that fit equally well none is named.
struct Search {
    source: SocketAddr,
    target: Option<SocketAddr>,
    best: Option<(Fit, u32)>,
    ambiguous: bool,
}

impl Search {
    fn new(source: SocketAddr, target: Option<SocketAddr>) -> Self {
        Self {
            source,
            target,
            best: None,
            ambiguous: false,
        }
    }

    /// Breaks with the owner once it is certain.
    fn look_at(&mut self, socket: &Socket) -> ControlFlow<u32> {
        if socket.pid == 0 || socket.local.port() != self.source.port() {
            return Continue(());
        }
        let any = socket.local.ip().is_unspecified();
        if !any && socket.local.ip() != self.source.ip() {
            return Continue(());
        }
        if self.target.is_some() && socket.remote == self.target {
            return Break(socket.pid);
        }
        let fit = match socket.remote {
            _ if any => Fit::AnyAddress,
            None => Fit::Address,
            Some(_) => Fit::Connection,
        };
        match self.best {
            Some((best, _)) if best > fit => {}
            Some((best, pid)) if best == fit => self.ambiguous |= pid != socket.pid,
            _ => {
                self.best = Some((fit, socket.pid));
                self.ambiguous = false;
            }
        }
        Continue(())
    }

    fn result(self) -> Option<u32> {
        self.best.filter(|_| !self.ambiguous).map(|(_, pid)| pid)
    }
}

/// A row as the system writes it, behind the number of rows.
trait Row: Copy {
    /// Fills the buffer of `size` bytes, or sets the needed `size`.
    ///
    /// # Safety
    /// `buffer` has to be writable for `size` bytes and aligned like a row.
    unsafe fn table(buffer: *mut core::ffi::c_void, size: &mut u32) -> u32;
    fn local_port(&self) -> u32;
    fn socket(&self) -> Socket;
}

fn v4(address: u32, port: u32) -> SocketAddr {
    let ip = Ipv4Addr::from(address.to_ne_bytes());
    SocketAddr::new(ip.into(), from_network(port))
}

fn v6(address: [u8; 16], port: u32) -> SocketAddr {
    let ip = IpAddr::from(Ipv6Addr::from(address)).to_canonical();
    SocketAddr::new(ip, from_network(port))
}

fn from_network(port: u32) -> u16 {
    u16::from_be(port as u16)
}

impl Row for MIB_TCPROW_OWNER_PID {
    unsafe fn table(buffer: *mut core::ffi::c_void, size: &mut u32) -> u32 {
        // SAFETY: as promised by the caller.
        unsafe {
            GetExtendedTcpTable(
                buffer,
                size,
                0,
                u32::from(AF_INET),
                TCP_TABLE_OWNER_PID_CONNECTIONS,
                0,
            )
        }
    }
    fn local_port(&self) -> u32 {
        self.dwLocalPort
    }
    fn socket(&self) -> Socket {
        Socket {
            local: v4(self.dwLocalAddr, self.dwLocalPort),
            remote: Some(v4(self.dwRemoteAddr, self.dwRemotePort)),
            pid: self.dwOwningPid,
        }
    }
}

impl Row for MIB_TCP6ROW_OWNER_PID {
    unsafe fn table(buffer: *mut core::ffi::c_void, size: &mut u32) -> u32 {
        // SAFETY: as promised by the caller.
        unsafe {
            GetExtendedTcpTable(
                buffer,
                size,
                0,
                u32::from(AF_INET6),
                TCP_TABLE_OWNER_PID_CONNECTIONS,
                0,
            )
        }
    }
    fn local_port(&self) -> u32 {
        self.dwLocalPort
    }
    fn socket(&self) -> Socket {
        Socket {
            local: v6(self.ucLocalAddr, self.dwLocalPort),
            remote: Some(v6(self.ucRemoteAddr, self.dwRemotePort)),
            pid: self.dwOwningPid,
        }
    }
}

impl Row for MIB_UDPROW_OWNER_PID {
    unsafe fn table(buffer: *mut core::ffi::c_void, size: &mut u32) -> u32 {
        // SAFETY: as promised by the caller.
        unsafe { GetExtendedUdpTable(buffer, size, 0, u32::from(AF_INET), UDP_TABLE_OWNER_PID, 0) }
    }
    fn local_port(&self) -> u32 {
        self.dwLocalPort
    }
    fn socket(&self) -> Socket {
        Socket {
            local: v4(self.dwLocalAddr, self.dwLocalPort),
            remote: None,
            pid: self.dwOwningPid,
        }
    }
}

impl Row for MIB_UDP6ROW_OWNER_PID {
    unsafe fn table(buffer: *mut core::ffi::c_void, size: &mut u32) -> u32 {
        // SAFETY: as promised by the caller.
        unsafe { GetExtendedUdpTable(buffer, size, 0, u32::from(AF_INET6), UDP_TABLE_OWNER_PID, 0) }
    }
    fn local_port(&self) -> u32 {
        self.dwLocalPort
    }
    fn socket(&self) -> Socket {
        Socket {
            local: v6(self.ucLocalAddr, self.dwLocalPort),
            remote: None,
            pid: self.dwOwningPid,
        }
    }
}

struct Table<R> {
    copy: Mutex<Snapshot<R>>,
}

struct Snapshot<R> {
    /// The number of rows, then the rows. Grows as needed and is kept.
    buffer: Vec<u32>,
    /// When it was asked for. `None` if there is no usable copy.
    asked: Option<Instant>,
    row: std::marker::PhantomData<R>,
}

impl<R: Row> Table<R> {
    const fn new() -> Self {
        Self {
            copy: Mutex::new(Snapshot {
                buffer: Vec::new(),
                asked: None,
                row: std::marker::PhantomData,
            }),
        }
    }

    fn find(&self, source: SocketAddr, target: Option<SocketAddr>) -> Option<u32> {
        let mut search = Search::new(source, target);
        let port = u32::from(source.port().to_be());
        let owner = self.rows(Instant::now(), |rows| {
            for row in rows.iter().filter(|row| row.local_port() == port) {
                if let Break(pid) = search.look_at(&row.socket()) {
                    return Some(pid);
                }
            }
            None
        })?;
        owner.or_else(|| search.result())
    }

    /// Read a table that is not older than `since`. While one lookup copies the table the others
    /// wait, and then the next copy serves them all. An older one could still name the previous
    /// owner of a port.
    fn rows<T>(&self, since: Instant, read: impl FnOnce(&[R]) -> T) -> Option<T> {
        let mut copy = self.copy.lock().unwrap_or_else(|e| e.into_inner());
        if copy.asked.is_none_or(|asked| asked <= since) {
            copy.asked = None;
            let now = Instant::now();
            copy.refresh()?;
            copy.asked = Some(now);
        }
        Some(read(copy.rows()))
    }
}

impl<R: Row> Snapshot<R> {
    fn refresh(&mut self) -> Option<()> {
        const { assert!(align_of::<R>() == align_of::<u32>()) }
        if self.buffer.is_empty() {
            self.buffer.resize(4096, 0);
        }
        for _ in 0..5 {
            let mut size = size_of_val(self.buffer.as_slice()) as u32;
            // SAFETY: the buffer has this size and the alignment of a row.
            match unsafe { R::table(self.buffer.as_mut_ptr().cast(), &mut size) } {
                NO_ERROR => return Some(()),
                // With room for the sockets that are opened in the meantime.
                ERROR_INSUFFICIENT_BUFFER => {
                    let words = size as usize / size_of::<u32>();
                    self.buffer.resize(words + words / 4 + 1024, 0);
                }
                _ => return None,
            }
        }
        None
    }

    fn rows(&self) -> &[R] {
        let Some((count, rows)) = self.buffer.split_first() else {
            return &[];
        };
        let count = (*count as usize).min(size_of_val(rows) / size_of::<R>());
        // SAFETY: the rows start behind their number, are aligned like it, and lie in the buffer.
        // Any bytes are valid ones.
        unsafe { std::slice::from_raw_parts(rows.as_ptr().cast(), count) }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{TcpListener, TcpStream, UdpSocket};

    fn at(text: &str) -> SocketAddr {
        text.parse().unwrap()
    }

    fn owner(sockets: &[(&str, Option<&str>, u32)], target: Option<&str>) -> Option<u32> {
        let mut search = Search::new(at("10.0.0.2:5000"), target.map(at));
        for &(local, remote, pid) in sockets {
            let (local, remote) = (at(local), remote.map(at));
            if let Break(pid) = search.look_at(&Socket { local, remote, pid }) {
                return Some(pid);
            }
        }
        search.result()
    }

    #[test]
    fn the_connection_to_the_target_wins() {
        let sockets = [
            ("0.0.0.0:5000", None, 1),
            ("10.0.0.2:5000", Some("1.1.1.1:443"), 2),
            ("10.0.0.2:5000", Some("8.8.8.8:443"), 3),
            ("10.0.0.3:5000", Some("9.9.9.9:443"), 4),
            ("10.0.0.2:5001", Some("9.9.9.9:443"), 5),
        ];
        assert_eq!(owner(&sockets, Some("8.8.8.8:443")), Some(3));
        // Two connections of different processes, and neither goes to the target.
        assert_eq!(owner(&sockets, Some("9.9.9.9:443")), None);
        assert_eq!(owner(&sockets, None), None);
        assert_eq!(owner(&sockets[..2], None), Some(2));
        assert_eq!(owner(&sockets[..1], None), Some(1));
        assert_eq!(owner(&sockets[3..], None), None);
    }

    #[test]
    fn a_connection_left_by_a_process_that_exited_has_no_owner() {
        let sockets = [("10.0.0.2:5000", Some("8.8.8.8:443"), 0)];
        assert_eq!(owner(&sockets, Some("8.8.8.8:443")), None);
    }

    #[test]
    fn a_reused_port_never_gets_its_previous_owner() {
        let table = Table::<MIB_UDPROW_OWNER_PID>::new();
        let pid = std::process::id();
        for _ in 0..50 {
            let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
            let address = socket.local_addr().unwrap();
            assert_eq!(table.find(address, None), Some(pid));
            drop(socket);
            assert_eq!(table.find(address, None), None);
        }
    }

    #[test]
    fn lookups_at_the_same_time_share_tables() {
        let table = Table::<MIB_TCPROW_OWNER_PID>::new();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let to = listener.local_addr().unwrap();
        let clients: Vec<_> = (0..16).map(|_| TcpStream::connect(to).unwrap()).collect();
        std::thread::scope(|scope| {
            for client in &clients {
                let from = client.local_addr().unwrap();
                let table = &table;
                scope.spawn(move || {
                    assert_eq!(table.find(from, Some(to)), Some(std::process::id()));
                });
            }
        });
        let since = Instant::now();
        table.rows(since, |_| ()).unwrap();
        let first = table.copy.lock().unwrap().asked;
        table.rows(since, |_| ()).unwrap();
        assert_eq!(table.copy.lock().unwrap().asked, first, "still new enough");
        table.rows(Instant::now(), |_| ()).unwrap();
        assert_ne!(table.copy.lock().unwrap().asked, first, "too old");
    }

    #[test]
    fn dual_stack_sockets_are_found_by_their_ipv4_address() {
        use socket2::{Domain, Socket, Type};
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let to = listener.local_addr().unwrap();
        let tcp = Socket::new(Domain::IPV6, Type::STREAM, None).unwrap();
        tcp.set_only_v6(false).unwrap();
        let mapped = at(&format!("[::ffff:127.0.0.1]:{}", to.port()));
        tcp.connect(&mapped.into()).unwrap();
        let (_accepted, from) = listener.accept().unwrap();
        assert_eq!(tcp_owner(from, Some(to)), Some(std::process::id()));

        let udp = Socket::new(Domain::IPV6, Type::DGRAM, None).unwrap();
        udp.set_only_v6(false).unwrap();
        udp.bind(&at("[::]:0").into()).unwrap();
        let port = udp.local_addr().unwrap().as_socket().unwrap().port();
        for ip in ["127.0.0.1", "[::1]"] {
            let owner = udp_owner(at(&format!("{ip}:{port}")));
            assert_eq!(owner, Some(std::process::id()), "{ip}");
        }
    }
}
