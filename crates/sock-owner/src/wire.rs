//! `struct query` and `struct answer` of `owner.bpf.c`.

use std::net::{IpAddr, SocketAddr};

const ETHERNET: usize = 14;
const TCP: u8 = 6;
const UDP: u8 = 17;
/// Longer than both structs, and long enough for the packet checks of all kernels.
pub const PACKET: usize = 96;

const FOUND: u32 = 1;
const WILDCARD: u32 = 2;
const SAME: u32 = 4;
const EXITED: u32 = 8;

/// Identifies one program run by one process, also after its PID is used again.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Process {
    pub pid: u32,
    /// Start time in nanoseconds.
    pub start: u64,
    /// Changes with every `exec`.
    pub exec: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Now {
    Same,
    /// It runs another program since it opened the socket.
    Replaced,
    Exited,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Answer {
    pub process: Process,
    pub now: Now,
    pub uid: u32,
    pub gid: u32,
    pub mark: u32,
    /// The socket is not bound to an address.
    pub wildcard: bool,
}

/// The test packet that asks for a socket. `None` if no socket can have these addresses.
pub fn query(source: SocketAddr, target: SocketAddr, udp: bool) -> Option<[u8; PACKET]> {
    let mut packet = [0; PACKET];
    let q = &mut packet[ETHERNET..];
    let ipv6 = match (source.ip().to_canonical(), target.ip().to_canonical()) {
        (IpAddr::V4(local), IpAddr::V4(remote)) => {
            q[..4].copy_from_slice(&local.octets());
            q[16..20].copy_from_slice(&remote.octets());
            false
        }
        (IpAddr::V6(local), IpAddr::V6(remote)) => {
            q[..16].copy_from_slice(&local.octets());
            q[16..32].copy_from_slice(&remote.octets());
            true
        }
        _ => return None,
    };
    q[32..34].copy_from_slice(&source.port().to_be_bytes());
    q[34..36].copy_from_slice(&target.port().to_be_bytes());
    q[36] = if udp { UDP } else { TCP };
    q[37] = u8::from(ipv6);
    Some(packet)
}

pub fn answer(packet: &[u8; PACKET]) -> Option<Answer> {
    let a = &packet[ETHERNET..];
    let u32_at = |at: usize| u32::from_ne_bytes(a[at..at + 4].try_into().unwrap());
    let u64_at = |at: usize| u64::from_ne_bytes(a[at..at + 8].try_into().unwrap());
    let flags = u32_at(32);
    if flags & FOUND == 0 {
        return None;
    }
    Some(Answer {
        process: Process {
            pid: u32_at(16),
            start: u64_at(0),
            exec: u64_at(8),
        },
        now: if flags & EXITED != 0 {
            Now::Exited
        } else if flags & SAME != 0 {
            Now::Same
        } else {
            Now::Replaced
        },
        uid: u32_at(20),
        gid: u32_at(24),
        mark: u32_at(28),
        wildcard: flags & WILDCARD != 0,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn queries() {
        let q = |source: &str, target: &str, udp| {
            query(source.parse().unwrap(), target.parse().unwrap(), udp)
        };
        let v4 = q("10.0.0.1:258", "1.2.3.4:443", false).unwrap();
        assert_eq!(v4[14..18], [10, 0, 0, 1]);
        assert_eq!(v4[30..34], [1, 2, 3, 4]);
        assert_eq!(v4[46..52], [1, 2, 1, 187, TCP, 0]);
        // A dual-stack program has the same socket either way.
        assert_eq!(q("[::ffff:10.0.0.1]:258", "1.2.3.4:443", false), Some(v4));
        let v6 = q("[fd00::1]:1", "[fd00::2]:2", true).unwrap();
        assert_eq!((v6[29], v6[45]), (1, 2));
        assert_eq!(v6[46..52], [0, 1, 0, 2, UDP, 1]);
        assert_eq!(q("10.0.0.1:1", "[fd00::2]:2", true), None);
    }

    #[test]
    fn answers() {
        let mut packet = [0; PACKET];
        assert_eq!(answer(&packet), None);
        packet[14..22].copy_from_slice(&7_u64.to_ne_bytes());
        packet[22..30].copy_from_slice(&3_u64.to_ne_bytes());
        for (i, value) in [42_u32, 1000, 100, 5, FOUND | SAME | WILDCARD]
            .into_iter()
            .enumerate()
        {
            packet[30 + 4 * i..34 + 4 * i].copy_from_slice(&value.to_ne_bytes());
        }
        let mut expected = Answer {
            process: Process {
                pid: 42,
                start: 7,
                exec: 3,
            },
            now: Now::Same,
            uid: 1000,
            gid: 100,
            mark: 5,
            wildcard: true,
        };
        assert_eq!(answer(&packet), Some(expected));
        packet[46..50].copy_from_slice(&FOUND.to_ne_bytes());
        expected.now = Now::Replaced;
        expected.wildcard = false;
        assert_eq!(answer(&packet), Some(expected));
    }
}
