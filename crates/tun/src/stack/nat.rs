//! Per-transport translation between the TUN four-tuple and a kernel socket peer.
use std::{
    collections::HashMap,
    net::SocketAddr,
    time::{Duration, Instant},
};

const MAX_ENTRIES: usize = 32768;
const IDLE: Duration = Duration::from_secs(90);

use super::Endpoints;

struct Entry {
    original: Endpoints,
    last_seen: Instant,
    connected: bool,
}

#[derive(Default)]
pub(super) struct Table {
    forward: HashMap<Endpoints, SocketAddr>,
    reverse: HashMap<SocketAddr, Entry>,
    cursor: u16,
}

impl Table {
    // Keep the target IP as peer, so replies follow the same route into the TUN.
    // Allocate a separate port for every original four-tuple, even for UDP.
    pub fn peer(&mut self, original: Endpoints, create: bool) -> Option<SocketAddr> {
        if let Some(&peer) = self.forward.get(&original) {
            self.reverse.get_mut(&peer)?.last_seen = Instant::now();
            return Some(peer);
        }
        if !create {
            return None;
        }
        if self.reverse.len() >= MAX_ENTRIES {
            self.expire(Instant::now());
            if self.reverse.len() >= MAX_ENTRIES {
                return None;
            }
        }
        let peer = loop {
            self.cursor = self.cursor.wrapping_add(1).max(1024);
            let candidate = SocketAddr::new(original.target.ip(), self.cursor);
            if !self.reverse.contains_key(&candidate) {
                break candidate;
            }
        };
        self.forward.insert(original, peer);
        self.reverse.insert(
            peer,
            Entry {
                original,
                last_seen: Instant::now(),
                connected: false,
            },
        );
        Some(peer)
    }

    pub fn original(&mut self, peer: SocketAddr) -> Option<Endpoints> {
        let entry = self.reverse.get_mut(&peer)?;
        entry.last_seen = Instant::now();
        Some(entry.original)
    }

    pub fn accept(&mut self, peer: SocketAddr) -> Option<Endpoints> {
        let entry = self.reverse.get_mut(&peer)?;
        if entry.connected {
            return None;
        }
        entry.connected = true;
        Some(entry.original)
    }

    pub fn close(&mut self, peer: SocketAddr) {
        if let Some(entry) = self.reverse.get_mut(&peer) {
            entry.connected = false;
            entry.last_seen = Instant::now();
        }
    }

    pub fn expire(&mut self, now: Instant) {
        self.reverse.retain(|_, entry| {
            if entry.connected || now.duration_since(entry.last_seen) < IDLE {
                return true;
            }
            self.forward.remove(&entry.original);
            false
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn peers_distinguish_destinations_and_live_tcp_survives_idle_cleanup() {
        let mut table = Table::default();
        let a = Endpoints {
            source: "172.19.0.1:32100".parse().unwrap(),
            target: "198.18.1.1:443".parse().unwrap(),
        };
        let mut b = a;
        b.target.set_port(8443);
        assert_eq!(table.peer(a, false), None);
        let first = table.peer(a, true).unwrap();
        assert_eq!(table.peer(a, true), Some(first));
        let second = table.peer(b, true).unwrap();
        assert_ne!(first, second);
        assert_eq!(table.original(second), Some(b));
        assert_eq!(table.accept(first), Some(a));
        table.expire(Instant::now() + IDLE);
        assert_eq!(table.original(second), None);
        assert_eq!(table.peer(b, false), None);
        assert_eq!(table.peer(a, false), Some(first));
        table.close(first);
        table.expire(Instant::now() + IDLE);
        assert_eq!(table.peer(a, false), None);
        assert_eq!(table.original(first), None);
    }
}
