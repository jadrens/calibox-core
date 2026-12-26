//! Per-transport translation between the TUN four-tuple and a kernel socket peer.
use std::{
    collections::HashMap,
    net::{IpAddr, SocketAddr},
    time::{Duration, Instant},
};

const MAX_ENTRIES: usize = 32768;
const IDLE: Duration = Duration::from_secs(90);
pub(super) const SYN_TIMEOUT: Duration = Duration::from_secs(30);

use super::Endpoints;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum State {
    Opening,
    Connected,
    Closed,
}

struct Entry {
    original: Endpoints,
    last_seen: Instant,
    state: State,
    /// Of the first packet, because the kernel only sees rebuilt ones.
    dscp: Option<u8>,
}

#[derive(Default)]
pub(super) struct Table {
    forward: HashMap<Endpoints, SocketAddr>,
    reverse: HashMap<SocketAddr, Entry>,
    active: usize,
    cursor: u16,
}

impl Table {
    fn evict_oldest_closed(&mut self) -> bool {
        let Some(victim) = self
            .reverse
            .iter()
            .filter(|(_, entry)| entry.state == State::Closed)
            .min_by_key(|(_, entry)| entry.last_seen)
            .map(|(&peer, _)| peer)
        else {
            return false;
        };
        if let Some(entry) = self.reverse.remove(&victim)
            && self.forward.get(&entry.original) == Some(&victim)
        {
            self.forward.remove(&entry.original);
        }
        true
    }

    // Keep the target IP as peer when device-bound, or use a fixed on-link
    // synthetic peer IP in inherited-fd or Windows Wintun mode so replies route
    // back into the TUN. Allocate a separate port for every original four-tuple.
    pub fn peer(
        &mut self,
        original: Endpoints,
        peer_ip: Option<IpAddr>,
        create: bool,
    ) -> Option<SocketAddr> {
        if let Some(&peer) = self.forward.get(&original) {
            let entry = self.reverse.get_mut(&peer)?;
            // A fresh TCP SYN (create == true) for a four-tuple whose previous slot
            // was already accepted or closed must allocate a new peer port so it
            // neither collides with kernel TIME_WAIT nor gets dropped in accept().
            if !create || entry.state == State::Opening {
                entry.last_seen = Instant::now();
                return Some(peer);
            }
        } else if !create {
            return None;
        }
        if self.reverse.len() >= MAX_ENTRIES {
            self.expire(Instant::now());
            if self.reverse.len() >= MAX_ENTRIES && !self.evict_oldest_closed() {
                return None;
            }
        }
        let ip = peer_ip.unwrap_or_else(|| original.target.ip());
        let peer = loop {
            self.cursor = self.cursor.wrapping_add(1).max(1024);
            let candidate = SocketAddr::new(ip, self.cursor);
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
                state: State::Opening,
                dscp: None,
            },
        );
        self.active += 1;
        Some(peer)
    }

    pub fn original(&mut self, peer: SocketAddr) -> Option<Endpoints> {
        let entry = self.reverse.get_mut(&peer)?;
        entry.last_seen = Instant::now();
        Some(entry.original)
    }

    pub fn accept(&mut self, peer: SocketAddr) -> Option<Endpoints> {
        let entry = self.reverse.get_mut(&peer)?;
        if entry.state != State::Opening {
            return None;
        }
        entry.state = State::Connected;
        entry.last_seen = Instant::now();
        Some(entry.original)
    }

    pub fn set_dscp(&mut self, peer: SocketAddr, dscp: u8) {
        if let Some(entry) = self.reverse.get_mut(&peer) {
            entry.dscp.get_or_insert(dscp);
        }
    }

    pub fn dscp(&self, peer: SocketAddr) -> Option<u8> {
        self.reverse.get(&peer)?.dscp
    }

    pub fn close(&mut self, peer: SocketAddr) {
        if let Some(entry) = self.reverse.get_mut(&peer)
            && entry.state != State::Closed
        {
            entry.state = State::Closed;
            entry.last_seen = Instant::now();
            self.active -= 1;
        }
    }

    pub fn active_len(&self) -> usize {
        self.active
    }

    pub fn has_opening(&self, original: Endpoints) -> bool {
        self.forward
            .get(&original)
            .and_then(|peer| self.reverse.get(peer))
            .is_some_and(|entry| entry.state == State::Opening)
    }

    pub fn expire(&mut self, now: Instant) {
        self.expire_with(now, IDLE);
    }

    pub fn expire_with(&mut self, now: Instant, opening_idle: Duration) {
        self.reverse.retain(|peer, entry| {
            let keep = match entry.state {
                State::Connected => true,
                State::Opening => now.saturating_duration_since(entry.last_seen) < opening_idle,
                State::Closed => now.saturating_duration_since(entry.last_seen) < IDLE,
            };
            if keep {
                return true;
            }
            if entry.state != State::Closed {
                self.active -= 1;
            }
            if self.forward.get(&entry.original) == Some(peer) {
                self.forward.remove(&entry.original);
            }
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
        assert_eq!(table.peer(a, None, false), None);
        let first = table.peer(a, None, true).unwrap();
        assert_eq!(table.peer(a, None, true), Some(first));
        let second = table.peer(b, None, true).unwrap();
        assert_ne!(first, second);
        assert_eq!(table.original(second), Some(b));
        assert_eq!(table.accept(first), Some(a));
        table.expire(Instant::now() + IDLE);
        assert_eq!(table.original(second), None);
        assert_eq!(table.peer(b, None, false), None);
        assert_eq!(table.peer(a, None, false), Some(first));
        table.close(first);
        table.expire(Instant::now() + IDLE);
        assert_eq!(table.peer(a, None, false), None);
        assert_eq!(table.original(first), None);
    }

    #[test]
    fn reused_tcp_four_tuple_allocates_fresh_peer_port() {
        let mut table = Table::default();
        let a = Endpoints {
            source: "172.19.0.1:32100".parse().unwrap(),
            target: "198.18.1.1:443".parse().unwrap(),
        };

        let first = table.peer(a, None, true).unwrap();
        assert_eq!(table.accept(first), Some(a));

        // New SYN while previous slot is still connected gets a fresh peer port.
        let second = table.peer(a, None, true).unwrap();
        assert_ne!(second, first);
        assert_eq!(table.accept(second), Some(a));
        assert_eq!(table.original(first), Some(a));

        // After closing both, a new SYN within IDLE still gets a fresh peer port.
        table.close(first);
        table.close(second);
        let third = table.peer(a, None, true).unwrap();
        assert_ne!(third, first);
        assert_ne!(third, second);
        assert_eq!(table.accept(third), Some(a));

        // Expiring superseded closed slots must not remove the active forward entry.
        table.expire(Instant::now() + IDLE);
        assert_eq!(table.original(first), None);
        assert_eq!(table.original(second), None);
        assert_eq!(table.original(third), Some(a));
        assert_eq!(table.peer(a, None, false), Some(third));
    }

    #[test]
    fn fixed_peer_ip_allocates_unique_ports_and_reuses_cleanly() {
        let mut table = Table::default();
        let peer_v4: IpAddr = "172.19.0.2".parse().unwrap();
        let a4 = Endpoints {
            source: "172.19.0.1:41000".parse().unwrap(),
            target: "1.1.1.1:443".parse().unwrap(),
        };
        let b4 = Endpoints {
            source: "172.19.0.1:41000".parse().unwrap(),
            target: "172.19.0.2:53".parse().unwrap(),
        };

        let p1 = table.peer(a4, Some(peer_v4), true).unwrap();
        let p2 = table.peer(b4, Some(peer_v4), true).unwrap();
        assert_eq!(p1.ip(), peer_v4);
        assert_eq!(p2.ip(), peer_v4);
        assert_ne!(p1.port(), p2.port());
        assert_eq!(table.peer(a4, Some(peer_v4), true), Some(p1));
        assert_eq!(table.original(p1), Some(a4));
        assert_eq!(table.original(p2), Some(b4));
        assert_eq!(table.accept(p1), Some(a4));

        // Reusing the 4-tuple after accept yields a fresh port on the same fixed IP.
        let p1_new = table.peer(a4, Some(peer_v4), true).unwrap();
        assert_eq!(p1_new.ip(), peer_v4);
        assert_ne!(p1_new.port(), p1.port());
        assert_ne!(p1_new.port(), p2.port());
        assert_eq!(table.accept(p1_new), Some(a4));

        table.close(p1);
        table.close(p1_new);
        table.expire(Instant::now() + IDLE);
        assert_eq!(table.original(p1), None);
        assert_eq!(table.original(p1_new), None);
        assert_eq!(table.original(p2), None);
        assert_eq!(table.peer(a4, Some(peer_v4), false), None);

        // IPv6 fixed peer IP behaves identically.
        let peer_v6: IpAddr = "fdfe:dcba:9876::2".parse().unwrap();
        let a6 = Endpoints {
            source: "[fdfe:dcba:9876::1]:42000".parse().unwrap(),
            target: "[2001:db8::7]:443".parse().unwrap(),
        };
        let b6 = Endpoints {
            source: "[fdfe:dcba:9876::1]:42000".parse().unwrap(),
            target: "[fdfe:dcba:9876::2]:53".parse().unwrap(),
        };
        let pv6_1 = table.peer(a6, Some(peer_v6), true).unwrap();
        let pv6_2 = table.peer(b6, Some(peer_v6), true).unwrap();
        assert_eq!(pv6_1.ip(), peer_v6);
        assert_eq!(pv6_2.ip(), peer_v6);
        assert_ne!(pv6_1.port(), pv6_2.port());
        assert_eq!(table.original(pv6_1), Some(a6));
        assert_eq!(table.original(pv6_2), Some(b6));
        assert_eq!(table.accept(pv6_1), Some(a6));
        table.close(pv6_1);
        table.expire(Instant::now() + IDLE);
        assert_eq!(table.original(pv6_1), None);
        assert_eq!(table.original(pv6_2), None);
    }

    #[test]
    fn closed_entries_release_active_slots_and_half_open_syns_expire_at_30s() {
        let mut table = Table::default();
        let peer_v4: IpAddr = "172.19.0.2".parse().unwrap();
        let flow1 = Endpoints {
            source: "172.19.0.1:51001".parse().unwrap(),
            target: "198.51.100.10:443".parse().unwrap(),
        };
        let flow2 = Endpoints {
            source: "172.19.0.1:51002".parse().unwrap(),
            target: "198.51.100.10:443".parse().unwrap(),
        };

        let p1 = table.peer(flow1, Some(peer_v4), true).unwrap();
        assert_eq!(table.active_len(), 1);
        assert_eq!(table.accept(p1), Some(flow1));
        assert_eq!(table.active_len(), 1);

        // Closing immediately frees `active_len()` while keeping reverse translation for late packets.
        table.close(p1);
        table.close(p1);
        assert_eq!(table.active_len(), 0);
        assert_eq!(table.original(p1), Some(flow1));

        // Half-open SYN occupies an active slot until `SYN_TIMEOUT` (30s), then expires while
        // the closed entry (< 90s IDLE) remains available for TIME_WAIT packet translation.
        let p2 = table.peer(flow2, Some(peer_v4), true).unwrap();
        assert_eq!(table.active_len(), 1);
        table.expire_with(Instant::now() + SYN_TIMEOUT, SYN_TIMEOUT);
        assert_eq!(table.active_len(), 0);
        assert_eq!(table.accept(p2), None);
        assert_eq!(table.original(p1), Some(flow1));
    }
}
