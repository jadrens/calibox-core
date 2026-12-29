//! Plain `adtp-udp` peers of a server with `allow-udp-fallback`.

use std::collections::HashMap;
use std::net::SocketAddr;

/// Peers whose datagrams come without the mark of the driver. Those that have not authenticated
/// cannot displace those that have.
pub(super) struct PlainPeers {
    authenticated: HashMap<SocketAddr, u64>,
    pending: HashMap<SocketAddr, u64>,
    tick: u64,
    cap: usize,
}

impl PlainPeers {
    pub(super) fn new(cap: usize) -> Self {
        Self {
            authenticated: HashMap::new(),
            pending: HashMap::new(),
            tick: 0,
            cap,
        }
    }

    pub(super) fn next_tick(&mut self) -> u64 {
        self.tick = self.tick.wrapping_add(1);
        self.tick
    }

    pub(super) fn contains(&self, addr: &SocketAddr) -> bool {
        self.authenticated.contains_key(addr) || self.pending.contains_key(addr)
    }

    pub(super) fn record_pending(&mut self, addr: SocketAddr) {
        let t = self.next_tick();
        if let Some(slot) = self.authenticated.get_mut(&addr) {
            *slot = t;
            return;
        }
        if let Some(slot) = self.pending.get_mut(&addr) {
            *slot = t;
            return;
        }
        if self.cap == 0 {
            return;
        }
        if self.pending.len() >= self.cap
            && let Some(&oldest) = self
                .pending
                .iter()
                .min_by_key(|(_, ts)| **ts)
                .map(|(k, _)| k)
        {
            self.pending.remove(&oldest);
        }
        self.pending.insert(addr, t);
    }

    pub(super) fn confirm(&mut self, addr: SocketAddr) -> bool {
        let t = self.next_tick();
        if let Some(slot) = self.authenticated.get_mut(&addr) {
            *slot = t;
            self.pending.remove(&addr);
            return true;
        }
        if self.pending.remove(&addr).is_none() || self.cap == 0 {
            return false;
        }
        if self.authenticated.len() >= self.cap
            && let Some(&oldest) = self
                .authenticated
                .iter()
                .min_by_key(|(_, ts)| **ts)
                .map(|(k, _)| k)
        {
            self.authenticated.remove(&oldest);
        }
        self.authenticated.insert(addr, t);
        true
    }

    pub(super) fn remove(&mut self, addr: &SocketAddr) {
        self.authenticated.remove(addr);
        self.pending.remove(addr);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fallback_peers_dual_lru_isolates_authenticated_from_unauth_flood() {
        let mut table = PlainPeers::new(4);
        let auth_peer: SocketAddr = "198.51.100.1:40000".parse().unwrap();
        table.record_pending(auth_peer);
        assert!(table.pending.contains_key(&auth_peer));
        assert!(!table.authenticated.contains_key(&auth_peer));

        assert!(table.confirm(auth_peer));
        assert!(table.authenticated.contains_key(&auth_peer));
        assert!(!table.pending.contains_key(&auth_peer));

        // Flood pending with 100 unauthenticated peers -> authenticated peer is NEVER evicted.
        for i in 10..110u16 {
            let p: SocketAddr = format!("203.0.113.1:{i}").parse().unwrap();
            table.record_pending(p);
        }
        assert_eq!(table.pending.len(), 4);
        assert!(table.authenticated.contains_key(&auth_peer));
        assert!(table.contains(&auth_peer));

        // Authenticated table itself enforces LRU when > cap authenticated peers arrive.
        for i in 2..=6u8 {
            let p: SocketAddr = format!("198.51.100.{i}:40000").parse().unwrap();
            table.record_pending(p);
            assert!(table.confirm(p));
        }
        assert_eq!(table.authenticated.len(), 4);
        assert!(!table.authenticated.contains_key(&auth_peer));
    }
}
