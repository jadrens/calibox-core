//! Remembers the openings of recent clients, so that a recorded one is no proof of anything.

use std::cmp::Reverse;
use std::collections::{BinaryHeap, HashMap, HashSet};
use std::net::SocketAddr;
use std::time::Duration;

use super::Cid;
use super::proof::Ticks;

/// How far the clocks of a client and the server may be apart, and how long an opening counts.
const WINDOW: Ticks = Ticks::of(Duration::from_secs(300));
/// Connection IDs and 0-RTT packets remembered.
#[cfg(not(test))]
const CAPACITY: usize = 1 << 16;
#[cfg(test)]
const CAPACITY: usize = 1 << 10;

/// The random start of a sealed packet, which no two packets share.
pub(super) type Seed = [u8; 8];

#[derive(Clone, Copy, Debug)]
pub(super) struct Time {
    pub(super) now: Ticks,
    /// How long this server has been running.
    pub(super) up: Ticks,
}

#[derive(PartialEq, Eq, PartialOrd, Ord)]
enum Entry {
    Opening(Cid),
    Packet(Seed),
}

struct Opening {
    src: SocketAddr,
    received: Received,
}

/// What came with the Initials of an opening and was not yet handed to a peer.
#[derive(Debug, Default)]
pub(super) struct Received {
    pub(super) bytes: usize,
    /// The highest packet number, `0` without a readable Initial.
    pub(super) largest: u8,
    /// The server name in the ClientHello, once it is complete.
    pub(super) name: Option<String>,
}

pub(super) struct Seen {
    openings: HashMap<Cid, Opening>,
    packets: HashSet<Seed>,
    order: BinaryHeap<Reverse<(Ticks, Entry)>>,
    /// Entries older than this were dropped to make room.
    floor: Ticks,
}

impl Default for Seen {
    fn default() -> Self {
        Self {
            openings: HashMap::new(),
            packets: HashSet::new(),
            order: BinaryHeap::new(),
            floor: Ticks(i64::MIN),
        }
    }
}

impl Seen {
    /// Whether everything that was received with an opening of this age is still remembered. A
    /// server that has just started knows nothing about the time before.
    pub(super) fn covers(&mut self, minted: Ticks, time: Time) -> bool {
        let oldest = Ticks(time.now.0 - WINDOW.0.min(time.up.0)).max(self.floor);
        while let Some(Reverse((at, _))) = self.order.peek()
            && *at < oldest
        {
            self.forget_oldest();
        }
        minted >= oldest && minted.0 <= time.now.0 + WINDOW.0
    }

    fn forget_oldest(&mut self) -> Option<Ticks> {
        let Reverse((at, entry)) = self.order.pop()?;
        match entry {
            Entry::Opening(cid) => drop(self.openings.remove(&cid)),
            Entry::Packet(seed) => drop(self.packets.remove(&seed)),
        }
        Some(at)
    }

    fn remember(&mut self, minted: Ticks, entry: Entry) {
        self.order.push(Reverse((minted, entry)));
        if self.order.len() > CAPACITY
            && let Some(at) = self.forget_oldest()
        {
            self.floor = Ticks(at.0 + 1);
        }
    }

    pub(super) fn is_from(&self, cid: &Cid, src: SocketAddr) -> bool {
        self.openings.get(cid).is_some_and(|o| o.src == src)
    }

    /// Note a datagram of an opening that arrived from `src`. `None` if the opening belongs to
    /// another address, which means that this is a copy.
    pub(super) fn arrived(
        &mut self,
        minted: Ticks,
        cid: Cid,
        src: SocketAddr,
    ) -> Option<&mut Received> {
        #[allow(clippy::map_entry)]
        if !self.openings.contains_key(&cid) {
            let received = Received::default();
            self.openings.insert(cid, Opening { src, received });
            self.remember(minted, Entry::Opening(cid));
        }
        let opening = self.openings.get_mut(&cid)?;
        (opening.src == src).then_some(&mut opening.received)
    }

    pub(super) fn has(&self, seed: &Seed) -> bool {
        self.packets.contains(seed)
    }

    /// A 0-RTT packet of an opening was new and genuine, so `src` is the address of its client now.
    /// Returns what came from there before.
    pub(super) fn opened(
        &mut self,
        minted: Ticks,
        cid: Cid,
        seed: Seed,
        src: SocketAddr,
    ) -> Received {
        if self.packets.insert(seed) {
            self.remember(minted, Entry::Packet(seed));
        }
        if let Some(received) = self.arrived(minted, cid, src) {
            return std::mem::take(received);
        }
        if let Some(opening) = self.openings.get_mut(&cid) {
            opening.src = src;
            opening.received = Received::default();
        }
        Received::default()
    }

    #[cfg(test)]
    pub(super) fn len(&self) -> usize {
        assert_eq!(self.order.len(), self.openings.len() + self.packets.len());
        self.order.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const HOUR: i64 = 3600 * 16;

    fn at(now: i64, up: i64) -> Time {
        Time {
            now: Ticks(now),
            up: Ticks(up),
        }
    }

    fn src(n: u16) -> SocketAddr {
        SocketAddr::from(([192, 0, 2, 1], n))
    }

    #[test]
    fn old_openings_are_refused_before_they_are_forgotten() {
        let mut seen = Seen::default();
        let now = 100 * HOUR;
        assert!(seen.covers(Ticks(now), at(now, HOUR)));
        assert!(
            seen.arrived(Ticks(now), Cid::from([1; 8]), src(1))
                .is_some()
        );
        assert!(
            seen.arrived(Ticks(now), Cid::from([1; 8]), src(2))
                .is_none()
        );
        seen.opened(Ticks(now), Cid::from([1; 8]), [7; 8], src(1));
        assert!(seen.has(&[7; 8]));
        for later in 0..2 * WINDOW.0 {
            let time = at(now + later, HOUR);
            assert_eq!(seen.covers(Ticks(now), time), later <= WINDOW.0);
            assert_eq!(seen.len(), if later <= WINDOW.0 { 2 } else { 0 });
        }
        assert!(!seen.covers(Ticks(now + WINDOW.0 + 1), at(now, HOUR)));
    }

    /// A server that has just started has forgotten everything, and knows it.
    #[test]
    fn a_restart_does_not_make_old_openings_good_again() {
        let mut seen = Seen::default();
        let start = 100 * HOUR;
        for up in [0, 10, 1000] {
            assert!(!seen.covers(Ticks(start - 1), at(start + up, up)));
            assert!(seen.covers(Ticks(start), at(start + up, up)));
        }
    }

    #[test]
    fn a_full_memory_refuses_what_it_had_to_forget() {
        let mut seen = Seen::default();
        let now = 100 * HOUR;
        let cid = |n: usize| Cid::from((n as u64).to_be_bytes());
        for n in 0..2 * CAPACITY {
            let minted = Ticks(now + n as i64);
            assert!(seen.covers(minted, at(now + n as i64, HOUR)));
            assert!(seen.arrived(minted, cid(n), src(1)).is_some());
            assert!(seen.len() <= CAPACITY);
        }
        let time = at(now + 2 * CAPACITY as i64, HOUR);
        for n in 0..2 * CAPACITY {
            let minted = Ticks(now + n as i64);
            let kept = seen.openings.contains_key(&cid(n));
            assert_eq!(seen.covers(minted, time), kept);
        }
    }
}
