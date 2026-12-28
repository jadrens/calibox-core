//! The sending half of a connection.
use crate::frame::{self, Addons, Kind};
use anyhow::Result;
use bytes::BytesMut;
use calibox_wireguard::nat::{self, Side, TCP, UDP};
use parking_lot::Mutex;
use std::{
    collections::{HashMap, VecDeque},
    hash::{BuildHasher, RandomState},
    sync::Arc,
    time::{Duration, Instant},
};
use tokio::{
    io::{AsyncWrite, AsyncWriteExt},
    sync::Notify,
};

/// Packets beyond this are dropped, which tells the sender to slow down.
const QUEUE: usize = 512;
/// So are packets that have waited longer than this.
const MAX_WAIT: Duration = Duration::from_millis(200);
/// A flow whose packets wait longer than this for `INTERVAL` is told to slow down, if it can be
/// told without a loss.
const TARGET: Duration = Duration::from_millis(20);
const INTERVAL: Duration = Duration::from_millis(100);
/// How much is written at once.
const BATCH: usize = 16 * 1024;
/// Our own TCP waits while more of its packets than this are in the queue.
const LOCAL: usize = 32;
/// Frames other than packets. The other side can ask for as many as it likes.
const FRAMES: usize = 64;
/// What a flow sends before it is the turn of the next one.
const QUANTUM: isize = 1514;
/// The same for a new flow. The first answer of a TLS server fits in, so it takes as long as the
/// packet that opened the connection.
const FIRST: isize = 10 * QUANTUM;

struct Packet {
    data: Vec<u8>,
    queued: Instant,
    local: bool,
}

struct Flow {
    packets: VecDeque<Packet>,
    credit: isize,
    /// Since when packets wait too long, or when the sender was last told.
    slow: Option<Instant>,
}

#[derive(Default)]
struct State {
    frames: VecDeque<(Kind, Addons)>,
    /// Follows the packets.
    close: bool,
    /// Only flows with packets. Each is in one of the two lists.
    flows: HashMap<u64, Flow>,
    new: VecDeque<u64>,
    old: VecDeque<u64>,
    /// The lists take turns, so that new flows cannot keep the others waiting forever.
    turn_of_old: bool,
    packets: usize,
    local: usize,
    ended: bool,
}

impl State {
    fn push(&mut self, key: u64, packet: Packet) {
        if self.packets >= QUEUE {
            self.drop_from_longest();
        }
        self.packets += 1;
        self.local += usize::from(packet.local);
        let flow = self.flows.entry(key).or_insert_with(|| {
            self.new.push_back(key);
            Flow {
                packets: VecDeque::new(),
                credit: FIRST,
                slow: None,
            }
        });
        flow.packets.push_back(packet);
    }

    /// The oldest packet goes, so that the sender notices early.
    fn drop_from_longest(&mut self) {
        let longest = self.flows.iter().max_by_key(|(_, flow)| flow.packets.len());
        let Some(key) = longest.map(|(key, _)| *key) else {
            return;
        };
        self.take(key);
        if !self.flows.contains_key(&key) {
            self.new.retain(|other| *other != key);
            self.old.retain(|other| *other != key);
        }
    }

    /// The next packet of a flow. The caller removes a flow that ends here from its list.
    fn take(&mut self, key: u64) -> Option<Packet> {
        let flow = self.flows.get_mut(&key)?;
        let packet = flow.packets.pop_front()?;
        if flow.packets.is_empty() {
            self.flows.remove(&key);
        }
        self.packets -= 1;
        self.local -= usize::from(packet.local);
        Some(packet)
    }

    fn pop(&mut self, now: Instant) -> Option<Vec<u8>> {
        loop {
            let from_old = self.new.is_empty() || self.turn_of_old && !self.old.is_empty();
            let list = if from_old {
                &mut self.old
            } else {
                &mut self.new
            };
            let key = *list.front()?;
            let flow = self.flows.get_mut(&key)?;
            if flow.credit <= 0 {
                flow.credit += QUANTUM;
                list.pop_front();
                self.old.push_back(key);
                self.turn_of_old = !from_old;
                continue;
            }
            let waited = |packet: &Packet| now.saturating_duration_since(packet.queued);
            let wait = flow.packets.front().map(waited)?;
            let mut mark = false;
            if wait <= TARGET {
                flow.slow = None;
            } else if now.saturating_duration_since(*flow.slow.get_or_insert(now)) >= INTERVAL {
                flow.slow = Some(now);
                mark = true;
            }
            let expired = wait > MAX_WAIT;
            if !expired {
                flow.credit -= flow.packets.front().map_or(0, |p| p.data.len() as isize);
            }
            let is_last = flow.packets.len() == 1;
            if is_last {
                list.pop_front();
                self.turn_of_old = !from_old;
            }
            let mut packet = self.take(key)?;
            if expired {
                continue;
            }
            if mark {
                nat::mark_congested(&mut packet.data);
            }
            return Some(packet.data);
        }
    }

    /// Returns `false` if there is nothing to send.
    fn fill(&mut self, buf: &mut BytesMut, now: Instant) -> bool {
        while let Some((kind, addons)) = self.frames.pop_front() {
            frame::put(buf, kind, &addons);
        }
        while buf.len() < BATCH {
            let Some(packet) = self.pop(now) else {
                if std::mem::take(&mut self.close) {
                    frame::put(buf, Kind::Close, &Addons::default());
                }
                break;
            };
            frame::put_packet(buf, &packet);
        }
        !buf.is_empty()
    }
}

#[derive(Default)]
struct Shared {
    state: Mutex<State>,
    hasher: RandomState,
    /// There is something to send.
    filled: Notify,
    /// Our own TCP may go on.
    room: Notify,
}

struct Sender(Arc<Shared>);

impl Drop for Sender {
    fn drop(&mut self) {
        self.0.state.lock().ended = true;
        self.0.filled.notify_one();
    }
}

/// Every flow has a queue of its own, so a large download does not hold up new connections.
///
/// No kind of packet comes before another one: if only those that open a connection did, a website
/// would measure a shorter round trip with TCP than with TLS.
#[derive(Clone)]
pub(crate) struct Queue(Arc<Sender>);

impl Queue {
    /// For a packet of somebody else, which is dropped if there is no space.
    pub(crate) fn push(&self, packet: Vec<u8>) {
        self.add(packet, false);
    }

    /// For a packet of our own TCP, which should wait for [`Self::has_room`] first.
    pub(crate) fn push_local(&self, packet: Vec<u8>) {
        self.add(packet, true);
    }

    fn add(&self, data: Vec<u8>, local: bool) {
        let shared = &self.0.0;
        let key = shared.hasher.hash_one(flow_of(&data));
        let packet = Packet {
            data,
            queued: Instant::now(),
            local,
        };
        shared.state.lock().push(key, packet);
        shared.filled.notify_one();
    }

    /// `Close` is sent after the packets, and everything else before them.
    pub(crate) fn frame(&self, kind: Kind, addons: Addons) {
        let shared = &self.0.0;
        let mut state = shared.state.lock();
        if kind == Kind::Close {
            state.close = true;
        } else if state.frames.len() < FRAMES {
            state.frames.push_back((kind, addons));
        }
        drop(state);
        shared.filled.notify_one();
    }

    pub(crate) fn has_room(&self) -> bool {
        self.0.0.state.lock().local < LOCAL
    }

    /// Returns when there may be room again. Only one task can wait.
    pub(crate) async fn room(&self) {
        self.0.0.room.notified().await;
    }
}

/// What the packets of a flow have in common. Fragments have no ports, except for the first one.
fn flow_of(packet: &[u8]) -> impl std::hash::Hash {
    let ends = [Side::Source, Side::Destination].map(|side| nat::address(packet, side));
    let transport = nat::transport(packet).filter(|_| !nat::is_fragmented(packet));
    let ports = transport
        .filter(|(protocol, _)| matches!(*protocol, TCP | UDP))
        .and_then(|(protocol, start)| Some((protocol, *packet.get(start..)?.first_chunk::<4>()?)));
    (ends, ports)
}

pub(crate) struct Packets(Arc<Shared>);

pub(crate) fn queue() -> (Queue, Packets) {
    let shared = Arc::<Shared>::default();
    (Queue(Arc::new(Sender(shared.clone()))), Packets(shared))
}

/// Runs until all senders are gone.
pub(crate) async fn write(mut io: impl AsyncWrite + Unpin, packets: Packets) -> Result<()> {
    let shared = packets.0;
    let mut buf = BytesMut::with_capacity(BATCH * 2);
    loop {
        let (filled, has_room, ended) = {
            let mut state = shared.state.lock();
            let filled = state.fill(&mut buf, Instant::now());
            (filled, state.local < LOCAL, state.ended)
        };
        if has_room {
            shared.room.notify_one();
        }
        if filled {
            io.write_all(&buf).await?;
            io.flush().await?;
            buf.clear();
        } else if ended {
            break;
        } else {
            shared.filled.notified().await;
        }
    }
    io.shutdown().await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::frame::Reader;

    /// An IPv4 packet of the flow with this port. `ecn` is the field in the header.
    fn packet(port: u8, number: u8, len: usize, ecn: u8) -> Vec<u8> {
        let mut packet = vec![0; len.max(40)];
        let len = packet.len() as u16;
        (packet[0], packet[1], packet[9]) = (0x45, ecn, TCP);
        packet[2..4].copy_from_slice(&len.to_be_bytes());
        packet[12..20].copy_from_slice(&[192, 0, 0, 2, 1, 1, 1, 1]);
        (packet[21], packet[39]) = (port, number);
        let sum = checksum(&packet[..20]);
        packet[10..12].copy_from_slice(&(!sum).to_be_bytes());
        packet
    }

    fn checksum(header: &[u8]) -> u16 {
        let words = header
            .chunks(2)
            .map(|w| u32::from(w[0]) << 8 | u32::from(w[1]));
        let sum: u32 = words.sum();
        ((sum & 0xffff) + (sum >> 16)) as u16
    }

    fn state(queue: &Queue) -> parking_lot::MutexGuard<'_, State> {
        queue.0.0.state.lock()
    }

    /// The ports and the numbers in the order of sending.
    fn drain(queue: &Queue) -> Vec<(u8, u8)> {
        let mut state = state(queue);
        let sent = std::iter::from_fn(|| state.pop(Instant::now()));
        sent.map(|p| (p[21], p[39])).collect()
    }

    #[test]
    fn a_new_flow_does_not_wait_for_a_large_one() {
        let (queue, _packets) = queue();
        for number in 0..200 {
            queue.push(packet(1, number, 1500, 0));
        }
        // By now the large flow is no longer new.
        for _ in 0..20 {
            state(&queue).pop(Instant::now()).unwrap();
        }
        for number in 0..5 {
            queue.push(packet(2, number, 1500, 0));
        }
        let sent = drain(&queue);
        let last = sent.iter().rposition(|(port, _)| *port == 2).unwrap();
        assert!(last < 10, "{last}");
        for port in [1, 2] {
            let numbers: Vec<_> = sent.iter().filter(|p| p.0 == port).map(|p| p.1).collect();
            assert!(numbers.is_sorted(), "{numbers:?}");
        }
        assert_eq!(sent.len(), 185);
    }

    #[test]
    fn new_flows_do_not_keep_an_old_one_waiting() {
        let (queue, _packets) = queue();
        for number in 0..100 {
            queue.push(packet(1, number, 1500, 0));
        }
        for _ in 0..20 {
            state(&queue).pop(Instant::now()).unwrap();
        }
        let mut old = 0;
        for port in 2..102 {
            queue.push(packet(port, 0, 1500, 0));
            let sent = state(&queue).pop(Instant::now()).unwrap();
            old += usize::from(sent[21] == 1);
        }
        assert!(old >= 30, "{old}");
    }

    #[test]
    fn fragments_stay_in_order() {
        let (queue, _packets) = queue();
        for number in 0..60 {
            let mut fragment = packet(number, number, 1500, 0);
            // Only the first one has ports, and the last one says that nothing follows.
            fragment[6] = if number < 59 { 0x20 } else { 0 };
            fragment[7] = number;
            queue.push(fragment);
        }
        assert!(drain(&queue).is_sorted());
        assert!(state(&queue).flows.is_empty());
    }

    #[test]
    fn a_full_queue_drops_from_the_longest_flow() {
        let (queue, _packets) = queue();
        queue.push(packet(2, 7, 40, 0));
        for number in 0..QUEUE * 2 {
            queue.push(packet(1, number as u8, 40, 0));
        }
        let sent = drain(&queue);
        assert_eq!(sent.len(), QUEUE);
        assert!(sent.contains(&(2, 7)));
        let state = state(&queue);
        assert!(state.flows.is_empty() && state.new.is_empty() && state.old.is_empty());
        assert_eq!((state.packets, state.local), (0, 0));
    }

    #[test]
    fn many_flows_do_not_take_more_space() {
        let (queue, _packets) = queue();
        for number in 0..QUEUE * 4 {
            let mut packet = packet(1, 0, 40, 0);
            packet[22..24].copy_from_slice(&(number as u16).to_be_bytes());
            queue.push(packet);
        }
        let state = state(&queue);
        assert_eq!(state.flows.len(), QUEUE);
        assert_eq!(state.new.len() + state.old.len(), QUEUE);
    }

    #[test]
    fn marks_packets_of_a_flow_that_stays_slow() {
        let (queue, _packets) = queue();
        let start = Instant::now();
        // One by one, so that each has waited for 50 ms.
        let send = |after: u64, ecn| {
            let queued = start + Duration::from_millis(after);
            let key = 1;
            let mut state = state(&queue);
            for _ in 0..2 {
                let data = packet(1, 0, 1500, ecn);
                let local = false;
                state.push(
                    key,
                    Packet {
                        data,
                        queued,
                        local,
                    },
                );
            }
            state.pop(queued + Duration::from_millis(50)).unwrap()
        };
        for ecn in [1, 2] {
            // A short burst is no reason.
            assert_eq!(send(0, ecn)[1], ecn);
            assert_eq!(send(10, ecn)[1], ecn);
            state(&queue).flows.get_mut(&1).unwrap().slow = Some(start);
            // The packet in front was queued with the ones before.
            let marked = send(100, ecn);
            assert_eq!(marked[1], 3);
            assert_eq!(checksum(&marked[..20]), 0xffff);
            assert_eq!(send(101, ecn)[1], ecn);
            while state(&queue).pop(start).is_some() {}
        }
        // This one does not know ECN.
        send(0, 0);
        state(&queue).flows.get_mut(&1).unwrap().slow = Some(start);
        assert_eq!(send(100, 0), packet(1, 0, 1500, 0));
    }

    #[tokio::test]
    async fn drops_old_packets_and_sends_frames_around_the_rest() -> Result<()> {
        let (queue, packets) = queue();
        queue.push(packet(1, 1, 40, 0));
        let old = Instant::now().checked_sub(MAX_WAIT * 2).unwrap();
        for flow in state(&queue).flows.values_mut() {
            flow.packets[0].queued = old;
        }
        queue.frame(Kind::Close, Addons::default());
        for number in 1..QUEUE {
            queue.push(packet(1, number as u8, 40, 0));
        }
        queue.frame(Kind::Control, Addons::default());
        drop(queue);
        let (near, far) = tokio::io::duplex(1 << 20);
        write(near, packets).await?;
        let mut reader = Reader::new(far);
        assert_eq!(reader.next().await?.0.kind, Kind::Control);
        for number in 1..QUEUE {
            assert_eq!(reader.next().await?.1, packet(1, number as u8, 40, 0));
        }
        assert_eq!(reader.next().await?.0.kind, Kind::Close);
        assert!(reader.next().await.is_err());
        Ok(())
    }

    #[tokio::test]
    async fn our_own_tcp_waits_for_room() -> Result<()> {
        let (queue, packets) = queue();
        for number in 0..LOCAL {
            assert!(queue.has_room());
            queue.push_local(packet(1, number as u8, 1500, 0));
        }
        assert!(!queue.has_room());
        // Packets of others do not count.
        queue.push(packet(2, 0, 1500, 0));
        let (near, _far) = tokio::io::duplex(1 << 20);
        let writer = tokio::spawn(write(near, packets));
        tokio::time::timeout(Duration::from_secs(5), queue.room()).await?;
        assert!(queue.has_room());
        drop(queue);
        writer.await?
    }
}
