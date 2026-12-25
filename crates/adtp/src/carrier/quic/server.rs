//! The listening end, shared by the paths of all clients.
//!
//! A path begins only when a packet opens under one of the PSKs, and only once: a copy from another
//! address counts as foreign, like everything that shows no knowledge of a PSK. The carrier hands
//! foreign datagrams to a real site or drops them.

use std::collections::{HashMap, VecDeque};
use std::net::SocketAddr;
use std::ops::Range;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::Duration;

use rand::SeedableRng;
use rand::rngs::StdRng;

use super::crypto_stream::CryptoStream;
use super::packet::{
    HANDSHAKE, INITIAL, InitialKeys, ZERO_RTT, ack_frame, initial_overhead, is_long, opaque,
    opaque_overhead, parse_long,
};
use super::proof::{Proof, Ticks};
use super::seen::{Received, Seed, Seen, Time};
use super::shape::{Part, Shape, Shapes, initial_frames, noise};
use super::veil::{self, SEAL_OVERHEAD, Short, Veil};
use super::{CID, Cid, MAX_INITIALS, SERVER_NOTE, is_data, tls};
use crate::clock::Instant;

/// Peers that opened a path but have not shown that they receive our answers.
const MAX_FRESH: usize = 4096;
const MAX_PEERS: usize = 16_384;
/// Addresses that used a valid connection ID and wait for ADTP to authenticate the packet.
const MAX_MOVED: usize = 1024;
/// Bytes sent to an unproven address for each byte received from it (RFC 9000 §8).
const AMPLIFICATION: usize = 3;
/// Larger data packets keep their size, so that they still fit the path MTU.
const MAX_SEALED_DATA: usize = 1100;
/// Long-header packets looked at in one datagram.
const MAX_COALESCED: usize = 4;
const WARN_AGAIN: Duration = Duration::from_secs(60);

/// ClientHellos of which a part is missing.
const MAX_INCOMPLETE: usize = 1024;

/// What a datagram turned out to be.
#[derive(Debug, PartialEq, Eq)]
pub(super) enum Arrival {
    Ours {
        /// Where the ADTP packet is, if there is one.
        packet: Option<Range<usize>>,
        /// Datagrams to send back at once.
        reply: Vec<Vec<u8>>,
        /// A server name that needs its site measured.
        measure: Option<String>,
    },
    /// Comes from someone else. The datagram is unchanged.
    Foreign,
}

impl Arrival {
    /// Belongs to one of our clients, and there is nothing to do.
    const QUIET: Self = Self::Ours {
        packet: None,
        reply: Vec::new(),
        measure: None,
    };

    fn packet(packet: Range<usize>) -> Self {
        Self::Ours {
            packet: Some(packet),
            reply: Vec::new(),
            measure: None,
        }
    }
}

/// The Initial packets of a client until its ClientHello is complete.
struct Incomplete {
    keys: InitialKeys,
    stream: CryptoStream,
}

/// The body of the first 0-RTT packet for `dcid` in a datagram.
fn early_data(buf: &[u8], dcid: &Cid) -> Option<Range<usize>> {
    let mut at = 0;
    for _ in 0..MAX_COALESCED {
        let long = parse_long(buf.get(at..)?)?;
        let body = at + long.body.start..at + long.body.end;
        if long.ty == ZERO_RTT && buf[at..][long.dcid] == *dcid {
            return Some(body);
        }
        at = body.end;
    }
    None
}

/// See [`SERVER_NOTE`].
fn note(peer: &Peer, opening: &Opening, padding: usize) -> [u8; SERVER_NOTE] {
    let mut note = [0; SERVER_NOTE];
    note[..CID].copy_from_slice(&peer.scid);
    // An empty range until there are Initials.
    note[CID] = 1;
    if let (Some(shape), Some(last)) = (&opening.shape, opening.last_pn) {
        note[CID] = shape.first_pn;
        note[CID + 1] = last;
    }
    note[CID + 2..].copy_from_slice(&(padding as u16).to_be_bytes());
    note
}

struct Opening {
    dcid: Cid,
    /// The client used a session ticket.
    resumed: bool,
    /// How our side of the handshake looks, once it was sent.
    shape: Option<Arc<Shape>>,
    received: Received,
    /// Our last Initial packet, `None` before the first.
    last_pn: Option<u8>,
    /// The client still waits for our Initial and Handshake packets.
    flight_due: bool,
    bytes_out: usize,
}

struct Peer {
    psk: usize,
    scid: Cid,
    /// The address is proven: it returned `scid`, or ADTP authenticated a packet from it.
    proven: AtomicBool,
    /// Heard from since the last sweep.
    active: AtomicBool,
    opening: Mutex<Opening>,
}

#[derive(Default)]
struct Table {
    peers: HashMap<SocketAddr, Peer>,
    fresh: VecDeque<SocketAddr>,
}

impl Table {
    fn insert(&mut self, src: SocketAddr, peer: Peer) {
        if self.peers.len() >= MAX_PEERS && !self.peers.contains_key(&src) {
            self.peers
                .retain(|_, p| p.active.swap(false, Ordering::Relaxed));
            if self.peers.len() >= MAX_PEERS
                && let Some(any) = self.peers.keys().next().copied()
            {
                self.peers.remove(&any);
            }
        }
        if !peer.proven.load(Ordering::Relaxed) {
            self.fresh.push_back(src);
            if self.fresh.len() > MAX_FRESH
                && let Some(old) = self.fresh.pop_front()
                && let Some(p) = self.peers.get(&old)
                && !p.proven.load(Ordering::Relaxed)
            {
                self.peers.remove(&old);
            }
        }
        self.peers.insert(src, peer);
    }
}

pub(super) struct Server {
    veils: Vec<Veil>,
    proofs: Vec<Proof>,
    started: Instant,
    seen: Mutex<Seen>,
    incomplete: Mutex<(HashMap<Cid, Incomplete>, VecDeque<Cid>)>,
    shapes: Arc<Shapes>,
    warned: Mutex<Option<Instant>>,
    /// Derived from the PSKs, so that connection IDs stay valid over a restart.
    secret: [u8; 32],
    table: RwLock<Table>,
    moved: Mutex<HashMap<SocketAddr, (usize, Cid)>>,
    any_moved: AtomicBool,
}

impl Server {
    pub(super) fn new(psks: &[[u8; 32]]) -> Self {
        let secret = blake3::derive_key("calibox adtp-udp-quic connection id", psks.as_flattened());
        let shape = blake3::derive_key("calibox adtp-udp-quic shape", &secret);
        Self {
            veils: psks.iter().map(|psk| Veil::new(psk, true)).collect(),
            proofs: psks.iter().map(Proof::new).collect(),
            started: Instant::now(),
            seen: Mutex::default(),
            incomplete: Mutex::default(),
            shapes: Arc::new(Shapes::new(StdRng::from_seed(shape))),
            warned: Mutex::default(),
            secret,
            table: RwLock::default(),
            moved: Mutex::default(),
            any_moved: AtomicBool::new(false),
        }
    }

    pub(super) fn shapes(&self) -> &Arc<Shapes> {
        &self.shapes
    }

    /// The connection ID for a path: five pseudorandom bytes, then the PSK index and a zero byte,
    /// masked. It is the same for every retransmission of an opening.
    fn mint(&self, opening: &Cid, src: SocketAddr, psk: usize) -> Cid {
        let mut hasher = blake3::Hasher::new_keyed(&self.secret);
        hasher.update(opening).update(src.to_string().as_bytes());
        let mut cid = [0; CID];
        cid[..5].copy_from_slice(&hasher.finalize().as_bytes()[..5]);
        cid[5..7].copy_from_slice(&(psk as u16).to_be_bytes());
        self.mask_cid(&mut cid);
        cid
    }

    fn mask_cid(&self, cid: &mut Cid) {
        let mask = blake3::keyed_hash(&self.secret, &cid[..5]);
        for (byte, m) in cid[5..].iter_mut().zip(mask.as_bytes()) {
            *byte ^= m;
        }
    }

    fn psk_of(&self, mut cid: Cid) -> Option<usize> {
        self.mask_cid(&mut cid);
        let psk = usize::from(u16::from_be_bytes([cid[5], cid[6]]));
        (cid[7] == 0 && psk < self.veils.len()).then_some(psk)
    }

    /// Run `data` with the keys for `dst` if `packet` can go out as a plain data packet.
    pub(super) fn with_veil<T>(&self, dst: SocketAddr, data: impl FnOnce(&Veil) -> T) -> Option<T> {
        let table = self.table.read().unwrap();
        let peer = table.peers.get(&dst)?;
        peer.proven
            .load(Ordering::Relaxed)
            .then(|| data(&self.veils[peer.psk]))
    }

    /// Append the short-header packet for `packet`, or return `false` during the opening.
    pub(super) fn frame(&self, dst: SocketAddr, packet: &[u8], out: &mut Vec<u8>) -> bool {
        is_data(packet)
            && self
                .with_veil(dst, |veil| veil.put_data(out, &[], packet))
                .is_some()
    }

    /// The datagrams that carry `packet` to a client that may still be opening its path. Empty for
    /// an unknown address, and when the answer would be too large for what the address sent.
    pub(super) fn open_with(&self, dst: SocketAddr, packet: &[u8]) -> Vec<Vec<u8>> {
        let table = self.table.read().unwrap();
        let Some(peer) = table.peers.get(&dst) else {
            return Vec::new();
        };
        let veil = &self.veils[peer.psk];
        let proven = peer.proven.load(Ordering::Relaxed);
        let mut opening = peer.opening.lock().unwrap();
        let opening = &mut *opening;
        let budget = AMPLIFICATION * opening.received.bytes - opening.bytes_out;
        let mut out = Vec::new();
        if is_data(packet) && (proven || packet.len() > MAX_SEALED_DATA) {
            let mut short = Vec::new();
            veil.put_data(&mut short, &[], packet);
            out.push(short);
        } else if !proven && opening.flight_due {
            out = self.flight(peer, opening, packet, budget);
        }
        if out.is_empty() {
            let mut short = Vec::new();
            veil.put_sealed(&mut short, &[], &note(peer, opening, 0), packet, 0);
            out.push(short);
        }
        if !proven {
            let total: usize = out.iter().map(Vec::len).sum();
            if total > budget {
                return Vec::new();
            }
            opening.bytes_out += total;
        }
        out
    }

    /// The server's Initial and Handshake packets, with `packet` in a short-header packet behind
    /// them. Leaves out what the budget does not cover, and is empty if that is too much.
    fn flight(
        &self,
        peer: &Peer,
        opening: &mut Opening,
        packet: &[u8],
        budget: usize,
    ) -> Vec<Vec<u8>> {
        let shape = Arc::clone(opening.shape.get_or_insert_with(|| {
            let pair = self
                .shapes
                .get(opening.received.name.as_deref().unwrap_or(""));
            Arc::clone(if opening.resumed {
                &pair.resumed
            } else {
                &pair.full
            })
        }));
        let first = opening.last_pn.map_or(shape.first_pn, |pn| pn + 1);
        let count = shape.initials() as u8;
        let own = 1 + SEAL_OVERHEAD + SERVER_NOTE + packet.len();
        let size = |parts: &[Part]| parts.iter().map(Part::len).sum::<usize>();
        let mut datagrams = shape.datagrams.clone();

        // Our packet takes the place of a short-header packet of the site, or follows the last one.
        let place = datagrams
            .iter()
            .position(|parts| matches!(parts.last(), Some(Part::Short(len)) if *len >= own));
        let place = place.unwrap_or_else(|| {
            let last = datagrams.last_mut().filter(|parts| {
                !matches!(parts.last(), Some(Part::Short(_)))
                    && size(parts) + own <= shape.datagram()
            });
            match last {
                Some(parts) => parts.push(Part::Short(own)),
                None => datagrams.push(vec![Part::Short(own)]),
            }
            datagrams.len() - 1
        });
        let Some(mut left) = budget.checked_sub(size(&datagrams[place])) else {
            return Vec::new();
        };
        let mut fits = true;
        let kept: Vec<bool> = datagrams
            .iter()
            .enumerate()
            .map(|(i, parts)| {
                if i == place {
                    return true;
                }
                fits = fits && size(parts) <= left;
                left -= if fits { size(parts) } else { 0 };
                fits
            })
            .collect();
        if first.saturating_add(count) >= MAX_INITIALS || !kept[0] {
            return Vec::new();
        }
        opening.flight_due = false;
        opening.last_pn = Some(first + count - 1);

        let seed = blake3::keyed_hash(&self.secret, &[&b"flight"[..], &peer.scid].concat());
        let hello = shape.hello.draw(&mut StdRng::from_seed(*seed.as_bytes()));
        let keys = InitialKeys::server(&opening.dcid);
        let mut rng = rand::thread_rng();
        let mut pn = u32::from(first);
        let mut out = Vec::with_capacity(datagrams.len());
        for (i, parts) in datagrams.iter().enumerate().filter(|(i, _)| kept[*i]) {
            let mut datagram = Vec::with_capacity(size(parts));
            for part in parts {
                match part {
                    Part::Initial(frames, len) => {
                        let len = len.saturating_sub(initial_overhead(0, CID));
                        let frames = initial_frames(frames, &hello, len, |out| {
                            // Clients count from one, see `Initials`.
                            ack_frame(out, 1..opening.received.largest + 1);
                        });
                        keys.seal(&mut datagram, &[], &peer.scid, pn, 1, &frames);
                        pn += 1;
                    }
                    Part::Handshake(len) => {
                        let len = len.saturating_sub(opaque_overhead(0, CID)).max(20);
                        let body = noise(&mut rng, len);
                        opaque(&mut datagram, HANDSHAKE, &[], &peer.scid, &body);
                    }
                    Part::Short(len) => {
                        let packet = if i == place { packet } else { &[] };
                        let own = 1 + SEAL_OVERHEAD + SERVER_NOTE + packet.len();
                        let padding = len.saturating_sub(own);
                        let note = note(peer, opening, padding);
                        let veil = &self.veils[peer.psk];
                        veil.put_sealed(&mut datagram, &[], &note, packet, padding);
                    }
                }
            }
            out.push(datagram);
        }
        out
    }

    pub(super) fn accept(&self, buf: &mut [u8], src: SocketAddr) -> Arrival {
        if is_long(buf) {
            let time = Time {
                now: Ticks::now(),
                // Rounded up, or the first moment would be missing.
                up: Ticks(Ticks::of(self.started.elapsed()).0 + 1),
            };
            return self.accept_long(buf, src, time);
        }
        let Some(dcid) = buf.get(1..1 + CID).and_then(|c| Cid::try_from(c).ok()) else {
            return Arrival::Foreign;
        };
        let known = self.known_psk(src, &dcid);
        let Some(psk) = known.or_else(|| self.psk_of(dcid)) else {
            return Arrival::Foreign;
        };
        let packet = match self.veils[psk].open_short(buf, CID) {
            Some(Short::Data(packet)) => packet,
            Some(Short::Sealed(plain)) if !plain.is_empty() => plain,
            _ => return Arrival::QUIET,
        };
        if known.is_none() {
            let mut moved = self.moved.lock().unwrap();
            if moved.len() >= MAX_MOVED {
                moved.clear();
            }
            moved.insert(src, (psk, dcid));
            self.any_moved.store(true, Ordering::Release);
        }
        Arrival::packet(packet)
    }

    /// The PSK of a peer that uses the connection ID we gave to its address, which proves the
    /// address.
    #[inline]
    fn known_psk(&self, src: SocketAddr, dcid: &Cid) -> Option<usize> {
        let table = self.table.read().unwrap();
        let peer = table.peers.get(&src).filter(|p| p.scid == *dcid)?;
        if !peer.proven.load(Ordering::Relaxed) {
            peer.proven.store(true, Ordering::Relaxed);
        }
        if !peer.active.load(Ordering::Relaxed) {
            peer.active.store(true, Ordering::Relaxed);
        }
        Some(peer.psk)
    }

    pub(super) fn accept_long(&self, buf: &mut [u8], src: SocketAddr, time: Time) -> Arrival {
        let Some(dcid) =
            parse_long(buf).and_then(|long| Cid::try_from(&buf[long.dcid.clone()]).ok())
        else {
            return Arrival::Foreign;
        };
        if self.known_psk(src, &dcid).is_some() {
            return Arrival::QUIET;
        }
        let mut proofs = self.proofs.iter().enumerate();
        let Some((psk, minted)) =
            proofs.find_map(|(psk, proof)| Some((psk, proof.read(&dcid, time.now)?)))
        else {
            return match self.psk_of(dcid) {
                Some(_) => Arrival::QUIET,
                None => Arrival::Foreign,
            };
        };
        let mut seen = self.seen.lock().unwrap();
        if !seen.covers(minted, time) {
            self.warn_of_age(time.now.seconds() - minted.seconds());
            return Arrival::Foreign;
        }

        let Some(body) = early_data(buf, &dcid) else {
            let Some(received) = seen.arrived(minted, dcid, src) else {
                return Arrival::Foreign;
            };
            received.bytes += buf.len();
            return self.accept_initial(buf, src, psk, dcid, received);
        };
        // The network may deliver a datagram twice.
        let refused = if seen.is_from(&dcid, src) {
            Arrival::QUIET
        } else {
            Arrival::Foreign
        };
        let Some(seed) = buf[body.clone()]
            .get(..veil::SEED)
            .and_then(|seed| Seed::try_from(seed).ok())
            .filter(|seed| !seen.has(seed))
        else {
            return refused;
        };
        let Some(plain) = self.veils[psk].open(&dcid, &mut buf[body.clone()]) else {
            return refused;
        };
        let mut received = seen.opened(minted, dcid, seed, src);
        drop(seen);
        received.bytes += buf.len();
        self.meet(src, psk, dcid, true, received);
        let packet = body.start + plain.start..body.start + plain.end;
        if packet.is_empty() {
            return Arrival::QUIET;
        }
        Arrival::packet(packet)
    }

    /// Read an Initial of an opening that `src` has begun. The ClientHello of a full handshake
    /// hides an ADTP packet, which ends up at the start of `buf`.
    fn accept_initial(
        &self,
        buf: &mut [u8],
        src: SocketAddr,
        psk: usize,
        dcid: Cid,
        received: &mut Received,
    ) -> Arrival {
        let message = self.read_initial(buf, dcid, received);
        let read = message.and_then(|message| tls::read_client_hello(&message));
        let mut hidden = None;
        if let Some((name, mut bytes)) = read {
            received.name = Some(name);
            hidden = self.veils[psk]
                .unhide(&dcid, &mut bytes)
                .map(|at| bytes[at].to_vec());
        }
        let measure = received.name.clone().filter(|_| hidden.is_some());
        let known = self.is_opening(src, &dcid);
        if known || hidden.is_some() {
            self.meet(src, psk, dcid, false, std::mem::take(received));
        }
        let Some(packet) = hidden.filter(|packet| packet.len() <= buf.len()) else {
            return Arrival::QUIET;
        };
        buf[..packet.len()].copy_from_slice(&packet);
        // ADTP does not answer everything a second time, but a client needs our connection ID.
        let reply = if known || packet.is_empty() {
            self.open_with(src, &[])
        } else {
            Vec::new()
        };
        Arrival::Ours {
            packet: (!packet.is_empty()).then_some(0..packet.len()),
            reply,
            measure,
        }
    }

    /// Returns the ClientHello when this packet completes it.
    fn read_initial(&self, buf: &[u8], dcid: Cid, received: &mut Received) -> Option<Vec<u8>> {
        let long = parse_long(buf).filter(|long| long.ty == INITIAL)?;
        let mut incomplete = self.incomplete.lock().unwrap();
        let (streams, order) = &mut *incomplete;
        let entry = streams.entry(dcid).or_insert_with(|| {
            order.push_back(dcid);
            Incomplete {
                keys: InitialKeys::client(&dcid),
                stream: CryptoStream::default(),
            }
        });
        let (pn, payload) = entry.keys.open(&buf[..long.body.end], long.body)?;
        received.largest = received
            .largest
            .max(pn.min(u32::from(2 * MAX_INITIALS)) as u8);
        entry.stream.add(&payload)?;
        let message = entry.stream.message();
        if message.is_some() {
            streams.remove(&dcid);
            order.retain(|cid| *cid != dcid);
        } else if order.len() > MAX_INCOMPLETE
            && let Some(old) = order.pop_front()
        {
            streams.remove(&old);
        }
        message
    }

    fn is_opening(&self, src: SocketAddr, dcid: &Cid) -> bool {
        let table = self.table.read().unwrap();
        table
            .peers
            .get(&src)
            .is_some_and(|peer| peer.opening.lock().unwrap().dcid == *dcid)
    }

    /// `src` has shown that it is one of our clients, with a packet of the opening `dcid`.
    fn meet(&self, src: SocketAddr, psk: usize, dcid: Cid, resumed: bool, received: Received) {
        let scid = self.mint(&dcid, src, psk);
        let mut table = self.table.write().unwrap();
        if let Some(peer) = table.peers.get_mut(&src).filter(|p| p.scid == scid) {
            let opening = peer.opening.get_mut().unwrap();
            opening.flight_due |= received.largest > 0;
            let known = &mut opening.received;
            known.bytes = known.bytes.saturating_add(received.bytes);
            known.largest = known.largest.max(received.largest);
            known.name = received.name.or(known.name.take());
            return;
        }
        let opening = Opening {
            dcid,
            resumed,
            shape: None,
            flight_due: received.largest > 0,
            received,
            last_pn: None,
            bytes_out: 0,
        };
        table.insert(
            src,
            Peer {
                psk,
                scid,
                proven: AtomicBool::new(false),
                active: AtomicBool::new(true),
                opening: Mutex::new(opening),
            },
        );
    }

    fn warn_of_age(&self, seconds: i64) {
        let mut warned = self.warned.lock().unwrap();
        if warned.is_none_or(|at| at.elapsed() >= WARN_AGAIN) {
            *warned = Some(Instant::now());
            tracing::warn!(
                seconds,
                "adtp-udp-quic refused an opening for its age: a replay, a client whose clock is \
                 wrong, or one from before this server started"
            );
        }
    }

    /// ADTP authenticated a packet from `src`. A client that changed its address is known by its
    /// connection ID and does not open the path again.
    #[inline]
    pub(super) fn confirm(&self, src: SocketAddr) {
        if self.any_moved.load(Ordering::Acquire) {
            self.adopt(src);
        }
    }

    fn adopt(&self, src: SocketAddr) {
        let mut moved = self.moved.lock().unwrap();
        let entry = moved.remove(&src);
        self.any_moved.store(!moved.is_empty(), Ordering::Release);
        drop(moved);
        let Some((psk, scid)) = entry else {
            return;
        };
        let opening = Opening {
            dcid: scid,
            resumed: false,
            shape: None,
            received: Received::default(),
            last_pn: None,
            flight_due: false,
            bytes_out: 0,
        };
        self.table.write().unwrap().insert(
            src,
            Peer {
                psk,
                scid,
                proven: AtomicBool::new(true),
                active: AtomicBool::new(true),
                opening: Mutex::new(opening),
            },
        );
    }

    #[cfg(test)]
    pub(super) fn seen_count(&self) -> usize {
        self.seen.lock().unwrap().len()
    }

    #[cfg(test)]
    pub(super) fn peer_count(&self) -> usize {
        self.table.read().unwrap().peers.len()
    }
}
