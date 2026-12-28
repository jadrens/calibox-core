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

use aes::Aes128;
use aes::cipher::{BlockEncrypt, KeyInit};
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
use super::{Cid, MAX_CID, MAX_INITIALS, MIN_CID, Note, is_data, tls};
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
const CID_ROUNDS: u8 = 4;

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
fn early_data(buf: &[u8], dcid: &[u8]) -> Option<Range<usize>> {
    let mut at = 0;
    for _ in 0..MAX_COALESCED {
        let long = parse_long(buf.get(at..)?)?;
        let body = at + long.body.start..at + long.body.end;
        if long.ty == ZERO_RTT && &buf[at..][long.dcid] == dcid {
            return Some(body);
        }
        at = body.end;
    }
    None
}

fn note(peer: &Peer, opening: &Opening, padding: usize) -> Vec<u8> {
    let (packets, cipher_suite) = match (&opening.shape, opening.last_pn) {
        (Some(shape), Some(last)) => (shape.first_pn..last + 1, shape.hello.cipher_suite()),
        (Some(shape), None) => (1..1, shape.hello.cipher_suite()),
        _ => (1..1, calibox_chrome_quic::CIPHER_SUITES[0]),
    };
    Note {
        scid: peer.scid,
        packets,
        cipher_suite,
        padding,
    }
    .encode()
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
    /// The SNI observed in the client's ClientHello, for per-site downlink datagram sizing.
    sni: Option<String>,
    /// ADTP authenticated fresh data from this address.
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

#[derive(Default)]
struct Pending {
    by_addr: HashMap<SocketAddr, Vec<(blake3::Hash, usize, Cid)>>,
    count: usize,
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
    cid_cipher: Aes128,
    table: RwLock<Table>,
    moved: Mutex<Pending>,
    any_moved: AtomicBool,
}

impl Server {
    pub(super) fn new(psks: &[[u8; 32]]) -> Self {
        let secret = blake3::derive_key("calibox adtp-udp-quic connection id", psks.as_flattened());
        let cid_key = blake3::derive_key("calibox adtp-udp-quic cid header", &secret);
        let cid_cipher = Aes128::new_from_slice(&cid_key[..16]).expect("16-byte key");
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
            cid_cipher,
            table: RwLock::default(),
            moved: Mutex::default(),
            any_moved: AtomicBool::new(false),
        }
    }

    pub(super) fn shapes(&self) -> &Arc<Shapes> {
        &self.shapes
    }

    pub(super) fn max_datagram_payload(&self) -> usize {
        self.shapes.get("").full.datagram()
    }

    pub(super) fn max_datagram_payload_for(&self, dst: SocketAddr) -> usize {
        let table = self.table.read().unwrap();
        let name = table.peers.get(&dst).and_then(|p| p.sni.as_deref());
        self.shapes.get(name.unwrap_or("")).full.datagram()
    }

    fn cid_round(&self, round: u8, half: u16) -> u16 {
        let mut block = aes::Block::default();
        block[0] = round;
        block[1..3].copy_from_slice(&half.to_be_bytes());
        self.cid_cipher.encrypt_block(&mut block);
        u16::from_be_bytes([block[0], block[1]])
    }

    fn encrypt_cid_head(&self, word: u32) -> [u8; 4] {
        let (mut a, mut b) = ((word >> 16) as u16, word as u16);
        for round in 0..CID_ROUNDS {
            (a, b) = (b, a ^ self.cid_round(round, b));
        }
        ((u32::from(a) << 16) | u32::from(b)).to_be_bytes()
    }

    fn decrypt_cid_head(&self, raw: [u8; 4]) -> u32 {
        let word = u32::from_be_bytes(raw);
        let (mut a, mut b) = ((word >> 16) as u16, word as u16);
        for round in (0..CID_ROUNDS).rev() {
            (a, b) = (b ^ self.cid_round(round, a), a);
        }
        (u32::from(a) << 16) | u32::from(b)
    }

    /// Mint a deterministic variable-length (`4..=20`B) connection ID encoding its own length and
    /// `psk` index under `secret`, so short-header packets remain self-identifying across address
    /// changes and server restarts.
    pub(super) fn mint(&self, opening: &[u8], src: SocketAddr, psk: usize, scid_len: usize) -> Cid {
        let len = scid_len.clamp(MIN_CID, MAX_CID);
        let mut hasher = blake3::Hasher::new_keyed(&self.secret);
        hasher.update(opening).update(src.to_string().as_bytes());
        let digest = hasher.finalize();
        let h = digest.as_bytes();
        let nonce11 = u16::from_be_bytes([h[0], h[1]]) & 0x07ff;
        let word = (u32::from(nonce11) << 21)
            | (u32::from((len - MIN_CID) as u8) << 16)
            | u32::from(psk as u16);
        let mut cid = [0u8; MAX_CID];
        cid[..4].copy_from_slice(&self.encrypt_cid_head(word));
        let check_len = (len - MIN_CID).min(2);
        let extra = len - MIN_CID - check_len;
        cid[4..4 + extra].copy_from_slice(&h[2..2 + extra]);
        if check_len > 0 {
            let mac = blake3::keyed_hash(&self.secret, &cid[..len - check_len]);
            cid[len - check_len..len].copy_from_slice(&mac.as_bytes()[..check_len]);
        }
        Cid::from_slice(&cid[..len]).expect("clamped to MIN_CID..=MAX_CID")
    }

    fn decode_cid(&self, rest: &[u8]) -> Option<(Cid, usize)> {
        let head: [u8; 4] = rest.get(..MIN_CID)?.try_into().ok()?;
        let word = self.decrypt_cid_head(head);
        let len_off = ((word >> 16) & 0x1f) as usize;
        let len = MIN_CID + len_off;
        if len > MAX_CID || rest.len() < len {
            return None;
        }
        let psk = usize::from(word as u16);
        if psk >= self.veils.len() {
            return None;
        }
        let slice = &rest[..len];
        let check_len = (len - MIN_CID).min(2);
        if check_len > 0 {
            let mac = blake3::keyed_hash(&self.secret, &slice[..len - check_len]);
            if slice[len - check_len..] != mac.as_bytes()[..check_len] {
                return None;
            }
        }
        Some((Cid::from_slice(slice)?, psk))
    }

    fn psk_of(&self, cid: &[u8]) -> Option<usize> {
        self.decode_cid(cid)
            .filter(|(decoded, _)| decoded.len() == cid.len())
            .map(|(_, psk)| psk)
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
            veil.put_sealed(
                &mut short,
                &[],
                &opening.dcid,
                &note(peer, opening, 0),
                packet,
                0,
            );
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
        let scid_len = peer.scid.len();
        let minimum = 1 + SEAL_OVERHEAD + Note::encoded_len(scid_len);
        let own = minimum + packet.len();
        let size = |parts: &[Part]| parts.iter().map(Part::len).sum::<usize>();
        let mut datagrams = shape.datagrams.clone();
        for parts in &mut datagrams {
            parts.retain(|part| !matches!(part, Part::Short(n) if *n < minimum));
        }
        datagrams.retain(|parts| !parts.is_empty());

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
                        let len = len.saturating_sub(initial_overhead(0, scid_len));
                        let frames = initial_frames(frames, &hello, len, |out| {
                            // Clients count from one, see `Initials`.
                            ack_frame(out, 1..opening.received.largest + 1);
                        });
                        keys.seal(&mut datagram, &[], &peer.scid, pn, 1, &frames);
                        pn += 1;
                    }
                    Part::Handshake(len) => {
                        let len = len.saturating_sub(opaque_overhead(0, scid_len)).max(20);
                        let body = noise(&mut rng, len);
                        opaque(&mut datagram, HANDSHAKE, &[], &peer.scid, &body);
                    }
                    Part::Short(len) => {
                        let packet = if i == place { packet } else { &[] };
                        let own = minimum + packet.len();
                        let padding = len.saturating_sub(own);
                        let note_bytes = note(peer, opening, padding);
                        let veil = &self.veils[peer.psk];
                        veil.put_sealed(
                            &mut datagram,
                            &[],
                            &opening.dcid,
                            &note_bytes,
                            packet,
                            padding,
                        );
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
        let Some(rest) = buf.get(1..) else {
            return Arrival::Foreign;
        };
        let known = self.known_short(src, rest);
        let (dcid, psk, proven) = match known {
            Some(peer) => peer,
            None => {
                let Some((dcid, psk)) = self.decode_cid(rest) else {
                    return Arrival::Foreign;
                };
                if !self.veils[psk].peek_short(buf, dcid.len()) {
                    return Arrival::Foreign;
                }
                (dcid, psk, false)
            }
        };
        let packet = match self.veils[psk].open_short(buf, dcid.len()) {
            Some(Short::Data(packet)) if is_data(&buf[packet.clone()]) => packet,
            Some(Short::Sealed(body)) => {
                let Some(plain) = self.veils[psk].open(&dcid, &mut buf[body.clone()]) else {
                    return Arrival::QUIET;
                };
                return Arrival::packet(body.start + plain.start..body.start + plain.end);
            }
            _ => return Arrival::QUIET,
        };
        if !proven {
            let mut moved = self.moved.lock().unwrap();
            if moved.count >= MAX_MOVED {
                moved.by_addr.clear();
                moved.count = 0;
            }
            moved.count += 1;
            moved.by_addr.entry(src).or_default().push((
                blake3::hash(&buf[packet.clone()]),
                psk,
                dcid,
            ));
            self.any_moved.store(true, Ordering::Release);
        }
        Arrival::packet(packet)
    }

    fn known_short(&self, src: SocketAddr, rest: &[u8]) -> Option<(Cid, usize, bool)> {
        let table = self.table.read().unwrap();
        let peer = table
            .peers
            .get(&src)
            .filter(|p| rest.starts_with(&p.scid))?;
        Some((
            peer.scid,
            peer.psk,
            peer.proven.load(Ordering::Relaxed) && peer.active.load(Ordering::Relaxed),
        ))
    }

    pub(super) fn accept_long(&self, buf: &mut [u8], src: SocketAddr, time: Time) -> Arrival {
        let Some(dcid) = parse_long(buf).and_then(|long| Cid::from_slice(&buf[long.dcid])) else {
            return Arrival::Foreign;
        };
        if self
            .table
            .read()
            .unwrap()
            .peers
            .get(&src)
            .is_some_and(|p| p.scid == dcid)
        {
            return Arrival::QUIET;
        }
        let mut matched = Vec::new();
        for (psk, proof) in self.proofs.iter().enumerate() {
            if let Some(minted) = proof.read(&dcid, time.now) {
                matched.push((psk, minted));
            }
        }
        if matched.is_empty() {
            return match self.psk_of(&dcid) {
                Some(_) => Arrival::QUIET,
                None => Arrival::Foreign,
            };
        }
        let mut seen = self.seen.lock().unwrap();
        let mut aged = None;
        matched.retain(|&(_, minted)| {
            if seen.covers(minted, time) {
                true
            } else {
                let age = time.now.seconds() - minted.seconds();
                if aged.is_none_or(|best: i64| age.abs() < best.abs()) {
                    aged = Some(age);
                }
                false
            }
        });
        if matched.is_empty() {
            drop(seen);
            if let Some(age) = aged {
                self.warn_of_age(age);
            }
            return Arrival::Foreign;
        }

        let Some(body) = early_data(buf, &dcid) else {
            let Some(received) = seen.arrived(matched[0].1, dcid, src) else {
                return Arrival::Foreign;
            };
            received.bytes += buf.len();
            return self.accept_initial(buf, src, &matched, dcid, received);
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
        let opened = if matched.len() == 1 {
            let (psk, minted) = matched[0];
            self.veils[psk]
                .open(&dcid, &mut buf[body.clone()])
                .map(|plain| (psk, minted, plain))
        } else {
            matched.iter().find_map(|&(psk, minted)| {
                let mut copy = buf[body.clone()].to_vec();
                let plain = self.veils[psk].open(&dcid, &mut copy)?;
                buf[body.clone()].copy_from_slice(&copy);
                Some((psk, minted, plain))
            })
        };
        let Some((psk, minted, plain)) = opened else {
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
        matched: &[(usize, Ticks)],
        dcid: Cid,
        received: &mut Received,
    ) -> Arrival {
        let message = self.read_initial(buf, dcid, received);
        let read = message.and_then(|message| tls::read_client_hello(&message));
        let mut hidden = None;
        if let Some((name, mut bytes)) = read {
            received.name = Some(name);
            hidden = if matched.len() == 1 {
                let psk = matched[0].0;
                self.veils[psk]
                    .unhide(&dcid, &mut bytes)
                    .map(|at| (psk, bytes[at].to_vec()))
            } else {
                matched.iter().find_map(|&(psk, _)| {
                    let mut copy = bytes.clone();
                    let at = self.veils[psk].unhide(&dcid, &mut copy)?;
                    Some((psk, copy[at].to_vec()))
                })
            };
        }
        let measure = received.name.clone().filter(|_| hidden.is_some());
        let known = self.is_opening(src, &dcid);
        if known || hidden.is_some() {
            let psk = hidden.as_ref().map_or(matched[0].0, |(psk, _)| *psk);
            self.meet(src, psk, dcid, false, std::mem::take(received));
        }
        let Some((_, packet)) = hidden.filter(|(_, packet)| packet.len() <= buf.len()) else {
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
        let sni = received.name.clone();
        let scid_len = self.shapes.get(sni.as_deref().unwrap_or("")).full.scid_len;
        let scid = self.mint(&dcid, src, psk, scid_len);

        let mut table = self.table.write().unwrap();
        if let Some(peer) = table.peers.get_mut(&src)
            && peer.opening.get_mut().unwrap().dcid == dcid
        {
            if sni.is_some() && peer.sni != sni {
                peer.sni = sni;
                self.shapes.invalidate();
            }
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
                sni,
                proven: AtomicBool::new(false),
                active: AtomicBool::new(true),
                opening: Mutex::new(opening),
            },
        );
        self.shapes.invalidate();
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
    pub(super) fn confirm(&self, src: SocketAddr, packet: &[u8]) {
        if !self.any_moved.load(Ordering::Acquire) {
            return;
        }
        let mut moved = self.moved.lock().unwrap();
        let Some(candidates) = moved.by_addr.get(&src) else {
            return;
        };
        let digest = blake3::hash(packet);
        let Some(&(_, psk, scid)) = candidates.iter().find(|(hash, ..)| *hash == digest) else {
            return;
        };
        moved.count -= candidates.len();
        moved.by_addr.remove(&src);
        self.any_moved.store(moved.count != 0, Ordering::Release);
        drop(moved);
        let mut table = self.table.write().unwrap();
        if let Some(peer) = table
            .peers
            .get(&src)
            .filter(|p| p.scid == scid && p.psk == psk)
        {
            peer.proven.store(true, Ordering::Relaxed);
            peer.active.store(true, Ordering::Relaxed);
            return;
        }
        let prior = table
            .peers
            .values()
            .filter(|p| p.psk == psk && p.scid == scid)
            .min_by_key(|p| {
                self.shapes
                    .get(p.sni.as_deref().unwrap_or(""))
                    .full
                    .datagram()
            });
        let sni = prior.and_then(|p| p.sni.clone());
        let opening = Opening {
            dcid: prior.map_or(scid, |p| p.opening.lock().unwrap().dcid),
            resumed: false,
            shape: None,
            received: Received::default(),
            last_pn: None,
            flight_due: false,
            bytes_out: 0,
        };
        table.insert(
            src,
            Peer {
                psk,
                scid,
                sni,
                proven: AtomicBool::new(true),
                active: AtomicBool::new(true),
                opening: Mutex::new(opening),
            },
        );
        self.shapes.invalidate();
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
