//! The listening end, shared by the paths of all clients.
//!
//! State begins only when a packet opens under one of the PSKs. Everything else is dropped without
//! an answer, so a stranger costs one AES block for each PSK and no memory.

use std::collections::{HashMap, VecDeque};
use std::net::SocketAddr;
use std::ops::Range;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, RwLock};

use rand::rngs::StdRng;
use rand::{Rng, RngCore, SeedableRng};

use super::packet::{
    HANDSHAKE, INITIAL, InitialKeys, ZERO_RTT, ack_frame, crypto_frame, initial_overhead, opaque,
    opaque_overhead, parse_long,
};
use super::veil::{Short, Veil};
use super::{CID, CLIENT_NOTE, Cid, DATAGRAM, MAX_INITIALS, is_data, tls};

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

struct Opening {
    dcid: Cid,
    client_initials: u8,
    /// Initial packets sent, and so the next packet number.
    sent: u8,
    /// The client still waits for our Initial and Handshake packets.
    flight_due: bool,
    bytes_in: usize,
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
    /// Derived from the PSKs, so that connection IDs stay valid over a restart.
    secret: [u8; 32],
    table: RwLock<Table>,
    moved: Mutex<HashMap<SocketAddr, (usize, Cid)>>,
    any_moved: AtomicBool,
}

impl Server {
    pub(super) fn new(psks: &[[u8; 32]]) -> Self {
        Self {
            veils: psks.iter().map(|psk| Veil::new(psk, true)).collect(),
            secret: blake3::derive_key("calibox adtp-udp-quic connection id", psks.as_flattened()),
            table: RwLock::default(),
            moved: Mutex::default(),
            any_moved: AtomicBool::new(false),
        }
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
        let mut short = Vec::new();
        let mut out = Vec::new();
        if is_data(packet) && (proven || packet.len() > MAX_SEALED_DATA) {
            veil.put_data(&mut short, &[], packet);
        } else {
            let budget = AMPLIFICATION * opening.bytes_in - opening.bytes_out;
            let flight =
                !proven && opening.flight_due && opening.sent < MAX_INITIALS && budget >= DATAGRAM;
            opening.sent += u8::from(flight);
            let mut note = [0; super::SERVER_NOTE];
            note[..CID].copy_from_slice(&peer.scid);
            note[CID] = opening.sent;
            veil.put_sealed(&mut short, &[], &note, packet);
            if flight {
                opening.flight_due = false;
                out.push(self.flight(peer, opening, &mut short));
            }
        }
        if !short.is_empty() {
            out.push(short);
        }
        if !proven {
            out.retain(|datagram| {
                let total = opening.bytes_out + datagram.len();
                let fits = total <= AMPLIFICATION * opening.bytes_in;
                if fits {
                    opening.bytes_out = total;
                }
                fits
            });
        }
        out
    }

    /// The server's Initial and Handshake packets, with `short` coalesced behind them when it fits.
    fn flight(&self, peer: &Peer, opening: &Opening, short: &mut Vec<u8>) -> Vec<u8> {
        let seed = blake3::keyed_hash(&self.secret, &[&b"flight"[..], &peer.scid].concat());
        let mut rng = StdRng::from_seed(*seed.as_bytes());
        let hello = tls::server_hello(&mut rng);
        // EncryptedExtensions and Finished: a resumed handshake has no certificate.
        let mut rest = vec![0; rng.gen_range(176..216)];
        rand::thread_rng().fill_bytes(&mut rest);

        let mut frames = Vec::with_capacity(DATAGRAM);
        ack_frame(&mut frames, opening.client_initials);
        crypto_frame(&mut frames, 0, &hello);
        let fixed = initial_overhead(0, CID) + opaque_overhead(0, CID) + rest.len();
        let tail = if fixed + frames.len() + short.len() <= DATAGRAM {
            std::mem::take(short)
        } else {
            Vec::new()
        };
        frames.resize(DATAGRAM - fixed - tail.len(), 0);

        let mut out = Vec::with_capacity(DATAGRAM);
        let pn = u32::from(opening.sent - 1);
        InitialKeys::server(&opening.dcid).seal(&mut out, &[], &peer.scid, pn, 1, &frames);
        opaque(&mut out, HANDSHAKE, &[], &peer.scid, &rest);
        out.extend_from_slice(&tail);
        out
    }

    /// Find the ADTP packet in a datagram from a client.
    pub(super) fn accept(&self, buf: &mut [u8], src: SocketAddr) -> Option<Range<usize>> {
        if buf.first()? & 0x80 != 0 {
            return self.accept_long(buf, src);
        }
        let dcid: Cid = buf.get(1..1 + CID)?.try_into().ok()?;
        let known = self.known_psk(src, &dcid);
        let psk = known.or_else(|| self.psk_of(dcid))?;
        let packet = match self.veils[psk].open_short(buf, CID)? {
            Short::Data(packet) => packet,
            Short::Sealed(plain) if plain.len() > CLIENT_NOTE => {
                plain.start + CLIENT_NOTE..plain.end
            }
            Short::Sealed(_) => return None,
        };
        if known.is_none() {
            let mut moved = self.moved.lock().unwrap();
            if moved.len() >= MAX_MOVED {
                moved.clear();
            }
            moved.insert(src, (psk, dcid));
            self.any_moved.store(true, Ordering::Release);
        }
        Some(packet)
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

    fn accept_long(&self, buf: &mut [u8], src: SocketAddr) -> Option<Range<usize>> {
        let mut at = 0;
        let mut initial = false;
        let mut early = None;
        for _ in 0..MAX_COALESCED {
            let Some(long) = buf.get(at..).and_then(parse_long) else {
                break;
            };
            let body = at + long.body.start..at + long.body.end;
            let dcid = Cid::try_from(&buf[at..][long.dcid]).ok();
            initial |= long.ty == INITIAL;
            if long.ty == ZERO_RTT && early.is_none() {
                early = dcid.map(|dcid| (dcid, body.clone()));
            } else if let Some(dcid) = dcid {
                self.known_psk(src, &dcid);
            }
            at = body.end;
        }
        let (dcid, body) = early?;
        let (psk, plain) = self
            .veils
            .iter()
            .enumerate()
            .find_map(|(psk, veil)| Some((psk, veil.open(&mut buf[body.clone()])?)))?;
        let packet = body.start + plain.start + CLIENT_NOTE..body.start + plain.end;
        if packet.is_empty() {
            return None;
        }
        let client_initials = buf[packet.start - CLIENT_NOTE];

        let scid = self.mint(&dcid, src, psk);
        let mut table = self.table.write().unwrap();
        if let Some(peer) = table.peers.get_mut(&src).filter(|p| p.scid == scid) {
            let opening = peer.opening.get_mut().unwrap();
            opening.bytes_in = opening.bytes_in.saturating_add(buf.len());
            opening.flight_due |= initial;
            opening.client_initials = opening.client_initials.max(client_initials);
        } else {
            let opening = Opening {
                dcid,
                client_initials,
                sent: 0,
                flight_due: true,
                bytes_in: buf.len(),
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
        Some(packet)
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
            client_initials: 0,
            sent: 0,
            flight_due: false,
            bytes_in: 0,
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
    pub(super) fn peer_count(&self) -> usize {
        self.table.read().unwrap().peers.len()
    }
}
