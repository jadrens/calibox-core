//! What the server's side of the handshake looks like: how many datagrams there are, and which
//! packets of which size are in them. It is copied from the answers of the real site, or made up.

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use rand::rngs::StdRng;
use rand::{Rng, RngCore};

use super::crypto_stream::CryptoStream;
use super::packet::{
    Frame, HANDSHAKE, INITIAL, InitialKeys, connection_ids_of, crypto_frame, frames,
    initial_overhead, is_long, opaque_overhead, parse_long,
};
use super::tls::ServerHello;
use super::{CID, MAX_CID, MIN_CID};
use crate::clock::Instant;

/// A server name has its answers measured again after this time.
const MEASURE_AGAIN: Duration = Duration::from_secs(3600);
const RETRY_MEASURING: Duration = Duration::from_secs(60);
const MAX_NAMES: usize = 32;
/// The least size of a datagram with an Initial packet.
const MIN_INITIAL_DATAGRAM: usize = 1200;
/// Datagrams of a made-up answer.
const DATAGRAM: usize = 1250;
/// ACK frame of a few packets.
const ACK: usize = 5;
const CRYPTO_HEADER: usize = 5;
/// Certificates and the rest of a handshake are never smaller.
const MIN_FULL_HANDSHAKE: usize = 300;
const MAX_DATAGRAMS: usize = 12;

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) enum InitialFrame {
    Ack,
    Ping,
    Padding(usize),
    /// This part of the ServerHello.
    Crypto(std::ops::Range<usize>),
}

/// A packet, with its size.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) enum Part {
    Initial(Vec<InitialFrame>, usize),
    Handshake(usize),
    Short(usize),
}

impl Part {
    pub(super) fn len(&self) -> usize {
        match self {
            Self::Initial(_, len) | Self::Handshake(len) | Self::Short(len) => *len,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct Shape {
    pub(super) hello: ServerHello,
    /// Number of the first Initial packet.
    pub(super) first_pn: u8,
    /// Source connection ID length observed from the target site (clamped to 4..=20).
    pub(super) scid_len: usize,
    pub(super) datagrams: Vec<Vec<Part>>,
}

impl Shape {
    /// `handshake` bytes of Handshake packets behind a ServerHello, packed as servers usually do.
    pub(super) fn pack(
        hello: ServerHello,
        first_pn: u8,
        scid_len: usize,
        handshake: usize,
        datagram: usize,
    ) -> Self {
        let scid_len = scid_len.clamp(MIN_CID, MAX_CID);
        let (mut sent, mut left) = (0, handshake);
        let mut datagrams = Vec::new();
        while sent < hello.len() || left > 0 {
            let (mut parts, mut room) = (Vec::new(), datagram);
            if sent < hello.len() {
                let mut frames = Vec::new();
                let mut fixed = initial_overhead(0, scid_len) + CRYPTO_HEADER;
                if sent == 0 {
                    frames.push(InitialFrame::Ack);
                    fixed += ACK;
                }
                let end = hello.len().min(sent + room - fixed);
                frames.push(InitialFrame::Crypto(sent..end));
                room -= fixed + end - sent;
                parts.push(Part::Initial(frames, fixed + end - sent));
                sent = end;
            }
            let smallest = opaque_overhead(0, scid_len) + 40;
            if sent == hello.len() && left > 0 && (room >= smallest || parts.is_empty()) {
                let len = room.min(left + opaque_overhead(0, scid_len));
                parts.push(Part::Handshake(len));
                left -= len - opaque_overhead(0, scid_len);
                room -= len;
            }
            if let Some(Part::Initial(_, len)) = parts.first_mut() {
                let least = if left > 0 {
                    datagram
                } else {
                    MIN_INITIAL_DATAGRAM
                };
                *len += least.saturating_sub(datagram - room);
            }
            datagrams.push(parts);
        }
        Self {
            hello,
            first_pn,
            scid_len,
            datagrams,
        }
    }

    /// What a site without a certificate of its own to show might answer.
    fn made_up(rng: &mut StdRng) -> Self {
        Self::pack(
            ServerHello::usual(),
            0,
            CID,
            rng.gen_range(2600..3500),
            DATAGRAM,
        )
    }

    /// The same server accepting a session ticket: no certificate.
    fn resumed(&self, rng: &mut StdRng) -> Self {
        let datagram = self.datagram();
        // EncryptedExtensions and Finished.
        let handshake = rng.gen_range(176..216);
        Self::pack(
            self.hello.resumed(),
            self.first_pn,
            self.scid_len,
            handshake,
            datagram,
        )
    }

    /// The size of its datagrams.
    pub(super) fn datagram(&self) -> usize {
        self.datagrams
            .iter()
            .map(|parts| parts.iter().map(Part::len).sum())
            .max()
            .unwrap_or(DATAGRAM)
    }

    pub(super) fn initials(&self) -> usize {
        self.datagrams
            .iter()
            .flatten()
            .filter(|part| matches!(part, Part::Initial(..)))
            .count()
    }

    /// Read it from the datagrams that answer a ClientHello sent to `dcid`.
    pub(super) fn read(datagrams: &[Vec<u8>], dcid: &[u8]) -> Option<Self> {
        let keys = InitialKeys::server(dcid);
        let mut stream = CryptoStream::default();
        let mut first_pn = u32::MAX;
        let mut scid_len = None;
        let mut shape = Vec::new();
        for datagram in datagrams.iter().take(MAX_DATAGRAMS) {
            let mut parts = Vec::new();
            let mut rest = &datagram[..];
            while !rest.is_empty() {
                if !is_long(rest) {
                    parts.push(Part::Short(rest.len()));
                    break;
                }
                let long = parse_long(rest)?;
                let (packet, next) = rest.split_at(long.body.end);
                rest = next;
                parts.push(match long.ty {
                    INITIAL => {
                        if scid_len.is_none()
                            && let Some((_, scid)) = connection_ids_of(packet)
                        {
                            scid_len = Some(scid.len());
                        }
                        let (pn, payload) = keys.open(packet, long.body)?;
                        first_pn = first_pn.min(pn);
                        stream.add(&payload)?;
                        let mut kinds = Vec::new();
                        for frame in frames(&payload) {
                            kinds.push(match frame? {
                                Frame::Padding(len) => InitialFrame::Padding(len),
                                Frame::Ping => InitialFrame::Ping,
                                Frame::Ack => InitialFrame::Ack,
                                Frame::Crypto(at, data) => {
                                    InitialFrame::Crypto(at..at + data.len())
                                }
                            });
                        }
                        Part::Initial(kinds, packet.len())
                    }
                    HANDSHAKE => {
                        if scid_len.is_none()
                            && let Some((_, scid)) = connection_ids_of(packet)
                        {
                            scid_len = Some(scid.len());
                        }
                        Part::Handshake(packet.len())
                    }
                    _ => return None,
                });
            }
            shape.push(parts);
        }
        let hello = ServerHello::parse(stream.message()?)?;
        let certificates: usize = shape
            .iter()
            .flatten()
            .filter(|part| matches!(part, Part::Handshake(_)))
            .map(Part::len)
            .sum();
        let inside = shape.iter().flatten().all(|part| match part {
            Part::Initial(frames, _) => frames.iter().all(|frame| match frame {
                InitialFrame::Crypto(range) => range.end <= hello.len(),
                _ => true,
            }),
            _ => true,
        });
        let scid_len = scid_len.unwrap_or(CID).clamp(MIN_CID, MAX_CID);
        (inside && certificates >= MIN_FULL_HANDSHAKE).then_some(Self {
            hello,
            first_pn: first_pn.min(1) as u8,
            scid_len,
            datagrams: shape,
        })
    }
}

/// Frames of an Initial packet that fill `len` bytes, or a few more.
pub(super) fn initial_frames(
    frames: &[InitialFrame],
    hello: &[u8],
    len: usize,
    ack: impl Fn(&mut Vec<u8>),
) -> Vec<u8> {
    let mut out = Vec::with_capacity(len);
    let mut padding = None;
    for frame in frames {
        padding = matches!(frame, InitialFrame::Padding(_)).then_some(out.len());
        match frame {
            InitialFrame::Ack => ack(&mut out),
            InitialFrame::Ping => out.push(1),
            InitialFrame::Padding(n) => out.resize(out.len() + n, 0),
            InitialFrame::Crypto(range) => {
                crypto_frame(&mut out, range.start, &hello[range.clone()]);
            }
        }
    }
    let least = padding.unwrap_or(out.len());
    out.resize(len.max(least), 0);
    out
}

/// The answers to a full handshake and to a resumed one.
pub(super) struct Pair {
    pub(super) full: Arc<Shape>,
    pub(super) resumed: Arc<Shape>,
}

impl Pair {
    fn new(full: Shape, rng: &mut StdRng) -> Arc<Self> {
        Arc::new(Self {
            resumed: Arc::new(full.resumed(rng)),
            full: Arc::new(full),
        })
    }
}

struct Measured {
    pair: Option<Arc<Pair>>,
    again: Instant,
}

/// The shapes by server name.
pub(super) struct Shapes {
    generation: AtomicU64,
    made_up: Arc<Pair>,
    measured: Mutex<HashMap<String, Measured>>,
}

impl Shapes {
    pub(super) fn new(mut rng: StdRng) -> Self {
        let made_up = Shape::made_up(&mut rng);
        Self {
            generation: AtomicU64::default(),
            made_up: Pair::new(made_up, &mut rng),
            measured: Mutex::default(),
        }
    }

    pub(super) fn generation(&self) -> u64 {
        self.generation.load(Ordering::Acquire)
    }

    pub(super) fn invalidate(&self) {
        self.generation.fetch_add(1, Ordering::Release);
    }

    pub(super) fn get(&self, name: &str) -> Arc<Pair> {
        let measured = self.measured.lock().unwrap();
        let own = measured.get(name).and_then(|m| m.pair.as_ref());
        let any = || measured.values().find_map(|m| m.pair.as_ref());
        Arc::clone(own.or_else(any).unwrap_or(&self.made_up))
    }

    /// Whether the caller should measure this name now.
    pub(super) fn is_due(&self, name: &str, now: Instant) -> bool {
        let mut measured = self.measured.lock().unwrap();
        let again = now + RETRY_MEASURING;
        if let Some(entry) = measured.get_mut(name) {
            let due = now >= entry.again;
            if due {
                entry.again = again;
            }
            return due;
        }
        let room = measured.len() < MAX_NAMES;
        if room {
            measured.insert(name.to_owned(), Measured { pair: None, again });
        }
        room
    }

    pub(super) fn put(&self, name: &str, shape: Shape, rng: &mut StdRng) {
        if let Some(entry) = self.measured.lock().unwrap().get_mut(name) {
            entry.pair = Some(Pair::new(shape, rng));
            entry.again = Instant::now() + MEASURE_AGAIN;
            self.invalidate();
        }
    }
}

/// Random bytes, which is all anyone sees of a Handshake packet.
pub(super) fn noise(rng: &mut impl RngCore, len: usize) -> Vec<u8> {
    let mut out = vec![0; len];
    rng.fill_bytes(&mut out);
    out
}
