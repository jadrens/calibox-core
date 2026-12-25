//! The connecting end of one path.

use std::ops::Range;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use rand::rngs::OsRng;
use rand::{Rng, RngCore};

use super::packet::{
    HANDSHAKE, InitialKeys, ZERO_RTT, ack_frame, crypto_frame, initial_overhead, opaque,
    opaque_overhead, parse_long,
};
use super::veil::{Short, Veil};
use super::{CID, Cid, DATAGRAM, MAX_INITIALS, SERVER_NOTE, is_data, tls};
use crate::clock::Instant;

/// A packet sent this long after the last Initials repeats them, as a probe timeout would.
const RETRANSMIT: Duration = Duration::from_millis(150);

struct Opening {
    dcid: Cid,
    keys: InitialKeys,
    hello: Vec<u8>,
    /// Initial packets sent, and so the next packet number.
    sent: u8,
    last: Option<Instant>,
}

pub(super) struct Client {
    veil: Veil,
    /// The connection ID the server chose, `0` while unknown.
    server: AtomicU64,
    opening: Mutex<Option<Opening>>,
}

impl Client {
    pub(super) fn new(psk: &[u8; 32], sni: &str) -> Self {
        let mut dcid = [0; CID];
        OsRng.fill_bytes(&mut dcid);
        Self {
            veil: Veil::new(psk, false),
            server: AtomicU64::new(0),
            opening: Mutex::new(Some(Opening {
                dcid,
                keys: InitialKeys::client(&dcid),
                hello: tls::client_hello(&mut OsRng, sni),
                sent: 0,
                last: None,
            })),
        }
    }

    /// The connection ID for short headers, once the server has answered.
    #[inline]
    pub(super) fn dcid(&self) -> Option<Cid> {
        match self.server.load(Ordering::Acquire) {
            0 => None,
            cid => Some(cid.to_ne_bytes()),
        }
    }

    #[inline]
    pub(super) fn veil(&self) -> &Veil {
        &self.veil
    }

    /// Append the short-header packet for `packet`, or return `false` during the opening.
    pub(super) fn frame(&self, packet: &[u8], out: &mut Vec<u8>) -> bool {
        let Some(dcid) = self.dcid() else {
            return false;
        };
        if is_data(packet) {
            self.veil.put_data(out, &dcid, packet);
        } else {
            self.veil.put_sealed(out, &dcid, &[0], packet);
        }
        true
    }

    /// The datagrams that carry `packet` before the server has answered: a 0-RTT packet, with the
    /// Initials in front of it when they are due.
    pub(super) fn open_with(&self, packet: &[u8], now: Instant) -> Vec<Vec<u8>> {
        let mut guard = self.opening.lock().unwrap();
        let Some(opening) = guard.as_mut() else {
            drop(guard);
            let mut out = Vec::new();
            self.frame(packet, &mut out);
            return vec![out];
        };
        let due = opening.last.is_none_or(|at| now >= at + RETRANSMIT);
        let mut initials = if due && opening.sent < MAX_INITIALS {
            opening.last = Some(now);
            hello_frames(&opening.hello)
        } else {
            Vec::new()
        };

        let first = opening.sent;
        opening.sent += initials.len() as u8;
        let mut early = Vec::new();
        let sealed = self.veil.seal(&[opening.sent], packet);
        opaque(&mut early, ZERO_RTT, &opening.dcid, &[], &sealed);

        let overhead = initial_overhead(CID, 0);
        let last = initials.len().wrapping_sub(1);
        let coalesce = initials
            .last()
            .is_some_and(|frames| overhead + frames.len() + early.len() <= DATAGRAM);
        let mut out = Vec::with_capacity(initials.len() + 1);
        for (i, frames) in initials.iter_mut().enumerate() {
            let tail: &[u8] = if coalesce && i == last { &early } else { &[] };
            frames.resize(DATAGRAM - overhead - tail.len(), 0);
            let mut datagram = Vec::with_capacity(DATAGRAM);
            let pn = u32::from(first) + i as u32;
            opening
                .keys
                .seal(&mut datagram, &opening.dcid, &[], pn, 1, frames);
            datagram.extend_from_slice(tail);
            out.push(datagram);
        }
        if !coalesce {
            out.push(early);
        }
        out
    }

    /// Find the ADTP packet in a datagram from the server. The first answer also yields the
    /// datagram that completes a QUIC handshake. Nothing depends on it.
    pub(super) fn accept(&self, buf: &mut [u8]) -> Option<(Range<usize>, Option<Vec<u8>>)> {
        let mut at = 0;
        while buf.get(at).is_some_and(|b| b & 0x80 != 0) {
            at += parse_long(&buf[at..])?.body.end;
        }
        let (packet, reply) = match self.veil.open_short(&mut buf[at..], 0)? {
            Short::Data(packet) => (packet, None),
            Short::Sealed(plain) => {
                let note = buf[at..][plain.clone()].get(..SERVER_NOTE)?;
                let reply = self.answered(note[..CID].try_into().ok()?, note[CID]);
                (plain.start + SERVER_NOTE..plain.end, reply)
            }
        };
        Some((at + packet.start..at + packet.end, reply))
    }

    fn answered(&self, server: Cid, server_initials: u8) -> Option<Vec<u8>> {
        if self
            .server
            .swap(u64::from_ne_bytes(server), Ordering::AcqRel)
            != 0
        {
            return None;
        }
        let opening = self.opening.lock().unwrap().take()?;
        let mut finished = vec![0; OsRng.gen_range(64..80)];
        OsRng.fill_bytes(&mut finished);
        let mut frames = Vec::new();
        ack_frame(&mut frames, server_initials);
        let handshake = opaque_overhead(CID, 0) + finished.len();
        frames.resize(DATAGRAM - initial_overhead(CID, 0) - handshake, 0);
        let mut datagram = Vec::with_capacity(DATAGRAM);
        let pn = u32::from(opening.sent);
        opening
            .keys
            .seal(&mut datagram, &server, &[], pn, 1, &frames);
        opaque(&mut datagram, HANDSHAKE, &server, &[], &finished);
        Some(datagram)
    }
}

/// The ClientHello in CRYPTO frames, one buffer for each Initial.
fn hello_frames(hello: &[u8]) -> Vec<Vec<u8>> {
    const FRAME_HEADER: usize = 1 + 2 + 2;
    let room = DATAGRAM - initial_overhead(CID, 0) - FRAME_HEADER;
    hello
        .chunks(room)
        .enumerate()
        .map(|(i, part)| {
            let mut frames = Vec::with_capacity(DATAGRAM);
            crypto_frame(&mut frames, i * room, part);
            frames
        })
        .collect()
}
