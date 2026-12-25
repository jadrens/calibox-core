//! The connecting end of one path.

use std::collections::{HashMap, VecDeque};
use std::net::IpAddr;
use std::ops::Range;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{LazyLock, Mutex, OnceLock};
use std::time::Duration;

use calibox_chrome_quic::{INITIAL_PACKET_SIZE, initial_payloads};
use rand::Rng;
use rand::rngs::OsRng;

use super::packet::{
    HANDSHAKE, InitialKeys, ZERO_RTT, ack_frame, initial_overhead, opaque, opaque_overhead,
    parse_long,
};
use super::proof::{Proof, Ticks};
use super::shape::noise;
use super::veil::{MAX_HIDDEN, Short, Veil};
use super::{CID, Cid, MAX_INITIALS, SERVER_NOTE, is_data, tls};
use crate::clock::Instant;

/// A packet sent this long after the last Initials repeats them, as a probe timeout would.
const RETRANSMIT: Duration = Duration::from_millis(150);
/// An opening without an answer gives way to a new one after this time. The server may have refused
/// it for its age, or taken it for a copy because the address of the client has changed.
const START_OVER: Duration = Duration::from_secs(2);
/// Size of every datagram with an Initial packet.
const DATAGRAM: usize = INITIAL_PACKET_SIZE as usize;
/// Packets that wait for the server to answer a full handshake.
const MAX_WAITING: usize = 16;

/// Sites that a browser would hold a session ticket for, and how long it is good.
static TICKETS: LazyLock<Mutex<HashMap<[u8; 32], Instant>>> = LazyLock::new(Mutex::default);
const TICKET_LIFETIME: Duration = Duration::from_secs(12 * 3600);
const MAX_TICKETS: usize = 256;

/// The Initial packets of one connection.
pub(super) struct Initials {
    dcid: Cid,
    keys: InitialKeys,
    hello: Vec<u8>,
    /// The last packet number, which starts at one as in Chrome.
    sent: u8,
}

impl Initials {
    pub(super) fn new(dcid: Cid, hello: Vec<u8>) -> Self {
        Self {
            dcid,
            keys: InitialKeys::client(&dcid),
            hello,
            sent: 0,
        }
    }

    /// The datagrams with the ClientHello, laid out anew each time.
    pub(super) fn flight(&mut self) -> Vec<Vec<u8>> {
        let room = DATAGRAM - initial_overhead(CID, 0);
        initial_payloads(&self.hello, room, &mut OsRng)
            .iter()
            .map(|frames| {
                let mut datagram = Vec::with_capacity(DATAGRAM);
                let dcid = self.dcid;
                self.seal(&mut datagram, &dcid, frames);
                datagram
            })
            .collect()
    }

    fn seal(&mut self, out: &mut Vec<u8>, dcid: &[u8], frames: &[u8]) {
        self.sent += 1;
        self.keys
            .seal(out, dcid, &[], u32::from(self.sent), 1, frames);
    }

    /// An Initial with `frames` for the connection ID of the server, and `tail` behind it.
    pub(super) fn reply(&mut self, server: &[u8], mut frames: Vec<u8>, tail: &[u8]) -> Vec<u8> {
        let overhead = initial_overhead(server.len(), 0) + tail.len();
        frames.resize(DATAGRAM - overhead, 0);
        let mut datagram = Vec::with_capacity(DATAGRAM);
        self.seal(&mut datagram, server, &frames);
        datagram.extend_from_slice(tail);
        datagram
    }
}

struct Opening {
    initials: Initials,
    started: Instant,
    /// When the ClientHello was last sent.
    last: Option<Instant>,
    /// The ADTP packet inside the ClientHello. Empty if there is none, or none fits.
    hidden: Vec<u8>,
    /// ADTP packets for later: a full handshake has no 0-RTT packets.
    waiting: VecDeque<Vec<u8>>,
}

pub(super) struct Client {
    veil: Veil,
    proof: Proof,
    sni: String,
    ticket_key: blake3::Hasher,
    zero_rtt: bool,
    /// Whether this path opens with a session ticket and 0-RTT packets.
    resumes: OnceLock<bool>,
    /// The connection ID the server chose, `0` while unknown.
    server: AtomicU64,
    opening: Mutex<Option<Opening>>,
}

impl Client {
    pub(super) fn new(psk: &[u8; 32], sni: &str, zero_rtt: bool) -> Self {
        let mut ticket_key = blake3::Hasher::new_derive_key("calibox adtp-udp-quic ticket");
        ticket_key.update(psk).update(sni.as_bytes());
        Self {
            veil: Veil::new(psk, false),
            proof: Proof::new(psk),
            sni: sni.to_owned(),
            ticket_key,
            zero_rtt,
            resumes: OnceLock::new(),
            server: AtomicU64::new(0),
            opening: Mutex::default(),
        }
    }

    fn ticket(&self, server: IpAddr) -> [u8; 32] {
        let mut key = self.ticket_key.clone();
        key.update(server.to_string().as_bytes());
        *key.finalize().as_bytes()
    }

    /// Like a browser, the first connection to a server is a full handshake, and later ones resume
    /// it if 0-RTT is on.
    pub(super) fn resumes(&self, server: IpAddr) -> bool {
        self.zero_rtt
            && *self.resumes.get_or_init(|| {
                let tickets = TICKETS.lock().unwrap();
                let ticket = tickets.get(&self.ticket(server));
                ticket.is_some_and(|at| at.elapsed() < TICKET_LIFETIME)
            })
    }

    pub(super) fn keep_ticket(&self, server: IpAddr) {
        let mut tickets = TICKETS.lock().unwrap();
        if tickets.len() >= MAX_TICKETS {
            tickets.retain(|_, at| at.elapsed() < TICKET_LIFETIME);
            if tickets.len() >= MAX_TICKETS {
                tickets.clear();
            }
        }
        tickets.insert(self.ticket(server), Instant::now());
    }

    fn start(&self, server: IpAddr, packet: &[u8], now: Instant) -> Opening {
        let dcid = self.proof.mint(Ticks::now(), &mut OsRng);
        let mut hidden = Vec::new();
        let hello = if self.resumes(server) {
            tls::client_hello(&mut OsRng, &self.sni, tls::Form::Resumed)
        } else {
            if packet.len() <= MAX_HIDDEN {
                hidden = packet.to_vec();
            }
            let sealed = self.veil.hide(&dcid, &hidden);
            tls::client_hello(&mut OsRng, &self.sni, tls::Form::Full(&sealed))
        };
        Opening {
            initials: Initials::new(dcid, hello),
            started: now,
            last: None,
            hidden,
            waiting: VecDeque::new(),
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
            self.veil.put_sealed(out, &dcid, &[], packet, 0);
        }
        true
    }

    /// The datagrams that carry `packet` before the server has answered. The Initials come first
    /// when they are due. A full handshake hides the first packet in them and keeps others for
    /// later, a resumed one has a 0-RTT packet for each.
    pub(super) fn open_with(&self, server: IpAddr, packet: &[u8], now: Instant) -> Vec<Vec<u8>> {
        let mut guard = self.opening.lock().unwrap();
        let mut framed = Vec::new();
        if self.frame(packet, &mut framed) {
            return vec![framed];
        }
        if guard.as_ref().is_none_or(|o| now >= o.started + START_OVER) {
            let old = guard.take();
            let mut new = self.start(server, packet, now);
            new.waiting = old.map(|o| o.waiting).unwrap_or_default();
            *guard = Some(new);
        }
        let opening = guard.as_mut().expect("just started");

        let mut out = Vec::new();
        let due = opening.last.is_none_or(|at| now >= at + RETRANSMIT);
        if due && opening.initials.sent < MAX_INITIALS {
            opening.last = Some(now);
            out = opening.initials.flight();
        }
        if self.resumes(server) {
            let dcid = &opening.initials.dcid;
            let mut early = Vec::new();
            opaque(
                &mut early,
                ZERO_RTT,
                dcid,
                &[],
                &self.veil.seal(dcid, packet),
            );
            out.push(early);
        } else if packet != opening.hidden && !opening.waiting.iter().any(|w| w == packet) {
            if opening.waiting.len() >= MAX_WAITING {
                opening.waiting.pop_front();
            }
            opening.waiting.push_back(packet.to_vec());
        }
        out
    }

    /// Find the ADTP packet in a datagram from the server. The first answer also yields the
    /// datagrams to send now: one that completes a QUIC handshake, on which nothing depends, and
    /// those with the packets that had to wait.
    pub(super) fn accept(
        &self,
        buf: &mut [u8],
        server: IpAddr,
    ) -> Option<(Option<Range<usize>>, Vec<Vec<u8>>)> {
        let mut at = 0;
        while buf.get(at).is_some_and(|b| b & 0x80 != 0) {
            at += parse_long(&buf[at..])?.body.end;
        }
        let (packet, replies) = match self.veil.open_short(&mut buf[at..], 0)? {
            Short::Data(packet) => (packet, Vec::new()),
            Short::Sealed(plain) => {
                let (note, rest) = buf[at..][plain.clone()].split_first_chunk::<SERVER_NOTE>()?;
                let scid = note[..CID].try_into().ok()?;
                let packets = note[CID]..note[CID + 1].checked_add(1)?;
                let padding = usize::from(u16::from_be_bytes([note[CID + 2], note[CID + 3]]));
                let len = rest.len().checked_sub(padding)?;
                let packet = plain.start + SERVER_NOTE..plain.start + SERVER_NOTE + len;
                let replies = self.answered(server, scid, packets, packet.is_empty());
                (packet, replies)
            }
        };
        let packet = at + packet.start..at + packet.end;
        Some(((!packet.is_empty()).then_some(packet), replies))
    }

    /// `packets` are the numbers of the server's Initials. `empty` tells that ADTP has not answered.
    fn answered(&self, server: IpAddr, scid: Cid, packets: Range<u8>, empty: bool) -> Vec<Vec<u8>> {
        let new = u64::from_ne_bytes(scid);
        if self.server.swap(new, Ordering::AcqRel) != 0 {
            return Vec::new();
        }
        let Some(mut opening) = self.opening.lock().unwrap().take() else {
            return Vec::new();
        };
        if self.zero_rtt {
            self.keep_ticket(server);
        }
        let mut frames = Vec::new();
        ack_frame(&mut frames, packets);
        let finished = noise(&mut OsRng, OsRng.gen_range(64..80));
        let mut tail = Vec::with_capacity(opaque_overhead(CID, 0) + finished.len());
        opaque(&mut tail, HANDSHAKE, &scid, &[], &finished);
        let mut out = vec![opening.initials.reply(&scid, frames, &tail)];
        for packet in opening.waiting {
            // A CLIENT_HELLO that ADTP repeated has its answer already.
            if empty || is_data(&packet) {
                let mut datagram = Vec::new();
                self.frame(&packet, &mut datagram);
                out.push(datagram);
            }
        }
        out
    }
}
