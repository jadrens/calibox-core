//! The connecting end of one path.

use std::collections::{HashMap, VecDeque};
use std::net::IpAddr;
use std::ops::Range;
use std::sync::{LazyLock, Mutex, OnceLock};
use std::time::Duration;

use calibox_chrome_quic::{INITIAL_PACKET_SIZE, initial_payloads};
use rand::rngs::OsRng;

use super::crypto_stream::CryptoStream;
use super::packet::{
    HANDSHAKE, INITIAL, InitialKeys, ZERO_RTT, ack_frame, initial_overhead, opaque,
    opaque_overhead, parse_long,
};
use super::proof::{Proof, Ticks};
use super::shape::noise;
use super::veil::{MAX_HIDDEN, Short, Veil};
use super::{Cid, MAX_CID, MAX_INITIALS, Note, is_data, tls};
use crate::clock::Instant;

/// A packet sent this long after the last Initials repeats them, as a probe timeout would.
const RETRANSMIT: Duration = Duration::from_millis(150);
/// An opening without an answer gives way to a new one on a fresh source port after this time.
const START_OVER: Duration = Duration::from_secs(2);
/// Size of every datagram with an Initial packet.
const DATAGRAM: usize = INITIAL_PACKET_SIZE as usize;
/// Packets that wait for the server to answer a full handshake.
const MAX_WAITING: usize = 16;
/// Default initial RTT (microseconds) when a session ticket has no measured RTT sample.
#[cfg(test)]
const DEFAULT_INITIAL_RTT_US: u64 = 100_000;
/// Handshake packet body for an ACK-only packet: 1B PN + 5B ACK frame + 16B AEAD tag.
const HANDSHAKE_ACK_BODY: usize = 1 + 5 + 16;

/// Sites that a browser would hold a session ticket for: `(saved_at, initial_rtt_us)`.
static TICKETS: LazyLock<Mutex<HashMap<[u8; 32], (Instant, u64)>>> = LazyLock::new(Mutex::default);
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
            keys: InitialKeys::client(&dcid),
            dcid,
            hello,
            sent: 0,
        }
    }

    /// The datagrams with the ClientHello, laid out anew each time.
    pub(super) fn flight(&mut self) -> Vec<Vec<u8>> {
        let room = DATAGRAM - initial_overhead(self.dcid.len(), 0);
        let dcid = self.dcid;
        initial_payloads(&self.hello, room, &mut OsRng)
            .iter()
            .map(|frames| {
                let mut datagram = Vec::with_capacity(DATAGRAM);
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
        let target = DATAGRAM.max(overhead);
        frames.resize(target - overhead, 0);
        let mut datagram = Vec::with_capacity(target);
        self.seal(&mut datagram, server, &frames);
        datagram.extend_from_slice(tail);
        datagram
    }
}

struct Opening {
    initials: Initials,
    server_keys: InitialKeys,
    server_stream: CryptoStream,
    server_suite: Option<u16>,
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
    /// Initial RTT (microseconds) if this path opens with a session ticket and 0-RTT packets.
    resumed_rtt: OnceLock<Option<u64>>,
    /// The connection ID the server chose, unset while unknown.
    server: OnceLock<Cid>,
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
            resumed_rtt: OnceLock::new(),
            server: OnceLock::new(),
            opening: Mutex::default(),
        }
    }

    fn ticket(&self, server: IpAddr) -> [u8; 32] {
        let mut key = self.ticket_key.clone();
        key.update(server.to_string().as_bytes());
        *key.finalize().as_bytes()
    }

    fn resumed_rtt_us(&self, server: IpAddr) -> Option<u64> {
        if !self.zero_rtt {
            return None;
        }
        *self.resumed_rtt.get_or_init(|| {
            let tickets = TICKETS.lock().unwrap();
            tickets
                .get(&self.ticket(server))
                .filter(|(at, _)| at.elapsed() < TICKET_LIFETIME)
                .map(|(_, rtt_us)| *rtt_us)
        })
    }

    /// Like a browser, the first connection to a server is a full handshake, and later ones resume
    /// it if 0-RTT is on.
    pub(super) fn resumes(&self, server: IpAddr) -> bool {
        self.resumed_rtt_us(server).is_some()
    }

    #[cfg(test)]
    pub(super) fn keep_ticket(&self, server: IpAddr) {
        self.keep_ticket_with_rtt(server, DEFAULT_INITIAL_RTT_US);
    }

    pub(super) fn keep_ticket_with_rtt(&self, server: IpAddr, rtt_us: u64) {
        let mut tickets = TICKETS.lock().unwrap();
        if tickets.len() >= MAX_TICKETS {
            tickets.retain(|_, (at, _)| at.elapsed() < TICKET_LIFETIME);
            if tickets.len() >= MAX_TICKETS {
                tickets.clear();
            }
        }
        tickets.insert(self.ticket(server), (Instant::now(), rtt_us));
    }

    fn start(&self, server: IpAddr, packet: &[u8], now: Instant) -> Opening {
        let dcid = self.proof.mint(Ticks::now(), &mut OsRng);
        let server_keys = InitialKeys::server(&dcid);
        let mut hidden = Vec::new();
        let hello = if let Some(rtt_us) = self.resumed_rtt_us(server) {
            tls::client_hello(&mut OsRng, &self.sni, tls::Form::Resumed(rtt_us))
        } else {
            if packet.len() <= MAX_HIDDEN {
                hidden = packet.to_vec();
            }
            let sealed = self.veil.hide(&dcid, &hidden);
            tls::client_hello(&mut OsRng, &self.sni, tls::Form::Full(&sealed))
        };
        Opening {
            initials: Initials::new(dcid, hello),
            server_keys,
            server_stream: CryptoStream::default(),
            server_suite: None,
            started: now,
            last: None,
            hidden,
            waiting: VecDeque::new(),
        }
    }

    /// The connection ID for short headers, once the server has answered.
    #[inline]
    pub(super) fn dcid(&self) -> Option<Cid> {
        self.server.get().copied()
    }

    /// Conservative SCID length for MTU sizing before the server answers (`MAX_CID`), then exact.
    #[inline]
    pub(super) fn scid_len_for_mtu(&self) -> usize {
        self.server.get().map_or(MAX_CID, Cid::len)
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

    #[cfg(test)]
    pub(super) fn open_with(&self, server: IpAddr, packet: &[u8], now: Instant) -> Vec<Vec<u8>> {
        self.open_with_status(server, packet, now).0
    }

    /// The datagrams that carry `packet` before the server has answered, and whether a previous
    /// unanswered opening aged past [`START_OVER`] so the caller should switch to a new source port.
    pub(super) fn open_with_status(
        &self,
        server: IpAddr,
        packet: &[u8],
        now: Instant,
    ) -> (Vec<Vec<u8>>, bool) {
        let mut guard = self.opening.lock().unwrap();
        let mut framed = Vec::new();
        if self.frame(packet, &mut framed) {
            return (vec![framed], false);
        }
        let mut rotated = false;
        if guard.as_ref().is_none_or(|o| now >= o.started + START_OVER) {
            rotated = guard.is_some();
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
            let dcid = opening.initials.dcid;
            let mut early = Vec::new();
            opaque(
                &mut early,
                ZERO_RTT,
                &dcid,
                &[],
                &self.veil.seal(&dcid, packet),
            );
            out.push(early);
        } else if packet != opening.hidden && !opening.waiting.iter().any(|w| w == packet) {
            if opening.waiting.len() >= MAX_WAITING {
                opening.waiting.pop_front();
            }
            opening.waiting.push_back(packet.to_vec());
        }
        (out, rotated)
    }

    /// Find the ADTP packet in a datagram from the server. The first answer also yields the
    /// datagrams to send now: separate Initial ACK(s), Handshake ACK, Handshake Finished, and
    /// those with the packets that had to wait.
    pub(super) fn accept(
        &self,
        buf: &mut [u8],
        server: IpAddr,
    ) -> Option<(Option<Range<usize>>, Vec<Vec<u8>>)> {
        let mut at = 0;
        while buf.get(at).is_some_and(|b| b & 0x80 != 0) {
            let long = parse_long(&buf[at..])?;
            if long.ty == INITIAL
                && self.server.get().is_none()
                && let Some(opening) = self.opening.lock().unwrap().as_mut()
                && opening.server_suite.is_none()
                && let Some((_, payload)) = opening
                    .server_keys
                    .open(&buf[at..at + long.body.end], long.body.clone())
            {
                let _ = opening.server_stream.add(&payload);
                if let Some(msg) = opening.server_stream.message()
                    && let Some(sh) = tls::ServerHello::parse(msg)
                {
                    opening.server_suite = Some(sh.cipher_suite());
                }
            }
            at += long.body.end;
        }
        let (packet, replies) = match self.veil.open_short(&mut buf[at..], 0)? {
            Short::Data(packet) => (packet, Vec::new()),
            Short::Sealed(plain) => {
                let slice = &buf[at..][plain.clone()];
                let (note, rest) = Note::decode(slice)?;
                let note_len = slice.len() - rest.len();
                let len = rest.len().checked_sub(note.padding)?;
                let packet = plain.start + note_len..plain.start + note_len + len;
                let replies = self.answered(server, note, packet.is_empty());
                (packet, replies)
            }
        };
        let packet = at + packet.start..at + packet.end;
        Some(((!packet.is_empty()).then_some(packet), replies))
    }

    /// `note` describes the server's connection ID, Initial packet numbers, and chosen cipher suite.
    fn answered(&self, server: IpAddr, note: Note, empty: bool) -> Vec<Vec<u8>> {
        let Some(mut opening) = self.opening.lock().unwrap().take() else {
            return Vec::new();
        };
        if self.server.set(note.scid).is_err() {
            return Vec::new();
        }
        if self.zero_rtt {
            let rtt_us = Instant::now()
                .saturating_duration_since(opening.started)
                .as_micros()
                .clamp(1_000, 1_000_000) as u64;
            self.keep_ticket_with_rtt(server, rtt_us);
        }
        let suite = opening.server_suite.unwrap_or(note.cipher_suite);
        let mut out = Vec::new();
        if !note.packets.is_empty() {
            for last in note.packets.start..note.packets.end {
                let mut frames = Vec::new();
                ack_frame(&mut frames, note.packets.start..last + 1);
                out.push(opening.initials.reply(&note.scid, frames, &[]));
            }
            let mut hs_ack =
                Vec::with_capacity(opaque_overhead(note.scid.len(), 0) + HANDSHAKE_ACK_BODY);
            opaque(
                &mut hs_ack,
                HANDSHAKE,
                &note.scid,
                &[],
                &noise(&mut OsRng, HANDSHAKE_ACK_BODY),
            );
            out.push(hs_ack);

            let fin_body = handshake_finished_body_len(suite);
            let mut hs_fin = Vec::with_capacity(opaque_overhead(note.scid.len(), 0) + fin_body);
            opaque(
                &mut hs_fin,
                HANDSHAKE,
                &note.scid,
                &[],
                &noise(&mut OsRng, fin_body),
            );
            out.push(hs_fin);
        }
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

/// QUIC Handshake body length (1B PN + CRYPTO frame carrying TLS 1.3 `Finished` + 16B AEAD tag)
/// derived from the TLS 1.3 cipher suite (`0x1302` uses SHA-384, others SHA-256).
pub(super) const fn handshake_finished_body_len(cipher_suite: u16) -> usize {
    let hash_len = match cipher_suite {
        0x1302 => 48,
        _ => 32,
    };
    let finished_msg_len = 4 + hash_len;
    let crypto_len_varint = if finished_msg_len < 64 { 1 } else { 2 };
    let crypto_frame_len = 1 + 1 + crypto_len_varint + finished_msg_len;
    1 + crypto_frame_len + 16
}
