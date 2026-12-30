// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

//! High-level QUIC mimic handshake dialer, acceptor, and active-probe relay
//! matching `internal/mimic/{carrier,acceptor,probe}.go` and `PROTOCOL.md` §8.

use std::collections::{HashMap, VecDeque};
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{Result, ensure};
use parking_lot::Mutex;
use rand::RngCore;
use rand::rngs::OsRng;
use tokio::net::UdpSocket;

use aes::Aes128;

use crate::crypto::{Psk, ReplayCache, Session};
use crate::mimic::clienthello::{
    ECH_NONCE_LEN, ECH_PAYLOAD_LENS, EXT_PRE_SHARED_KEY, ParsedClientHello,
    SUITE_AES_256_GCM_SHA384, asked_name, build_quic_client_hello, build_server_hello_with_ticket,
    check_server_hello, choose_suite, chrome_transport_params, parse_client_hello,
    parse_server_hello,
};
use crate::mimic::quic::{
    AEAD_TAG_LEN, CryptoAssembler, QuicFrame, SHORT_CONN_ID_LEN, ShortHeader, ack_frame,
    append_ack_ranges, append_crypto_frame, assemble_client_initial_with_front, conn_id_for,
    derive_initial_secrets, draw_front, handshake_header_len, handshake_hp,
    initial_header_overhead, initial_packet, long_header_cids, open_handshake_packet, parse_frames,
    parse_handshake_header, parse_initial_header, read_varint, seal_handshake_packet,
};
use crate::pq::{self, HybridAccept, HybridInit, HybridInitiator, HybridReply, PathJoin};

/// Default Chrome QUIC Initial datagram size in bytes.
pub const DEFAULT_DATAGRAM_SIZE: usize = 1250;

const MAX_HELD_INITIALS: usize = 8;
const MAX_HELD_HANDSHAKE: usize = 16;
const MAX_HELLO_LEN: usize = 8 * 1024;
const MIN_REPLY_SEALED_LEN: usize = 8 + 4 + 16; // ts + sid + GCM tag

const HELLO_TAIL_LEN: usize = 64;
const ACCEPTOR_MAX_FLIGHTS: usize = 1024;
const ACCEPTOR_MAX_FLIGHTS_PER_IP: usize = 16;
const ACCEPTOR_MAX_PACKETS: usize = 8;
/// A client's datagrams are of 1250 bytes; longer ones than any path takes whole are
/// not kept.
const ACCEPTOR_MAX_DATAGRAM: usize = 1500;
const ACCEPTOR_REMEMBER: Duration = Duration::from_secs(10);
const ACCEPTOR_RESEND_GAP: Duration = Duration::from_millis(100);

fn canonical_source_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(IpAddr::V6(v6), IpAddr::V4),
        IpAddr::V4(v4) => IpAddr::V4(v4),
    }
}

fn hello_tail_mask(psk: &Psk, eph_c: &[u8; 32]) -> Result<[u8; HELLO_TAIL_LEN]> {
    use hkdf::Hkdf;
    use sha2::Sha256;
    let hk = Hkdf::<Sha256>::from_prk(psk.as_bytes())
        .map_err(|_| anyhow::anyhow!("mimic: invalid PRK for hello tail"))?;
    let mut info = Vec::with_capacity(19 + 32);
    info.extend_from_slice(b"tsubasa hello tail|");
    info.extend_from_slice(eph_c);
    let mut mask = [0u8; HELLO_TAIL_LEN];
    hk.expand(&info, &mut mask)
        .map_err(|_| anyhow::anyhow!("mimic: hello tail expand failed"))?;
    Ok(mask)
}

const AMPLIFICATION_FACTOR: u64 = 3;
const PROBE_IDLE: Duration = Duration::from_secs(30);
/// Flows of strangers that a server carries at once, to all sites together.
pub const PROBE_MAX_FLOWS: usize = 1024;
const PROBE_MAX_SHORT_FLOWS: usize = 128;
const PROBE_MAX_FLOWS_PER_IP: usize = 16;
const PROBE_MAX_SHORT_FLOWS_PER_IP: usize = 4;
const PROBE_MAX_INFLIGHT_DIALS: usize = 64;
const PROBE_MAX_HELD: usize = 64 * 1024;
/// Room for one datagram of the site's, which has come over a path of some 1500 bytes.
const PROBE_MAX_DATAGRAM: usize = 2048;
const PROBE_MAX_READ_ERRORS: usize = 16;
const MIN_VALIDATING_CID: usize = 8;
const PROBE_MAX_CIDS: usize = 4;

/// Shaping parameters for a QUIC mimic handshake flight.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Shape {
    /// Target size of every handshake datagram (minimum 1200 bytes; Chrome uses 1250).
    pub datagram: usize,
    /// Number of extra dummy Handshake datagrams appended after the server reply.
    pub filler: usize,
}

impl Default for Shape {
    fn default() -> Self {
        Self {
            datagram: DEFAULT_DATAGRAM_SIZE,
            filler: 0,
        }
    }
}

/// Errors returned by [`MimicAcceptor::on_datagram`].
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum MimicError {
    /// Non-mimic flight; carries every held datagram of the flight in arrival order
    /// so the caller can forward the full flight to [`ProbeRelay`].
    #[error("mimic: packet is not a tsubasa mimic handshake")]
    NotOurs(Vec<Vec<u8>>),
    #[error("mimic: ClientHello is incomplete")]
    Incomplete,
    #[error("mimic: handshake authentication failed")]
    AuthFailed,
    #[error("mimic: malformed mimic handshake")]
    Malformed,
}

fn push_bounded_unique(list: &mut Vec<Vec<u8>>, pkt: &[u8], bound: usize) {
    if list.iter().any(|existing| existing.as_slice() == pkt) {
        return;
    }
    if list.len() >= bound {
        list.remove(0);
    }
    list.push(pkt.to_vec());
}

/// Client-side state machine for a 1-RTT QUIC mimic hybrid handshake.
pub struct MimicDialer {
    psk: Psk,
    shape: Shape,
    dcid: [u8; SHORT_CONN_ID_LEN],
    hello: Vec<u8>,
    ch: ParsedClientHello,
    x25519: [u8; 32],
    hybrid: Option<HybridInitiator>,
    next_pn: u64,
    front: usize,
    server_scid: Option<Vec<u8>>,
    heard: Vec<u64>,
    suite: u16,
    hp: Option<Aes128>,
    inits: Vec<Vec<u8>>,
    hs: Vec<Vec<u8>>,
}

impl MimicDialer {
    /// Prepares a new mimic handshake targeting `look_name` with the given `shape`
    /// using distinct X25519 key shares (`one_key = false`).
    pub fn new(psk: &Psk, caps: u64, look_name: &str, shape: Shape) -> Result<Self> {
        Self::new_inner(psk, caps, look_name, shape, None, false)
    }

    /// Prepares a new mimic handshake, choosing `one_key = true` for <= 312.25 server compatibility.
    pub fn new_with_mode(
        psk: &Psk,
        caps: u64,
        look_name: &str,
        shape: Shape,
        one_key: bool,
    ) -> Result<Self> {
        Self::new_inner(psk, caps, look_name, shape, None, one_key)
    }

    /// Prepares a mimic `PathJoin` handshake (`fieldPath = 3`) for adding an extra `path`
    /// to an existing session `sid` without creating a new session.
    pub fn new_for_path(
        psk: &Psk,
        caps: u64,
        look_name: &str,
        shape: Shape,
        join: PathJoin,
    ) -> Result<Self> {
        Self::new_inner(psk, caps, look_name, shape, Some(join), false)
    }

    /// Prepares a mimic `PathJoin` handshake with explicit `one_key` compatibility selection.
    pub fn new_for_path_with_mode(
        psk: &Psk,
        caps: u64,
        look_name: &str,
        shape: Shape,
        join: PathJoin,
        one_key: bool,
    ) -> Result<Self> {
        Self::new_inner(psk, caps, look_name, shape, Some(join), one_key)
    }

    fn new_inner(
        psk: &Psk,
        caps: u64,
        look_name: &str,
        shape: Shape,
        path_join: Option<PathJoin>,
        one_key: bool,
    ) -> Result<Self> {
        ensure!(
            shape.datagram >= 1200,
            "mimic: datagram size {} below QUIC minimum of 1200",
            shape.datagram
        );
        let payload_len = ECH_PAYLOAD_LENS[(OsRng.next_u32() as usize) % ECH_PAYLOAD_LENS.len()];
        let (hybrid, init) = match path_join {
            Some(j) => HybridInitiator::new_for_path(psk, caps, payload_len - ECH_NONCE_LEN, j)?,
            None => HybridInitiator::new_with_len(psk, caps, payload_len - ECH_NONCE_LEN)?,
        };

        let mut dcid = [0u8; SHORT_CONN_ID_LEN];
        OsRng.fill_bytes(&mut dcid);

        let mut ech_payload = Vec::with_capacity(payload_len);
        ech_payload.extend_from_slice(&init.nonce);
        ech_payload.extend_from_slice(&init.sealed);

        let params = chrome_transport_params();
        let hello = build_quic_client_hello(
            look_name,
            &init.kem_key,
            &init.x25519,
            &ech_payload,
            &params,
            one_key,
            None,
        )?;
        let (ch, _) = parse_client_hello(&hello)?;

        Ok(Self {
            psk: psk.clone(),
            shape,
            dcid,
            hello,
            ch,
            x25519: init.x25519,
            hybrid: Some(hybrid),
            next_pn: 1,
            front: draw_front(),
            server_scid: None,
            heard: Vec::new(),
            suite: 0,
            hp: None,
            inits: Vec::new(),
            hs: Vec::new(),
        })
    }

    /// Builds the client's QUIC Initial flight carrying the ClientHello.
    ///
    /// May be called again to retransmit with incremented packet numbers.
    pub fn initial_datagrams(&mut self) -> Result<Vec<Vec<u8>>> {
        let secrets = derive_initial_secrets(&self.dcid)?;
        let flight = assemble_client_initial_with_front(
            &secrets.client,
            &self.dcid,
            &[],
            &[],
            &self.hello,
            self.shape.datagram,
            self.next_pn,
            self.front,
        )?;
        self.next_pn += flight.len() as u64;
        Ok(flight)
    }

    /// Builds the client's post-handshake completion flight (`Initial ACK`, `Handshake ACK`,
    /// `Handshake Finished`) matching Chrome 159 packet sizes (`PROTOCOL.md` §8.2, `SecondFlight`).
    pub fn second_flight(&mut self) -> Result<Vec<Vec<u8>>> {
        let Some(ref hp) = self.hp else {
            return Ok(Vec::new());
        };
        let server_scid = self.server_scid.as_deref().unwrap_or(&[]);
        let secrets = derive_initial_secrets(&self.dcid)?;
        let make_hs = |pn: u32, frame_bytes: usize| -> Result<Vec<u8>> {
            let mut body = vec![0u8; frame_bytes + 16 - 3];
            OsRng.fill_bytes(&mut body);
            let hdr_len = handshake_header_len(server_scid, &[]);
            seal_handshake_packet(hp, server_scid, &[], pn, &body, hdr_len + body.len())
        };
        const ACK_BYTES: usize = 5;
        let mut finished_bytes = 3 + 4 + 32;
        if self.suite == SUITE_AES_256_GCM_SHA384 {
            finished_bytes += 16;
        }
        let ack = ack_frame(&self.heard);
        let first = initial_packet(
            &secrets.client,
            server_scid,
            &[],
            self.next_pn,
            &ack,
            self.shape.datagram,
        )?;
        let second = make_hs(0, ACK_BYTES)?;
        let fin = make_hs(1, finished_bytes)?;
        self.next_pn += 1;
        Ok(vec![first, second, fin])
    }

    /// Feeds one received UDP datagram from the server for a `PathJoin` handshake.
    /// Returns `Ok(true)` once the authenticated reply matches the target session.
    pub fn on_datagram_path(&mut self, pkt: &[u8]) -> Result<bool> {
        if let Some(reply) = self.take_matched_reply(pkt) {
            let hybrid = self.hybrid.take().expect("checked non-none at entry");
            hybrid.finish_path(&reply)?;
            return Ok(true);
        }
        Ok(false)
    }

    /// Feeds one received UDP datagram from the server (in any order, duplicates allowed).
    ///
    /// Returns `Ok(Some((session, short_header)))` once both the ServerHello Initial
    /// and the authenticated Handshake reply have been received.
    pub fn on_datagram(&mut self, pkt: &[u8]) -> Result<Option<(Session, ShortHeader)>> {
        if let Some(reply) = self.take_matched_reply(pkt) {
            let hybrid = self.hybrid.take().expect("checked non-none at entry");
            let session = hybrid.finish(&reply)?;
            let short_header = ShortHeader::new(&self.psk, true);
            return Ok(Some((session, short_header)));
        }
        Ok(None)
    }

    fn take_matched_reply(&mut self, pkt: &[u8]) -> Option<HybridReply> {
        self.hybrid.as_ref()?;
        let mut added = false;
        let mut rem = pkt;
        while !rem.is_empty() {
            let end = match rem[0] & 0xf0 {
                0xc0 => match parse_initial_header(rem) {
                    Ok(h) => {
                        push_bounded_unique(&mut self.inits, &rem[..h.end], MAX_HELD_INITIALS);
                        h.end
                    }
                    Err(_) => 0,
                },
                0xe0 => match parse_handshake_header(rem) {
                    Ok((_, _, _, e)) => {
                        push_bounded_unique(&mut self.hs, &rem[..e], MAX_HELD_HANDSHAKE);
                        e
                    }
                    Err(_) => 0,
                },
                _ => 0,
            };
            if end == 0 {
                break;
            }
            added = true;
            rem = &rem[end..];
        }
        if !added || self.inits.is_empty() || self.hs.is_empty() {
            return None;
        }

        let secrets = derive_initial_secrets(&self.dcid).ok()?;
        let mut kept_inits = Vec::with_capacity(self.inits.len());
        let mut matched: Option<HybridReply> = None;

        for init_pkt in &self.inits {
            let Ok(h) = parse_initial_header(init_pkt) else {
                continue;
            };
            let Ok((_, pn, payload)) = secrets.server.open(init_pkt, h.pn_offset, -1) else {
                continue;
            };
            if self.heard.len() < MAX_HELD_INITIALS && !self.heard.contains(&pn) {
                self.heard.push(pn);
            }
            let Ok(frames) = parse_frames(&payload) else {
                continue;
            };
            let mut cs = CryptoAssembler::new();
            for f in frames {
                if let QuicFrame::Crypto { offset, data } = f {
                    cs.add(offset, data);
                }
            }
            let stream = cs.contiguous();
            if stream.len() < 4 || stream[0] != 2 {
                continue;
            }
            let declared_len =
                4 + ((stream[1] as usize) << 16 | (stream[2] as usize) << 8 | (stream[3] as usize));
            let missing = declared_len as isize - stream.len() as isize;
            if missing < 0 || missing > HELLO_TAIL_LEN as isize {
                continue;
            }
            let missing = missing as usize;
            let Ok(mask) = hello_tail_mask(&self.psk, &self.x25519) else {
                continue;
            };
            let mut found = None;
            for hs_pkt in &self.hs {
                if hs_pkt.len() < HELLO_TAIL_LEN {
                    continue;
                }
                // Recover any trailing bytes of a split ServerHello from the masked tail.
                let mut hello = stream.clone();
                if missing > 0 {
                    let tail_start = hs_pkt.len() - HELLO_TAIL_LEN;
                    for i in (HELLO_TAIL_LEN - missing)..HELLO_TAIL_LEN {
                        hello.push(hs_pkt[tail_start + i] ^ mask[i]);
                    }
                }
                let Ok((sh, consumed)) = parse_server_hello(&hello) else {
                    continue;
                };
                if consumed != hello.len() || check_server_hello(&self.ch, &sh).is_err() {
                    continue;
                }
                let Some((kem_cipher, eph_s)) = sh.hybrid_share() else {
                    continue;
                };
                let Ok(hp) = handshake_hp(&self.psk, &self.x25519, &eph_s) else {
                    continue;
                };
                let Ok((pn, body)) = open_handshake_packet(&hp, hs_pkt) else {
                    continue;
                };
                if pn != 0 || body.len() < ECH_NONCE_LEN + MIN_REPLY_SEALED_LEN + HELLO_TAIL_LEN {
                    continue;
                }
                let sealed_end = body.len() - HELLO_TAIL_LEN;
                let mut nonce = [0u8; ECH_NONCE_LEN];
                nonce.copy_from_slice(&body[..ECH_NONCE_LEN]);
                let candidate = HybridReply {
                    x25519: eph_s,
                    kem_cipher: kem_cipher.clone(),
                    nonce,
                    sealed: body[ECH_NONCE_LEN..sealed_end].to_vec(),
                };
                if self
                    .hybrid
                    .as_ref()
                    .is_some_and(|hi| hi.can_open(&candidate))
                {
                    self.server_scid = Some(h.scid.to_vec());
                    self.suite = sh.suite;
                    self.hp = Some(hp);
                    found = Some(candidate);
                    break;
                }
            }
            if let Some(reply) = found {
                matched = Some(reply);
                break;
            }
            kept_inits.push(init_pkt.clone());
        }
        self.inits = kept_inits;
        matched
    }
}

/// Completed server-side handshake returned inside [`MimicOutcome::Session`].
pub struct AcceptOutcome {
    pub user_idx: usize,
    pub session: Session,
    pub short_header: ShortHeader,
    pub reply_datagrams: Vec<Vec<u8>>,
    pub dcid: Vec<u8>,
    pub sni: String,
}

/// Outcome of feeding a datagram to [`MimicAcceptor::on_datagram`].
pub enum MimicOutcome {
    Session(Box<AcceptOutcome>),
    PathJoin {
        user_idx: usize,
        join: PathJoin,
        reply_datagrams: Vec<Vec<u8>>,
    },
    /// Cached answer resent after [`ACCEPTOR_RESEND_GAP`] within the 3× budget.
    Resend(Vec<Vec<u8>>),
}

#[derive(Clone, Hash, PartialEq, Eq)]
struct FlightKey {
    peer: SocketAddr,
    dcid: [u8; 20],
    dcid_len: u8,
}

impl FlightKey {
    fn new(peer: SocketAddr, dcid: &[u8]) -> Self {
        let mut buf = [0u8; 20];
        let len = dcid.len().min(20);
        buf[..len].copy_from_slice(&dcid[..len]);
        Self {
            peer,
            dcid: buf,
            dcid_len: len as u8,
        }
    }
}

struct FlightState {
    born: Instant,
    assembler: CryptoAssembler,
    held: Vec<Vec<u8>>,
    answer: Option<Vec<Vec<u8>>>,
    sent_at: Option<Instant>,
    pns: Vec<u64>,
    packets_seen: usize,
    received_bytes: u64,
    sent_bytes: u64,
    not_ours: bool,
}

impl FlightState {
    fn within_budget(&mut self) -> Vec<Vec<u8>> {
        let Some(ref answer) = self.answer else {
            return Vec::new();
        };
        let budget = AMPLIFICATION_FACTOR * self.received_bytes;
        let mut out = Vec::with_capacity(answer.len());
        for d in answer {
            if self.sent_bytes + d.len() as u64 > budget {
                break;
            }
            self.sent_bytes += d.len() as u64;
            out.push(d.clone());
        }
        out
    }
}

struct AcceptorState {
    flights: HashMap<FlightKey, FlightState>,
    issued: HashMap<[u8; SHORT_CONN_ID_LEN], Instant>,
}

impl AcceptorState {
    fn sweep(&mut self, now: Instant) {
        self.flights
            .retain(|_, f| now.duration_since(f.born) <= ACCEPTOR_REMEMBER);
        self.issued
            .retain(|_, at| now.duration_since(*at) <= ACCEPTOR_REMEMBER);
    }

    fn ensure_room_for_source(&mut self, source_ip: IpAddr, now: Instant) -> bool {
        let mut source_count = self
            .flights
            .keys()
            .filter(|k| canonical_source_ip(k.peer.ip()) == source_ip)
            .count();
        if source_count >= ACCEPTOR_MAX_FLIGHTS_PER_IP {
            self.sweep(now);
            source_count = self
                .flights
                .keys()
                .filter(|k| canonical_source_ip(k.peer.ip()) == source_ip)
                .count();
            if source_count >= ACCEPTOR_MAX_FLIGHTS_PER_IP {
                let oldest_for_source = self
                    .flights
                    .iter()
                    .filter(|(k, f)| {
                        canonical_source_ip(k.peer.ip()) == source_ip && f.answer.is_none()
                    })
                    .min_by_key(|(_, f)| f.born)
                    .map(|(k, _)| k.clone());
                let Some(evict_key) = oldest_for_source else {
                    return false;
                };
                self.flights.remove(&evict_key);
            }
        }
        self.ensure_room(now)
    }

    fn ensure_room(&mut self, now: Instant) -> bool {
        if self.flights.len() < ACCEPTOR_MAX_FLIGHTS {
            return true;
        }
        self.sweep(now);
        if self.flights.len() < ACCEPTOR_MAX_FLIGHTS {
            return true;
        }
        let oldest = self
            .flights
            .iter()
            .filter(|(_, f)| f.answer.is_none())
            .min_by_key(|(_, f)| f.born)
            .map(|(k, _)| k.clone());
        if let Some(key) = oldest {
            self.flights.remove(&key);
            true
        } else {
            false
        }
    }
}

/// Server-side reassembler and validator for QUIC mimic hybrid handshakes.
pub struct MimicAcceptor {
    psks: Vec<Psk>,
    server_caps: u64,
    shape: Shape,
    cache: ReplayCache,
    state: Mutex<AcceptorState>,
}

impl MimicAcceptor {
    /// Creates an acceptor accepting handshakes authenticated by any PSK in `psks`.
    pub fn new(psks: Vec<Psk>, server_caps: u64, shape: Shape) -> Self {
        Self {
            psks,
            server_caps,
            shape,
            cache: ReplayCache::new(),
            state: Mutex::new(AcceptorState {
                flights: HashMap::new(),
                issued: HashMap::new(),
            }),
        }
    }

    /// Processes a single incoming UDP datagram from `peer`.
    ///
    /// - Returns `Ok(None)` while more Initial packets are needed, or for duplicates of
    ///   an already-answered handshake.
    /// - Returns `Ok(Some(outcome))` once a valid hybrid init authenticates.
    /// - Returns `Err(MimicError::NotOurs)` for any non-mimic packet so the caller can
    ///   hand it to [`ProbeRelay`].
    pub fn on_datagram(
        &self,
        peer: SocketAddr,
        pkt: &[u8],
    ) -> std::result::Result<Option<MimicOutcome>, MimicError> {
        let now = Instant::now();

        // Silently swallow client follow-up long-header packets addressed to an issued SCID.
        if let Some((dcid, _)) = long_header_cids(pkt)
            && dcid.len() == SHORT_CONN_ID_LEN
        {
            let mut cid = [0u8; SHORT_CONN_ID_LEN];
            cid.copy_from_slice(dcid);
            let st = self.state.lock();
            if st
                .issued
                .get(&cid)
                .is_some_and(|at| now.duration_since(*at) <= ACCEPTOR_REMEMBER)
            {
                return Ok(None);
            }
        }

        // Parse and open every coalesced Initial packet inside `pkt` (matches Go `openInitial`).
        let first_hdr =
            parse_initial_header(pkt).map_err(|_| MimicError::NotOurs(vec![pkt.to_vec()]))?;
        let secrets = derive_initial_secrets(first_hdr.dcid)
            .map_err(|_| MimicError::NotOurs(vec![pkt.to_vec()]))?;

        type ParsedInitial = (u64, Vec<(u64, Vec<u8>)>);
        let mut parsed_initials: Vec<ParsedInitial> = Vec::new();
        let mut off = 0usize;
        while off < pkt.len() {
            let Ok(h) = parse_initial_header(&pkt[off..]) else {
                break;
            };
            if h.dcid != first_hdr.dcid {
                break;
            }
            let Ok((_, pn, payload)) = secrets.client.open(&pkt[off..off + h.end], h.pn_offset, -1)
            else {
                return Err(MimicError::NotOurs(vec![pkt.to_vec()]));
            };
            let Ok(frames) = parse_frames(&payload) else {
                return Err(MimicError::NotOurs(vec![pkt.to_vec()]));
            };
            let crypto_chunks: Vec<(u64, Vec<u8>)> = frames
                .into_iter()
                .filter_map(|f| match f {
                    QuicFrame::Crypto { offset, data } => Some((offset, data.to_vec())),
                    _ => None,
                })
                .collect();
            parsed_initials.push((pn, crypto_chunks));
            off += h.end;
        }
        if parsed_initials.is_empty() {
            return Err(MimicError::NotOurs(vec![pkt.to_vec()]));
        }
        let hdr = first_hdr;

        let source_ip = canonical_source_ip(peer.ip());
        let key = FlightKey::new(peer, hdr.dcid);
        let (stream, pns) = {
            let mut st = self.state.lock();
            if st
                .flights
                .get(&key)
                .is_some_and(|f| now.duration_since(f.born) > ACCEPTOR_REMEMBER)
            {
                st.flights.remove(&key);
            }
            if !st.flights.contains_key(&key) {
                if !st.ensure_room_for_source(source_ip, now) {
                    return Ok(None);
                }
                st.flights.insert(
                    key.clone(),
                    FlightState {
                        born: now,
                        assembler: CryptoAssembler::new(),
                        held: Vec::new(),
                        answer: None,
                        sent_at: None,
                        pns: Vec::new(),
                        packets_seen: 0,
                        received_bytes: 0,
                        sent_bytes: 0,
                        not_ours: false,
                    },
                );
            }
            let f = st.flights.get_mut(&key).expect("flight inserted above");
            f.received_bytes += pkt.len() as u64;
            if f.not_ours {
                return Err(MimicError::NotOurs(vec![pkt.to_vec()]));
            }
            if f.answer.is_some() {
                if f.sent_at
                    .is_some_and(|at| now.duration_since(at) >= ACCEPTOR_RESEND_GAP)
                {
                    let out = f.within_budget();
                    if !out.is_empty() {
                        f.sent_at = Some(now);
                        return Ok(Some(MimicOutcome::Resend(out)));
                    }
                }
                return Ok(None);
            }
            f.packets_seen += 1;
            f.held.push(pkt.to_vec());
            if f.packets_seen > ACCEPTOR_MAX_PACKETS || pkt.len() > ACCEPTOR_MAX_DATAGRAM {
                f.not_ours = true;
                let held = std::mem::take(&mut f.held);
                return Err(MimicError::NotOurs(held));
            }
            for (pn, crypto_chunks) in parsed_initials {
                if !f.pns.contains(&pn) {
                    f.pns.push(pn);
                }
                for (offset, data) in crypto_chunks {
                    if !f.assembler.add(offset, &data) {
                        f.not_ours = true;
                        let held = std::mem::take(&mut f.held);
                        return Err(MimicError::NotOurs(held));
                    }
                }
            }
            (f.assembler.contiguous(), f.pns.clone())
        };

        let mark_not_ours = || -> Vec<Vec<u8>> {
            let mut st = self.state.lock();
            if let Some(f) = st.flights.get_mut(&key) {
                f.not_ours = true;
                std::mem::take(&mut f.held)
            } else {
                vec![pkt.to_vec()]
            }
        };

        if stream.is_empty() {
            return Ok(None);
        }
        if stream[0] != 0x01 {
            return Err(MimicError::NotOurs(mark_not_ours()));
        }
        if stream.len() < 4 {
            return Ok(None);
        }
        let need = 4
            + ((usize::from(stream[1]) << 16)
                | (usize::from(stream[2]) << 8)
                | usize::from(stream[3]));
        if need > MAX_HELLO_LEN || stream.len() > need {
            return Err(MimicError::NotOurs(mark_not_ours()));
        }
        if stream.len() < need {
            return Ok(None);
        }

        let (ch, _) = parse_client_hello(&stream[..need])
            .map_err(|_| MimicError::NotOurs(mark_not_ours()))?;
        let Some(suite) = choose_suite(&ch.cipher_suites) else {
            return Err(MimicError::NotOurs(mark_not_ours()));
        };
        let Some((x25519, kem_key, ech_payload, sni)) = ch.extract_mimic_fields() else {
            return Err(MimicError::NotOurs(mark_not_ours()));
        };
        let ticket = ch.extension(EXT_PRE_SHARED_KEY).is_some();
        let mut init_nonce = [0u8; ECH_NONCE_LEN];
        init_nonce.copy_from_slice(&ech_payload[..ECH_NONCE_LEN]);
        let init = HybridInit {
            x25519,
            kem_key,
            nonce: init_nonce,
            sealed: ech_payload[ECH_NONCE_LEN..].to_vec(),
        };

        let server_scid_placeholder = [0u8; SHORT_CONN_ID_LEN];
        let hs_hdr_len = handshake_header_len(hdr.scid, &server_scid_placeholder);
        let reply_body_len = self
            .shape
            .datagram
            .saturating_sub(hs_hdr_len)
            .saturating_sub(HELLO_TAIL_LEN);
        if self.shape.datagram < 1200 || reply_body_len < ECH_NONCE_LEN + MIN_REPLY_SEALED_LEN {
            mark_not_ours();
            return Err(MimicError::Malformed);
        }
        let reply_sealed_len = reply_body_len - ECH_NONCE_LEN;

        let accepted = match pq::accept_hybrid_init_multi_or_path(
            &self.cache,
            &self.psks,
            &init,
            self.server_caps,
            reply_sealed_len,
        ) {
            Ok(acc) => acc,
            Err((_, Some((user_idx, refusal)))) => {
                // Version mismatch refusal (sid = 0): still reply with a well-formed Initial+Handshake.
                let server_psk = &self.psks[user_idx];
                let server_scid = [0u8; SHORT_CONN_ID_LEN];
                let sh = build_server_hello_with_ticket(
                    &ch.session_id,
                    suite,
                    &refusal.kem_cipher,
                    &refusal.x25519,
                    ticket,
                )
                .map_err(|_| MimicError::Malformed)?;
                let mut init_frames = Vec::with_capacity(sh.len() + 16);
                append_ack_ranges(&mut init_frames, &pns);
                append_crypto_frame(&mut init_frames, 0, &sh, 0, 0);
                let init_overhead = initial_header_overhead(hdr.scid, &server_scid);
                let init_size = self
                    .shape
                    .datagram
                    .max(init_overhead + init_frames.len().max(4) + AEAD_TAG_LEN);
                let init_pkt = initial_packet(
                    &secrets.server,
                    hdr.scid,
                    &server_scid,
                    0,
                    &init_frames,
                    init_size,
                )
                .map_err(|_| MimicError::Malformed)?;
                let hp = handshake_hp(server_psk, &init.x25519, &refusal.x25519)
                    .map_err(|_| MimicError::Malformed)?;
                let mask =
                    hello_tail_mask(server_psk, &init.x25519).map_err(|_| MimicError::Malformed)?;
                let mut reply_body =
                    Vec::with_capacity(ECH_NONCE_LEN + refusal.sealed.len() + HELLO_TAIL_LEN);
                reply_body.extend_from_slice(&refusal.nonce);
                reply_body.extend_from_slice(&refusal.sealed);
                if sh.len() < HELLO_TAIL_LEN {
                    return Err(MimicError::Malformed);
                }
                for (i, &b) in sh[sh.len() - HELLO_TAIL_LEN..].iter().enumerate() {
                    reply_body.push(b ^ mask[i]);
                }
                let hs_pkt = seal_handshake_packet(
                    &hp,
                    hdr.scid,
                    &server_scid,
                    0,
                    &reply_body,
                    self.shape.datagram,
                )
                .map_err(|_| MimicError::Malformed)?;
                let out = {
                    let mut st = self.state.lock();
                    if let Some(f) = st.flights.get_mut(&key) {
                        f.held.clear();
                        f.answer = Some(vec![init_pkt, hs_pkt]);
                        f.sent_at = Some(now);
                        f.within_budget()
                    } else {
                        Vec::new()
                    }
                };
                return Ok(Some(MimicOutcome::Resend(out)));
            }
            Err(_) => {
                return Err(MimicError::NotOurs(mark_not_ours()));
            }
        };

        let (user_idx, reply, maybe_session, maybe_join) = match accepted {
            HybridAccept::Session {
                user_idx,
                reply,
                session,
            } => (user_idx, reply, Some(*session), None),
            HybridAccept::PathJoin {
                user_idx,
                reply,
                join,
            } => (user_idx, reply, None, Some(join)),
        };

        let server_psk = &self.psks[user_idx];
        let (sid_for_cid, path_for_cid) = match (&maybe_session, &maybe_join) {
            (Some(s), _) => (s.id(), 0u8),
            (_, Some(j)) => (j.sid, j.path),
            _ => unreachable!(),
        };
        let server_scid = conn_id_for(server_psk, sid_for_cid, path_for_cid);

        let sh = build_server_hello_with_ticket(
            &ch.session_id,
            suite,
            &reply.kem_cipher,
            &reply.x25519,
            ticket,
        )
        .map_err(|_| MimicError::Malformed)?;
        let mut init_frames = Vec::with_capacity(sh.len() + 16);
        append_ack_ranges(&mut init_frames, &pns);
        append_crypto_frame(&mut init_frames, 0, &sh, 0, 0);

        let init_overhead = initial_header_overhead(hdr.scid, &server_scid);
        let min_init_size = init_overhead + init_frames.len().max(4) + AEAD_TAG_LEN;
        let init_size = self.shape.datagram.max(min_init_size);
        let init_pkt = initial_packet(
            &secrets.server,
            hdr.scid,
            &server_scid,
            0,
            &init_frames,
            init_size,
        )
        .map_err(|_| MimicError::Malformed)?;

        let hp = handshake_hp(server_psk, &init.x25519, &reply.x25519)
            .map_err(|_| MimicError::Malformed)?;
        let mask = hello_tail_mask(server_psk, &init.x25519).map_err(|_| MimicError::Malformed)?;
        let mut reply_body =
            Vec::with_capacity(ECH_NONCE_LEN + reply.sealed.len() + HELLO_TAIL_LEN);
        reply_body.extend_from_slice(&reply.nonce);
        reply_body.extend_from_slice(&reply.sealed);
        if sh.len() < HELLO_TAIL_LEN {
            return Err(MimicError::Malformed);
        }
        let sh_tail = &sh[sh.len() - HELLO_TAIL_LEN..];
        for (i, &b) in sh_tail.iter().enumerate() {
            reply_body.push(b ^ mask[i]);
        }
        let hs_pkt = seal_handshake_packet(
            &hp,
            hdr.scid,
            &server_scid,
            0,
            &reply_body,
            self.shape.datagram,
        )
        .map_err(|_| MimicError::Malformed)?;

        let mut planned = Vec::with_capacity(2 + self.shape.filler);
        planned.push(init_pkt);
        planned.push(hs_pkt);
        for i in 0..self.shape.filler {
            let mut filler_body = vec![0u8; reply_body_len];
            OsRng.fill_bytes(&mut filler_body);
            let filler_pkt = seal_handshake_packet(
                &hp,
                hdr.scid,
                &server_scid,
                (i + 1) as u32,
                &filler_body,
                self.shape.datagram,
            )
            .map_err(|_| MimicError::Malformed)?;
            planned.push(filler_pkt);
        }

        let reply_datagrams = {
            let mut st = self.state.lock();
            let out = if let Some(f) = st.flights.get_mut(&key) {
                f.held.clear();
                f.answer = Some(planned);
                f.sent_at = Some(now);
                f.within_budget()
            } else {
                planned
            };
            st.issued.insert(server_scid, now);
            out
        };

        if let Some(session) = maybe_session {
            Ok(Some(MimicOutcome::Session(Box::new(AcceptOutcome {
                user_idx,
                session,
                short_header: ShortHeader::new(server_psk, false),
                reply_datagrams,
                dcid: hdr.dcid.to_vec(),
                sni,
            }))))
        } else {
            Ok(Some(MimicOutcome::PathJoin {
                user_idx,
                join: maybe_join.unwrap(),
                reply_datagrams,
            }))
        }
    }
}

struct ProbeFlowState {
    received: u64,
    sent: u64,
    held: VecDeque<Vec<u8>>,
    held_bytes: usize,
    last: Instant,
    validated: bool,
    /// The site has gone past the limit of a server that does not know the address.
    over: bool,
    short_only: bool,
    site_cids: Vec<Vec<u8>>,
    own_cids: Vec<Vec<u8>>,
    too_many_cids: bool,
}

impl ProbeFlowState {
    fn new(now: Instant, short_only: bool) -> Self {
        Self {
            received: 0,
            sent: 0,
            held: VecDeque::new(),
            held_bytes: 0,
            last: now,
            validated: false,
            over: false,
            short_only,
            site_cids: Vec::new(),
            own_cids: Vec::new(),
            too_many_cids: false,
        }
    }

    fn room(&self) -> u64 {
        (AMPLIFICATION_FACTOR * self.received).saturating_sub(self.sent)
    }

    fn can_send(&mut self, n: usize) -> bool {
        if self.validated {
            self.sent += n as u64;
            return true;
        }
        self.over |= self.sent + self.held_bytes as u64 >= AMPLIFICATION_FACTOR * self.received;
        if (n as u64) <= self.room() {
            self.sent += n as u64;
            true
        } else {
            false
        }
    }

    fn on_prober_packet(&mut self, b: &[u8]) -> bool {
        if b.is_empty() {
            return false;
        }
        // The relay cannot tell a real Handshake packet from another. The site can, and
        // keeps to the limit until it has one: if it has kept to it so far, its word is
        // enough. Its connection IDs are no help where they are short.
        if self.sent > 0 && !self.over && has_handshake(b) {
            return true;
        }
        if (b[0] & 0x80) == 0 {
            return self
                .site_cids
                .iter()
                .any(|c| b.len() > c.len() && &b[1..1 + c.len()] == c.as_slice());
        }
        self.short_only = false;
        let Some((dcid, _)) = long_header_cids(b) else {
            return false;
        };
        if self.site_cids.iter().any(|c| c.as_slice() == dcid) {
            return true;
        }
        if !self.own_cids.iter().any(|c| c.as_slice() == dcid) {
            if self.own_cids.len() >= PROBE_MAX_CIDS {
                self.too_many_cids = true;
                return false;
            }
            self.own_cids.push(dcid.to_vec());
        }
        false
    }

    fn on_site_packet(&mut self, b: &[u8]) {
        if self.too_many_cids {
            return;
        }
        let Some((_, scid)) = long_header_cids(b) else {
            return;
        };
        if scid.len() < MIN_VALIDATING_CID {
            return;
        }
        if self.own_cids.iter().any(|c| c.as_slice() == scid)
            || self.site_cids.iter().any(|c| c.as_slice() == scid)
            || self.site_cids.len() >= PROBE_MAX_CIDS
        {
            return;
        }
        self.site_cids.push(scid.to_vec());
    }

    fn drain_allowed(&mut self) -> Vec<Vec<u8>> {
        let mut out = Vec::new();
        while let Some(front) = self.held.front() {
            if !self.validated && (front.len() as u64) > self.room() {
                break;
            }
            let pkt = self.held.pop_front().expect("checked front");
            self.held_bytes -= pkt.len();
            self.sent += pkt.len() as u64;
            out.push(pkt);
        }
        out
    }

    fn record_incoming(&mut self, pkt: &[u8], now: Instant) -> Vec<Vec<u8>> {
        self.received += pkt.len() as u64;
        self.last = now;
        if !self.validated && self.on_prober_packet(pkt) {
            self.validated = true;
            self.short_only = false;
            self.site_cids.clear();
            self.own_cids.clear();
        }
        self.drain_allowed()
    }
}

struct ProbeFlow {
    _slot: tokio::sync::OwnedSemaphorePermit,
    upstream: Arc<UdpSocket>,
    state: Mutex<ProbeFlowState>,
    task: Mutex<Option<tokio::task::AbortHandle>>,
}

impl Drop for ProbeFlow {
    fn drop(&mut self) {
        if let Some(task) = self.task.lock().take() {
            task.abort();
        }
    }
}

/// Reports whether a Handshake packet is among those of a datagram.
fn has_handshake(mut b: &[u8]) -> bool {
    loop {
        let Some((dcid, scid)) = long_header_cids(b) else {
            return false;
        };
        let kind = match u32::from_be_bytes([b[1], b[2], b[3], b[4]]) {
            1 => (b[0] >> 4) & 3,
            // Version 2 has the types one further on (RFC 9369).
            0x6b33_43cf => ((b[0] >> 4) + 3) & 3,
            _ => return false,
        };
        b = &b[7 + dcid.len() + scid.len()..];
        // An Initial has a token before the length; a Retry has no length.
        let fields = match kind {
            2 => return true,
            3 => return false,
            0 => 2,
            _ => 1,
        };
        for _ in 0..fields {
            let Some((n, w)) = read_varint(b) else {
                return false;
            };
            let Some(rest) = usize::try_from(n).ok().and_then(|n| b[w..].get(n..)) else {
                return false;
            };
            b = rest;
        }
    }
}

/// Forwards non-mimic UDP datagrams to a real HTTP/3 `look_site` with a strict
/// 3× RFC 9000 §8.1 anti-amplification budget per unvalidated client address.
pub struct ProbeRelay {
    look_site: SocketAddr,
    flows: Arc<Mutex<HashMap<SocketAddr, Arc<ProbeFlow>>>>,
    dial_permits: Arc<tokio::sync::Semaphore>,
    slots: Arc<tokio::sync::Semaphore>,
}

/// Extracts the TLS ClientHello SNI from one or more unauthenticated QUIC Initial datagrams,
/// returning an empty string when `packets` do not contain a parseable ClientHello SNI.
pub fn peek_initial_sni(packets: &[Vec<u8>]) -> String {
    let Some(first) = packets.first() else {
        return String::new();
    };
    let Ok(first_hdr) = parse_initial_header(first) else {
        return String::new();
    };
    let Ok(secrets) = derive_initial_secrets(first_hdr.dcid) else {
        return String::new();
    };
    let mut assembler = CryptoAssembler::new();
    for pkt in packets {
        let mut off = 0usize;
        while off < pkt.len() {
            let Ok(h) = parse_initial_header(&pkt[off..]) else {
                break;
            };
            if h.dcid != first_hdr.dcid {
                break;
            }
            let Ok((_, _, payload)) = secrets.client.open(&pkt[off..off + h.end], h.pn_offset, -1)
            else {
                break;
            };
            if let Ok(frames) = parse_frames(&payload) {
                for frame in frames {
                    if let QuicFrame::Crypto { offset, data } = frame {
                        let _ = assembler.add(offset, data);
                    }
                }
            }
            off += h.end;
        }
    }
    let stream = assembler.contiguous();
    if stream.len() > 4 && stream[0] == 0x01 {
        asked_name(&stream)
    } else {
        String::new()
    }
}

impl ProbeRelay {
    /// Creates a relay forwarding unknown QUIC traffic to `look_site`.
    pub fn new(look_site: SocketAddr) -> Self {
        let slots = Arc::new(tokio::sync::Semaphore::new(PROBE_MAX_FLOWS));
        Self::with_slots(look_site, slots)
    }

    /// Like [`ProbeRelay::new`], taking a permit of `slots` for each flow, which the
    /// relays of a server to several sites share.
    pub fn with_slots(look_site: SocketAddr, slots: Arc<tokio::sync::Semaphore>) -> Self {
        Self {
            look_site,
            slots,
            flows: Arc::new(Mutex::new(HashMap::new())),
            dial_permits: Arc::new(tokio::sync::Semaphore::new(PROBE_MAX_INFLIGHT_DIALS)),
        }
    }

    /// Aborts all active upstream probe relay tasks and releases their sockets.
    pub fn shutdown(&self) {
        self.flows.lock().clear();
    }

    /// Reports whether `client_addr` currently has a non-expired active probe flow.
    pub fn has_flow(&self, client_addr: SocketAddr) -> bool {
        let now = Instant::now();
        let mut map = self.flows.lock();
        map.retain(|_, f| now.duration_since(f.state.lock().last) <= PROBE_IDLE);
        map.contains_key(&client_addr)
    }

    /// Number of currently tracked probe flows (after sweeping expired ones).
    pub fn flow_count(&self) -> usize {
        let now = Instant::now();
        let mut map = self.flows.lock();
        map.retain(|_, f| now.duration_since(f.state.lock().last) <= PROBE_IDLE);
        map.len()
    }

    /// Synchronously forwards `pkt` when `client_addr` already has an active flow, returning `true`
    /// if handled (sent or dropped without needing async dial), or `false` if a new flow must be
    /// opened (and the caller passes all non-blocking admission checks).
    pub fn try_forward_now(
        &self,
        client_addr: SocketAddr,
        pkt: &[u8],
        reply_sock: &Arc<UdpSocket>,
    ) -> bool {
        if pkt.is_empty() {
            return true;
        }
        let now = Instant::now();
        let is_short = (pkt[0] & 0x80) == 0;
        let source_ip = canonical_source_ip(client_addr.ip());

        let existing = {
            let mut map = self.flows.lock();
            map.retain(|_, f| now.duration_since(f.state.lock().last) <= PROBE_IDLE);
            if let Some(f) = map.get(&client_addr).cloned() {
                Some(f)
            } else {
                if !Self::can_admit_locked(&map, source_ip, is_short) {
                    return true;
                }
                None
            }
        };

        let Some(flow) = existing else {
            return false;
        };

        let drained = flow.state.lock().record_incoming(pkt, now);
        for d in drained {
            let _ = reply_sock.try_send_to(&d, client_addr);
        }
        let _ = flow.upstream.try_send(pkt);
        true
    }

    /// Dispatches a non-mimic datagram without blocking the caller: sends inline on existing flows,
    /// drops inline when admission or dial-concurrency caps are full, and spawns a bounded task
    /// only when opening a new upstream probe socket.
    pub fn dispatch(
        self: &Arc<Self>,
        client_addr: SocketAddr,
        pkt: &[u8],
        reply_sock: &Arc<UdpSocket>,
    ) {
        if self.try_forward_now(client_addr, pkt, reply_sock) {
            return;
        }
        let Ok(permit) = Arc::clone(&self.dial_permits).try_acquire_owned() else {
            return;
        };
        let pr = Arc::clone(self);
        let sock = Arc::clone(reply_sock);
        let owned = pkt.to_vec();
        tokio::spawn(async move {
            let _permit = permit;
            pr.forward(client_addr, &owned, sock).await;
        });
    }

    /// A place for one more flow, that of this relay's oldest stranger whose address is
    /// not known to be its own if all are taken.
    fn take_slot(&self) -> Option<tokio::sync::OwnedSemaphorePermit> {
        if let Ok(slot) = Arc::clone(&self.slots).try_acquire_owned() {
            return Some(slot);
        }
        let mut map = self.flows.lock();
        let victim = map
            .iter()
            .filter_map(|(a, f)| {
                let st = f.state.lock();
                (!st.validated).then_some((*a, st.last))
            })
            .min_by_key(|(_, last)| *last)
            .map(|(a, _)| a)?;
        map.remove(&victim);
        drop(map);
        Arc::clone(&self.slots).try_acquire_owned().ok()
    }

    fn can_admit_locked(
        map: &HashMap<SocketAddr, Arc<ProbeFlow>>,
        source_ip: IpAddr,
        is_short: bool,
    ) -> bool {
        let mut ip_total = 0usize;
        let mut ip_short = 0usize;
        let mut all_short = 0usize;
        let mut has_evictable_short = false;
        let mut has_evictable_unvalidated = false;

        for (addr, f) in map.iter() {
            let st = f.state.lock();
            if !st.validated {
                has_evictable_unvalidated = true;
                if st.short_only {
                    all_short += 1;
                    has_evictable_short = true;
                }
            }
            if canonical_source_ip(addr.ip()) == source_ip {
                ip_total += 1;
                if !st.validated && st.short_only {
                    ip_short += 1;
                }
            }
        }

        if is_short {
            if ip_short >= PROBE_MAX_SHORT_FLOWS_PER_IP
                || ip_total >= PROBE_MAX_FLOWS_PER_IP
                || all_short >= PROBE_MAX_SHORT_FLOWS
            {
                return false;
            }
            if map.len() >= PROBE_MAX_FLOWS && !has_evictable_short {
                return false;
            }
            true
        } else {
            if ip_total >= PROBE_MAX_FLOWS_PER_IP && ip_short == 0 {
                return false;
            }
            if map.len() >= PROBE_MAX_FLOWS && !has_evictable_short && !has_evictable_unvalidated {
                return false;
            }
            true
        }
    }

    fn make_room_locked(
        map: &mut HashMap<SocketAddr, Arc<ProbeFlow>>,
        source_ip: IpAddr,
        is_short: bool,
    ) -> bool {
        if !Self::can_admit_locked(map, source_ip, is_short) {
            return false;
        }

        // If this source IP is at `PROBE_MAX_FLOWS_PER_IP` with a long-header arrival,
        // reclaim its oldest unvalidated short-only flow first.
        if !is_short {
            let ip_total = map
                .keys()
                .filter(|a| canonical_source_ip(a.ip()) == source_ip)
                .count();
            if ip_total >= PROBE_MAX_FLOWS_PER_IP {
                let victim = map
                    .iter()
                    .filter_map(|(a, f)| {
                        if canonical_source_ip(a.ip()) != source_ip {
                            return None;
                        }
                        let st = f.state.lock();
                        (!st.validated && st.short_only).then_some((*a, st.last))
                    })
                    .min_by_key(|(_, last)| *last)
                    .map(|(a, _)| a);
                let Some(v) = victim else {
                    return false;
                };
                map.remove(&v);
            }
        }

        if map.len() >= PROBE_MAX_FLOWS {
            let short_victim = map
                .iter()
                .filter_map(|(a, f)| {
                    let st = f.state.lock();
                    (!st.validated && st.short_only).then_some((*a, st.last))
                })
                .min_by_key(|(_, last)| *last)
                .map(|(a, _)| a);
            if let Some(v) = short_victim {
                map.remove(&v);
                return true;
            }
            if is_short {
                return false;
            }
            let unval_victim = map
                .iter()
                .filter_map(|(a, f)| {
                    let st = f.state.lock();
                    (!st.validated).then_some((*a, st.last))
                })
                .min_by_key(|(_, last)| *last)
                .map(|(a, _)| a);
            let Some(v) = unval_victim else {
                return false;
            };
            map.remove(&v);
        }
        true
    }

    /// Forwards a single non-mimic datagram from `client_addr` to `look_site`,
    /// relaying replies back over `reply_sock`.
    pub async fn forward(&self, client_addr: SocketAddr, pkt: &[u8], reply_sock: Arc<UdpSocket>) {
        if pkt.is_empty() {
            return;
        }
        let now = Instant::now();
        let is_short = (pkt[0] & 0x80) == 0;
        let source_ip = canonical_source_ip(client_addr.ip());
        let existing = {
            let mut map = self.flows.lock();
            map.retain(|_, f| now.duration_since(f.state.lock().last) <= PROBE_IDLE);
            if let Some(f) = map.get(&client_addr).cloned() {
                Some(f)
            } else {
                if !Self::can_admit_locked(&map, source_ip, is_short) {
                    tracing::debug!(%client_addr, is_short, "mimic probe relay admission cap reached; dropping packet");
                    return;
                }
                None
            }
        };

        let flow = match existing {
            Some(f) => f,
            None => {
                let Some(slot) = self.take_slot() else {
                    return;
                };
                let bind_addr = if self.look_site.is_ipv6() {
                    "[::]:0"
                } else {
                    "0.0.0.0:0"
                };
                let Ok(upstream) = UdpSocket::bind(bind_addr).await else {
                    return;
                };
                if upstream.connect(self.look_site).await.is_err() {
                    return;
                }
                let upstream = Arc::new(upstream);
                let flow = Arc::new(ProbeFlow {
                    _slot: slot,
                    upstream: Arc::clone(&upstream),
                    state: Mutex::new(ProbeFlowState::new(now, is_short)),
                    task: Mutex::new(None),
                });
                let mut inserted = false;
                let chosen = {
                    let mut map = self.flows.lock();
                    map.retain(|_, f| now.duration_since(f.state.lock().last) <= PROBE_IDLE);
                    if let Some(prev) = map.get(&client_addr) {
                        Arc::clone(prev)
                    } else if Self::make_room_locked(&mut map, source_ip, is_short) {
                        map.insert(client_addr, Arc::clone(&flow));
                        inserted = true;
                        Arc::clone(&flow)
                    } else {
                        return;
                    }
                };
                if inserted {
                    let flows_map = Arc::clone(&self.flows);
                    let flow_weak = Arc::downgrade(&chosen);
                    let reply_weak = Arc::downgrade(&reply_sock);
                    let handle = tokio::spawn(async move {
                        let mut buf = vec![0u8; PROBE_MAX_DATAGRAM];
                        let mut read_errs = 0usize;
                        loop {
                            match tokio::time::timeout(PROBE_IDLE, upstream.recv(&mut buf)).await {
                                Ok(Ok(n)) => {
                                    read_errs = 0;
                                    let Some(flow_ref) = flow_weak.upgrade() else {
                                        break;
                                    };
                                    let Some(reply_sock) = reply_weak.upgrade() else {
                                        break;
                                    };
                                    let send_now = {
                                        let mut st = flow_ref.state.lock();
                                        st.last = Instant::now();
                                        if !st.validated {
                                            st.on_site_packet(&buf[..n]);
                                        }
                                        if st.can_send(n) {
                                            true
                                        } else if st.held_bytes + n <= PROBE_MAX_HELD {
                                            st.held_bytes += n;
                                            st.held.push_back(buf[..n].to_vec());
                                            false
                                        } else {
                                            false
                                        }
                                    };
                                    if send_now {
                                        let _ = reply_sock.send_to(&buf[..n], client_addr).await;
                                    }
                                }
                                Ok(Err(_)) => {
                                    read_errs += 1;
                                    if read_errs > PROBE_MAX_READ_ERRORS {
                                        break;
                                    }
                                }
                                Err(_) => break,
                            }
                        }
                        if let Some(flow_ref) = flow_weak.upgrade() {
                            let mut map = flows_map.lock();
                            if map
                                .get(&client_addr)
                                .is_some_and(|cur| Arc::ptr_eq(cur, &flow_ref))
                            {
                                map.remove(&client_addr);
                            }
                        }
                    });
                    *chosen.task.lock() = Some(handle.abort_handle());
                }
                chosen
            }
        };

        let drained = flow.state.lock().record_incoming(pkt, Instant::now());
        for d in drained {
            let _ = reply_sock.send_to(&d, client_addr).await;
        }
        let _ = flow.upstream.send(pkt).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::CAPABILITIES;

    #[test]
    fn mimic_dialer_acceptor_1rtt_round_trip_and_short_header() {
        let psk = Psk::from_raw([0x31; 32]);
        let peer: SocketAddr = "127.0.0.1:40001".parse().unwrap();
        let shape = Shape::default();

        let mut dialer = MimicDialer::new(&psk, CAPABILITIES, "cdn.example.com", shape).unwrap();
        let acceptor = MimicAcceptor::new(vec![psk.clone()], CAPABILITIES, shape);

        let flight = dialer.initial_datagrams().unwrap();
        assert_eq!(flight.len(), 2);
        for d in &flight {
            assert_eq!(d.len(), DEFAULT_DATAGRAM_SIZE);
        }

        let mut accepted = None;
        for d in &flight {
            if let Some(MimicOutcome::Session(out)) = acceptor.on_datagram(peer, d).unwrap() {
                accepted = Some(out);
            }
        }
        let outcome = accepted.expect("acceptor should finish after ClientHello flight");
        assert_eq!(outcome.user_idx, 0);
        assert_eq!(outcome.reply_datagrams.len(), 2);
        for d in &outcome.reply_datagrams {
            assert_eq!(d.len(), DEFAULT_DATAGRAM_SIZE);
        }

        let mut client_done = None;
        for d in &outcome.reply_datagrams {
            if let Some(pair) = dialer.on_datagram(d).unwrap() {
                client_done = Some(pair);
            }
        }
        let (client_sess, client_sh) = client_done.expect("dialer should finish handshake");
        let server_sess = outcome.session;
        let server_sh = outcome.short_header;

        // Client's second flight sends 3 Chrome 159 completion packets (1250B, 39B, 73B/89B),
        // and the server acceptor swallows them silently by issued SCID.
        let second = dialer.second_flight().unwrap();
        assert_eq!(second.len(), 3);
        assert_eq!(second[0].len(), DEFAULT_DATAGRAM_SIZE);
        assert_eq!(second[1].len(), 39);
        assert!(second[2].len() == 73 || second[2].len() == 89);
        for pkt in &second {
            assert!(acceptor.on_datagram(peer, pkt).unwrap().is_none());
        }

        // Server's Initial packet must acknowledge BOTH client Initial packets (PN 1 and PN 2).
        let secrets = derive_initial_secrets(&outcome.dcid).unwrap();
        let shdr = parse_initial_header(&outcome.reply_datagrams[0]).unwrap();
        let (_, _, spayload) = secrets
            .server
            .open(&outcome.reply_datagrams[0], shdr.pn_offset, -1)
            .unwrap();
        let sframes = parse_frames(&spayload).unwrap();
        assert!(sframes.iter().any(|f| matches!(
            f,
            QuicFrame::Ack {
                largest: 2,
                first_range: 1,
                ..
            }
        )));

        assert_eq!(client_sess.id(), server_sess.id());

        // C -> S data packet wrapped in QUIC short header (+9 bytes).
        let (_, sealed_c2s) = client_sess.seal(0, b"hello via quic mimic").unwrap();
        let wire_c2s = client_sh.wrap(&sealed_c2s);
        assert_eq!(wire_c2s.len(), sealed_c2s.len() + 9);
        assert!(ShortHeader::is_short_header(&wire_c2s));
        let unwrapped_c2s = server_sh.unwrap(&wire_c2s).unwrap();
        assert_eq!(
            server_sess.open(&unwrapped_c2s).unwrap().2,
            b"hello via quic mimic"
        );

        // S -> C data packet wrapped in QUIC short header (+1 byte).
        let (_, sealed_s2c) = server_sess.seal(0, b"reply via quic mimic").unwrap();
        let wire_s2c = server_sh.wrap(&sealed_s2c);
        assert_eq!(wire_s2c.len(), sealed_s2c.len() + 1);
        let unwrapped_s2c = client_sh.unwrap(&wire_s2c).unwrap();
        assert_eq!(
            client_sess.open(&unwrapped_s2c).unwrap().2,
            b"reply via quic mimic"
        );
    }

    #[test]
    fn mimic_reordered_and_duplicated_initial_packets() {
        let psk = Psk::from_raw([0x42; 32]);
        let peer: SocketAddr = "127.0.0.1:40002".parse().unwrap();
        let shape = Shape::default();

        let mut dialer = MimicDialer::new(&psk, CAPABILITIES, "static.example.net", shape).unwrap();
        let acceptor = MimicAcceptor::new(vec![psk], CAPABILITIES, shape);

        let flight = dialer.initial_datagrams().unwrap();
        assert_eq!(flight.len(), 2);

        // Deliver second packet first and duplicate it.
        assert!(acceptor.on_datagram(peer, &flight[1]).unwrap().is_none());
        assert!(acceptor.on_datagram(peer, &flight[1]).unwrap().is_none());
        // First packet completes the ClientHello.
        let outcome = match acceptor.on_datagram(peer, &flight[0]).unwrap() {
            Some(MimicOutcome::Session(o)) => o,
            _ => panic!("second unique packet should complete flight"),
        };
        // Immediate duplicate after completion is silently ignored (< 100ms).
        assert!(acceptor.on_datagram(peer, &flight[0]).unwrap().is_none());

        // Deliver server reply in reverse order (Handshake packet before ServerHello Initial).
        assert!(
            dialer
                .on_datagram(&outcome.reply_datagrams[1])
                .unwrap()
                .is_none()
        );
        let (client_sess, _) = dialer
            .on_datagram(&outcome.reply_datagrams[0])
            .unwrap()
            .expect("ServerHello completes dialer handshake");
        assert_eq!(client_sess.id(), outcome.session.id());
    }

    #[test]
    fn mimic_stranger_packet_returns_not_ours() {
        let psk = Psk::from_raw([0x51; 32]);
        let wrong_psk = Psk::from_raw([0x52; 32]);
        let peer: SocketAddr = "127.0.0.1:40003".parse().unwrap();
        let shape = Shape::default();
        let acceptor = MimicAcceptor::new(vec![psk], CAPABILITIES, shape);

        // Random garbage UDP packet.
        assert!(matches!(
            acceptor.on_datagram(peer, b"not a quic packet"),
            Err(MimicError::NotOurs(held)) if held == vec![b"not a quic packet".to_vec()]
        ));

        // Valid mimic ClientHello flight signed under the wrong PSK returns ALL held datagrams.
        let mut stranger =
            MimicDialer::new(&wrong_psk, CAPABILITIES, "probe.example.com", shape).unwrap();
        let flight = stranger.initial_datagrams().unwrap();
        let mut last_res = Ok(None);
        for d in &flight {
            last_res = acceptor.on_datagram(peer, d);
        }
        assert!(matches!(
            last_res,
            Err(MimicError::NotOurs(held)) if held == flight
        ));
    }

    #[test]
    fn mimic_acceptor_resends_after_100ms_and_path_join_round_trip() {
        let psk = Psk::from_raw([0x61; 32]);
        let peer: SocketAddr = "127.0.0.1:40004".parse().unwrap();
        let peer2: SocketAddr = "127.0.0.1:40005".parse().unwrap();
        let shape = Shape::default();
        let acceptor = MimicAcceptor::new(vec![psk.clone()], CAPABILITIES, shape);

        let mut dialer = MimicDialer::new(&psk, CAPABILITIES, "cdn.example.com", shape).unwrap();
        let flight = dialer.initial_datagrams().unwrap();
        let mut out = None;
        for d in &flight {
            if let Some(MimicOutcome::Session(o)) = acceptor.on_datagram(peer, d).unwrap() {
                out = Some(o);
            }
        }
        let outcome = out.expect("session accepted");
        std::thread::sleep(Duration::from_millis(120));
        let resent = acceptor.on_datagram(peer, &flight[0]).unwrap();
        assert!(matches!(resent, Some(MimicOutcome::Resend(pkts)) if !pkts.is_empty()));

        // PathJoin adds path 1 to existing session without allocating a new Session.
        let join = PathJoin {
            sid: outcome.session.id(),
            path: 1,
        };
        let mut path_dialer =
            MimicDialer::new_for_path(&psk, CAPABILITIES, "cdn.example.com", shape, join).unwrap();
        let pflight = path_dialer.initial_datagrams().unwrap();
        let mut pout = None;
        for d in &pflight {
            if let Some(MimicOutcome::PathJoin {
                join: j,
                reply_datagrams,
                ..
            }) = acceptor.on_datagram(peer2, d).unwrap()
            {
                assert_eq!(j, join);
                pout = Some(reply_datagrams);
            }
        }
        let reply = pout.expect("path join accepted");
        let mut joined = false;
        for d in &reply {
            if path_dialer.on_datagram_path(d).unwrap() {
                joined = true;
            }
        }
        assert!(joined, "client path join should authenticate reply");
    }

    #[test]
    fn multi_user_quic_version_refusal_uses_matched_user_psk() {
        use crate::crypto::VersionError;

        let psk0 = Psk::from_raw([0x10; 32]);
        let psk1 = Psk::from_raw([0x20; 32]);
        let psk2 = Psk::from_raw([0x30; 32]);
        let shape = Shape::default();
        let acceptor = MimicAcceptor::new(
            vec![psk0, psk1, psk2.clone()],
            crate::crypto::CAPABILITIES,
            shape,
        );

        let payload_len = ECH_PAYLOAD_LENS[0];
        let (hybrid, init) = HybridInitiator::new_with_versions_for_test(
            &psk2,
            crate::crypto::CAPABILITIES,
            payload_len - ECH_NONCE_LEN,
            (99, 99),
        )
        .unwrap();
        let dcid = [0x7a; SHORT_CONN_ID_LEN];
        let mut ech_payload = Vec::with_capacity(payload_len);
        ech_payload.extend_from_slice(&init.nonce);
        ech_payload.extend_from_slice(&init.sealed);
        let hello = build_quic_client_hello(
            "cdn.example.com",
            &init.kem_key,
            &init.x25519,
            &ech_payload,
            &chrome_transport_params(),
            false,
            None,
        )
        .unwrap();
        let (ch, _) = parse_client_hello(&hello).unwrap();
        let mut dialer = MimicDialer {
            psk: psk2,
            shape,
            dcid,
            hello,
            ch,
            x25519: init.x25519,
            hybrid: Some(hybrid),
            next_pn: 1,
            front: draw_front(),
            server_scid: None,
            heard: Vec::new(),
            suite: 0,
            hp: None,
            inits: Vec::new(),
            hs: Vec::new(),
        };

        let peer: SocketAddr = "198.51.100.42:51000".parse().unwrap();
        let mut refusal_flight = None;
        for d in dialer.initial_datagrams().unwrap() {
            if let Some(MimicOutcome::Resend(pkts)) = acceptor.on_datagram(peer, &d).unwrap() {
                refusal_flight = Some(pkts);
            }
        }
        let refusal_flight =
            refusal_flight.expect("version mismatch for user 2 must return refusal flight");

        let mut err_seen = None;
        for pkt in &refusal_flight {
            if let Err(err) = dialer.on_datagram(pkt) {
                err_seen = Some(err);
                break;
            }
        }
        let err = err_seen.expect("user 2 dialer must decrypt version refusal");
        assert!(
            err.downcast_ref::<VersionError>().is_some(),
            "expected VersionError, got {err:?}"
        );
    }

    #[test]
    fn per_source_flight_limit_protects_legitimate_two_packet_handshake_from_flood() {
        let psk = Psk::from_raw([0x88; 32]);
        let shape = Shape::default();
        let acceptor = MimicAcceptor::new(vec![psk.clone()], crate::crypto::CAPABILITIES, shape);

        let legit_peer: SocketAddr = "203.0.113.10:52000".parse().unwrap();
        let mut legit =
            MimicDialer::new(&psk, crate::crypto::CAPABILITIES, "www.example.com", shape).unwrap();
        let legit_flight = legit.initial_datagrams().unwrap();
        assert_eq!(legit_flight.len(), 2);

        // Legitimate client delivers packet 1 of 2.
        assert!(
            acceptor
                .on_datagram(legit_peer, &legit_flight[0])
                .unwrap()
                .is_none()
        );

        // Unauthenticated flooder sends > ACCEPTOR_MAX_FLIGHTS single-packet QUIC Initials from one IP.
        let flood_ip = "198.51.100.200";
        for i in 0..(ACCEPTOR_MAX_FLIGHTS + 256) {
            let mut dcid = [0u8; 8];
            dcid.copy_from_slice(&(i as u64).to_be_bytes());
            let secrets = derive_initial_secrets(&dcid).unwrap();
            let mut crypto_frame = Vec::new();
            append_crypto_frame(
                &mut crypto_frame,
                0,
                &[0x01, 0x00, 0x05, 0x00, 0x03, 0x03],
                0,
                0,
            );
            let pkt = initial_packet(&secrets.client, &dcid, &[], 1, &crypto_frame, 1200).unwrap();
            let flood_peer: SocketAddr = format!("{flood_ip}:{}", 10000 + (i % 50000))
                .parse()
                .unwrap();
            let _ = acceptor.on_datagram(flood_peer, &pkt);
        }

        let flood_addr: IpAddr = flood_ip.parse().unwrap();
        let flood_slots = acceptor
            .state
            .lock()
            .flights
            .keys()
            .filter(|k| canonical_source_ip(k.peer.ip()) == flood_addr)
            .count();
        assert!(flood_slots <= ACCEPTOR_MAX_FLIGHTS_PER_IP);

        // Legitimate client delivers packet 2 of 2 and completes handshake uninterrupted.
        let done = acceptor.on_datagram(legit_peer, &legit_flight[1]).unwrap();
        assert!(matches!(done, Some(MimicOutcome::Session(_))));
    }

    #[tokio::test]
    async fn probe_relay_short_header_caps_anti_amplification_and_flood_isolation() {
        let site_sock = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let site_addr = site_sock.local_addr().unwrap();
        let inbound_sock = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());

        // Site replies with a 600-byte stateless-reset-like packet to test 3x amplification cap.
        let site_task = {
            let site_sock = Arc::clone(&site_sock);
            tokio::spawn(async move {
                let mut buf = [0u8; 2048];
                while let Ok((n, peer)) = site_sock.recv_from(&mut buf).await {
                    if &buf[..n] == b"small-probe-20bytes!" {
                        // 20 bytes in -> 3x budget is 60 bytes; 120-byte reply must be held.
                        let _ = site_sock.send_to(&[0x5a; 120], peer).await;
                    } else {
                        let _ = site_sock.send_to(&buf[..n], peer).await;
                    }
                }
            })
        };

        let relay = Arc::new(ProbeRelay::new(site_addr));

        // 1. 3x amplification cap holds oversized response until client sends enough bytes.
        let prober = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let prober_addr = prober.local_addr().unwrap();
        relay
            .forward(
                prober_addr,
                b"small-probe-20bytes!",
                Arc::clone(&inbound_sock),
            )
            .await;
        let mut rbuf = [0u8; 256];
        assert!(
            tokio::time::timeout(Duration::from_millis(60), prober.recv_from(&mut rbuf))
                .await
                .is_err(),
            "oversized site reply exceeding 3x budget must not be amplified"
        );
        // Sending 30 more bytes lifts budget to 3 * 50 = 150 >= 120, draining the held reply.
        relay
            .forward(prober_addr, &[0x41; 30], Arc::clone(&inbound_sock))
            .await;
        let (rn, _) = tokio::time::timeout(Duration::from_secs(1), prober.recv_from(&mut rbuf))
            .await
            .expect("held reply must drain once budget permits")
            .unwrap();
        assert_eq!(&rbuf[..rn], &[0x5a; 120]);

        // 2. Spoofed short-header flood across > PROBE_MAX_FLOWS source IPs stays bounded at
        //    PROBE_MAX_SHORT_FLOWS and never starves a normal long-header visitor.
        for i in 0..(PROBE_MAX_FLOWS + 256) {
            let b2 = ((i >> 8) & 0xff) as u8;
            let b3 = (i & 0xff) as u8;
            let spoof: SocketAddr = format!("198.18.{b2}.{b3}:{}", 20000 + (i % 30000))
                .parse()
                .unwrap();
            relay
                .forward(
                    spoof,
                    &[0x43, 1, 2, 3, 4, 5, 6, 7, 8, 9],
                    Arc::clone(&inbound_sock),
                )
                .await;
        }
        assert!(relay.flow_count() <= PROBE_MAX_SHORT_FLOWS + 1);

        // Single-IP short-header flood is also capped at PROBE_MAX_SHORT_FLOWS_PER_IP.
        for p in 0..32u16 {
            let same_ip: SocketAddr = format!("203.0.113.77:{}", 30000 + p).parse().unwrap();
            relay.dispatch(same_ip, &[0x42; 24], &inbound_sock);
        }

        // Normal visitor sending a long-header QUIC packet is still admitted and answered.
        let legit_visitor = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let legit_addr = legit_visitor.local_addr().unwrap();
        let mut long_pkt = vec![0xc3, 0, 0, 0, 1, 8];
        long_pkt.extend_from_slice(&[0xaa; 8]);
        long_pkt.resize(64, 0);
        relay.dispatch(legit_addr, &long_pkt, &inbound_sock);
        let (ln, _) =
            tokio::time::timeout(Duration::from_secs(1), legit_visitor.recv_from(&mut rbuf))
                .await
                .expect("legitimate long-header visitor must not be starved by short-header flood")
                .unwrap();
        assert_eq!(&rbuf[..ln], long_pkt.as_slice());

        site_task.abort();
    }

    #[test]
    fn a_handshake_packet_validates_a_stranger_whatever_the_ids_of_the_site() {
        let long = |kind: u8, dcid: &[u8], body: usize| {
            let mut b = vec![0xc0 | kind << 4, 0, 0, 0, 1, dcid.len() as u8];
            b.extend_from_slice(dcid);
            b.push(0);
            if kind == 0 {
                b.push(0);
            }
            b.extend_from_slice(&[0x40, body as u8]);
            b.resize(b.len() + body, 0);
            b
        };
        let initial = long(0, &[9; 8], 60);
        let handshake = long(2, &[1; 4], 40);
        let mut both = initial.clone();
        both.extend_from_slice(&handshake);
        assert!(!has_handshake(&initial));
        assert!(has_handshake(&handshake) && has_handshake(&both));
        assert!((0..both.len()).all(|n| !has_handshake(&both[..n.min(initial.len())])));

        // The site has a connection ID of 4 bytes, and keeps to the limit.
        let now = Instant::now();
        let mut flow = ProbeFlowState::new(now, false);
        flow.record_incoming(&initial, now);
        assert!(!flow.validated);
        assert!(flow.can_send(100));
        flow.record_incoming(&both, now);
        assert!(flow.validated);

        // One that has gone past it is not taken at its word.
        let mut flow = ProbeFlowState::new(now, false);
        flow.record_incoming(&initial, now);
        while flow.can_send(50) {}
        assert!(!flow.can_send(50));
        flow.over |= flow.sent + 50 >= AMPLIFICATION_FACTOR * flow.received;
        flow.record_incoming(&both, now);
        assert!(!flow.validated);
    }

    #[test]
    fn halves_of_hellos_are_not_kept_with_long_datagrams() {
        let psk = Psk::from_raw([0x33; 32]);
        let shape = Shape {
            datagram: 4000,
            filler: 0,
        };
        let mut dialer = MimicDialer::new(&psk, CAPABILITIES, "a.test", shape).unwrap();
        let acceptor = MimicAcceptor::new(vec![psk], CAPABILITIES, Shape::default());
        let flight = dialer.initial_datagrams().unwrap();
        assert!(flight[0].len() > ACCEPTOR_MAX_DATAGRAM);
        let peer: SocketAddr = "192.0.2.7:4000".parse().unwrap();
        assert!(matches!(
            acceptor.on_datagram(peer, &flight[0]),
            Err(MimicError::NotOurs(held)) if held.len() == 1
        ));
        let st = acceptor.state.lock();
        assert!(st.flights.values().all(|f| f.held.is_empty()));
    }

    #[tokio::test]
    async fn relays_to_several_sites_share_one_limit() {
        let slots = Arc::new(tokio::sync::Semaphore::new(2));
        let site = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let at = site.local_addr().unwrap();
        let sock = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let one = ProbeRelay::with_slots(at, Arc::clone(&slots));
        let two = ProbeRelay::with_slots(at, Arc::clone(&slots));
        let from = |n: u8| SocketAddr::from(([192, 0, 2, n], 4000));
        let long = [0xc0u8, 0, 0, 0, 1, 0, 0, 0, 0, 0];
        for n in 1..=2 {
            one.forward(from(n), &long, Arc::clone(&sock)).await;
        }
        two.forward(from(3), &long, Arc::clone(&sock)).await;
        assert_eq!((one.flow_count(), two.flow_count()), (2, 0));
        one.forward(from(4), &long, Arc::clone(&sock)).await;
        assert_eq!(one.flow_count(), 2);
        assert!(one.has_flow(from(4)) && !one.has_flow(from(1)));
        one.shutdown();
        assert_eq!(slots.available_permits(), 2);
    }
}
