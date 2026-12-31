// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

//! Browser TLS 1.3 look over FakeTCP segments (`SegClient`, `SegAcceptor`, `RecordShaper`)
//! matching `internal/mimic/{tlslook,tlsseg}.go` and `PROTOCOL.md` §9.2.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::time::{Duration, Instant};

use aes::Aes128;
use aes::cipher::{BlockEncrypt, KeyInit, generic_array::GenericArray};
use anyhow::Result;
use hkdf::Hkdf;
use parking_lot::Mutex;
use rand::RngCore;
use rand::rngs::OsRng;
use sha2::Sha256;

use crate::crypto::{CAP_ANY_CUT, Psk, ReplayCache, Session};
use crate::mimic::clienthello::{
    ECH_NONCE_LEN, ECH_PAYLOAD_LENS, EXT_PRE_SHARED_KEY, HYBRID_SERVER_SHARE_LEN,
    ParsedClientHello, SUITE_AES_128_GCM_SHA256, SUITE_AES_256_GCM_SHA384, asked_name,
    build_server_hello_with_ticket, build_tls_client_hello, check_server_hello, choose_suite,
    parse_client_hello, parse_server_hello,
};
use crate::pq::{
    self, HYBRID_REPLY_MIN, HybridAccept, HybridInit, HybridInitiator, HybridReply, PathJoin,
};

pub const REC_CHANGE_CIPHER_SPEC: u8 = 20;
pub const REC_HANDSHAKE: u8 = 22;
pub const REC_APPLICATION_DATA: u8 = 23;

pub const REC_HEADER_LEN: usize = 5;
pub const RECORD_OVERHEAD: usize = REC_HEADER_LEN;
const REC_MAX_CIPHER: usize = (1 << 14) + 256;

/// Prefix size holding everything a client needs from a server TLS handshake answer,
/// and the segment cut boundary expected by peers up to 312.25.
pub const TLS_SEGMENT: usize = 1400;

const HELLO_MOST: usize = 2 * TLS_SEGMENT;
const TLS_FLIGHT_MIN: usize = 2400;
const TLS_FLIGHT_MAX: usize = 4400;
const TLS_AGAIN_MIN: usize = 72;
const TLS_AGAIN_MAX: usize = 96;
const TLS_REPLY_MIN: usize = ECH_NONCE_LEN + HYBRID_REPLY_MIN;
const TLS_ALERT_LEN: usize = 2 + 1 + 16;

const ACCEPTOR_MAX_FLIGHTS: usize = 1024;
const ACCEPTOR_REMEMBER: Duration = Duration::from_secs(10);
const SEG_OTHERS: usize = 4;
const SEG_RESEND_GAP: Duration = Duration::from_millis(5);
const TICKET_TAKEN: usize = 6;

const SHORT_HDR_INNER: usize = 12;
const SHORT_SAMPLE_LEN: usize = 16;

fn tls_finished_len(suite: u16) -> usize {
    if suite == SUITE_AES_256_GCM_SHA384 {
        4 + 48 + 1 + 16
    } else {
        4 + 32 + 1 + 16
    }
}

pub fn append_record(out: &mut Vec<u8>, typ: u8, version: u16, body: &[u8]) {
    out.push(typ);
    out.extend_from_slice(&version.to_be_bytes());
    out.extend_from_slice(&(body.len() as u16).to_be_bytes());
    out.extend_from_slice(body);
}

/// Peels one complete TLS record from the start of `b`, returning `(type, body, rest)`.
pub fn cut_record(b: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    if b.len() < REC_HEADER_LEN || b[1] != 3 {
        return None;
    }
    let size = usize::from(u16::from_be_bytes([b[3], b[4]]));
    if size == 0 || size > REC_MAX_CIPHER || REC_HEADER_LEN + size > b.len() {
        return None;
    }
    Some((
        b[0],
        &b[REC_HEADER_LEN..REC_HEADER_LEN + size],
        &b[REC_HEADER_LEN + size..],
    ))
}

/// Builds an encrypted-alert-sized TLS 1.3 ApplicationData record used when closing a flow.
pub fn tls_alert_record() -> Vec<u8> {
    let mut body = [0u8; TLS_ALERT_LEN];
    OsRng.fill_bytes(&mut body);
    let mut out = Vec::with_capacity(REC_HEADER_LEN + TLS_ALERT_LEN);
    append_record(&mut out, REC_APPLICATION_DATA, 0x0303, &body);
    out
}

fn is_hello_head(seg: &[u8]) -> bool {
    seg.len() >= REC_HEADER_LEN + 4
        && seg[0] == REC_HANDSHAKE
        && seg[1] == 3
        && seg[2] <= 3
        && seg[REC_HEADER_LEN] == 1
}

fn is_finished(seg: &[u8]) -> bool {
    let Some((typ, body, rest)) = cut_record(seg) else {
        return false;
    };
    if typ != REC_CHANGE_CIPHER_SPEC || body.len() != 1 {
        return false;
    }
    let Some((typ2, body2, rest2)) = cut_record(rest) else {
        return false;
    };
    rest2.is_empty()
        && typ2 == REC_APPLICATION_DATA
        && (body2.len() == tls_finished_len(SUITE_AES_128_GCM_SHA256)
            || body2.len() == tls_finished_len(SUITE_AES_256_GCM_SHA384))
}

/// Client-side state machine for a 1-RTT TLS 1.3 mimic handshake over FakeTCP segments.
pub struct SegClient {
    psk: Psk,
    hybrid: Option<HybridInitiator>,
    ch: ParsedClientHello,
    hello: Vec<Vec<u8>>,
    suite: u16,
}

impl SegClient {
    pub fn new(
        psk: &Psk,
        caps: u64,
        look_name: &str,
        one_key: bool,
        returns: bool,
    ) -> Result<Self> {
        Self::new_inner(psk, caps, look_name, None, one_key, returns)
    }

    pub fn new_for_path(
        psk: &Psk,
        caps: u64,
        look_name: &str,
        join: PathJoin,
        one_key: bool,
    ) -> Result<Self> {
        Self::new_inner(psk, caps, look_name, Some(join), one_key, true)
    }

    fn new_inner(
        psk: &Psk,
        caps: u64,
        look_name: &str,
        path_join: Option<PathJoin>,
        one_key: bool,
        returns: bool,
    ) -> Result<Self> {
        loop {
            let payload_len =
                ECH_PAYLOAD_LENS[(OsRng.next_u32() as usize) % ECH_PAYLOAD_LENS.len()];
            let (hybrid, init) = match path_join {
                Some(j) => {
                    HybridInitiator::new_for_path(psk, caps, payload_len - ECH_NONCE_LEN, j)?
                }
                None => HybridInitiator::new_with_len(psk, caps, payload_len - ECH_NONCE_LEN)?,
            };

            let mut ech_payload = Vec::with_capacity(payload_len);
            ech_payload.extend_from_slice(&init.nonce);
            ech_payload.extend_from_slice(&init.sealed);

            let hello_body = build_tls_client_hello(
                look_name,
                &init.kem_key,
                &init.x25519,
                &ech_payload,
                one_key,
                returns,
            )?;
            let (ch, _) = parse_client_hello(&hello_body)?;
            let mut record = Vec::with_capacity(REC_HEADER_LEN + hello_body.len());
            append_record(&mut record, REC_HANDSHAKE, 0x0301, &hello_body);

            if !one_key {
                return Ok(Self {
                    psk: psk.clone(),
                    hybrid: Some(hybrid),
                    ch,
                    hello: vec![record],
                    suite: SUITE_AES_128_GCM_SHA256,
                });
            }

            // Avoid a 1400-byte split whose second segment starts with four zero bytes,
            // which <= 312.25 servers classify as a plain Handshake-Init.
            if record.len() > TLS_SEGMENT + 4
                && record[TLS_SEGMENT..TLS_SEGMENT + 4] == [0, 0, 0, 0]
            {
                continue;
            }
            let hello = record.chunks(TLS_SEGMENT).map(|c| c.to_vec()).collect();
            return Ok(Self {
                psk: psk.clone(),
                hybrid: Some(hybrid),
                ch,
                hello,
                suite: SUITE_AES_128_GCM_SHA256,
            });
        }
    }

    /// Returns the ClientHello segments to transmit (and retransmit on timeout).
    pub fn hello(&self) -> Vec<Vec<u8>> {
        self.hello.clone()
    }

    /// Processes an incoming TCP segment for a new session handshake.
    pub fn on_segment(&mut self, seg: &[u8]) -> Result<Option<(Session, RecordShaper)>> {
        if let Some((reply, suite)) = self.extract_reply(seg) {
            let hi = self.hybrid.take().expect("checked non-none");
            let sess = hi.finish(&reply)?;
            self.suite = suite;
            return Ok(Some((sess, RecordShaper::new(&self.psk))));
        }
        Ok(None)
    }

    /// Processes an incoming TCP segment for a `PathJoin` handshake.
    pub fn on_segment_path(&mut self, seg: &[u8]) -> Result<bool> {
        if let Some((reply, suite)) = self.extract_reply(seg) {
            let hi = self.hybrid.take().expect("checked non-none");
            hi.finish_path(&reply)?;
            self.suite = suite;
            return Ok(true);
        }
        Ok(false)
    }

    fn extract_reply(&self, seg: &[u8]) -> Option<(HybridReply, u16)> {
        let hi = self.hybrid.as_ref()?;
        let seg = &seg[..seg.len().min(TLS_SEGMENT)];
        let (typ, body, mut rest) = cut_record(seg)?;
        if typ != REC_HANDSHAKE {
            return None;
        }
        let (sh, consumed) = parse_server_hello(body).ok()?;
        if consumed != body.len() || check_server_hello(&self.ch, &sh).is_err() {
            return None;
        }
        let (kem_cipher, eph_s) = sh.hybrid_share()?;

        while rest.len() > REC_HEADER_LEN {
            let rtyp = rest[0];
            let rsize = usize::from(u16::from_be_bytes([rest[3], rest[4]]));
            if rest[1] != 3 || rsize == 0 {
                return None;
            }
            let end = rest.len().min(REC_HEADER_LEN + rsize);
            let rbody = &rest[REC_HEADER_LEN..end];
            rest = &rest[end..];
            if rtyp != REC_APPLICATION_DATA || rbody.len() < TLS_REPLY_MIN {
                continue;
            }
            let mut nonce = [0u8; ECH_NONCE_LEN];
            nonce.copy_from_slice(&rbody[..ECH_NONCE_LEN]);
            let candidate = HybridReply {
                x25519: eph_s,
                kem_cipher: kem_cipher.clone(),
                nonce,
                sealed: rbody[ECH_NONCE_LEN..].to_vec(),
            };
            if hi.can_open(&candidate) {
                return Some((candidate, sh.suite));
            }
        }
        None
    }

    /// Builds the post-handshake client `ChangeCipherSpec` + `Finished`-sized ApplicationData record.
    pub fn finished(&self) -> Vec<u8> {
        let fin_len = tls_finished_len(self.suite);
        let mut fin = vec![0u8; fin_len];
        OsRng.fill_bytes(&mut fin);
        let mut out = Vec::with_capacity(6 + REC_HEADER_LEN + fin_len);
        append_record(&mut out, REC_CHANGE_CIPHER_SPEC, 0x0303, &[1]);
        append_record(&mut out, REC_APPLICATION_DATA, 0x0303, &fin);
        out
    }
}

/// Origin and stream-offset metadata of an incoming FakeTCP segment.
#[derive(Clone, Copy, Debug)]
pub struct SegFrom {
    pub addr: SocketAddr,
    /// Byte offset of this segment in the TCP stream (`-1` when unknown).
    pub at: isize,
    /// Maximum payload bytes a reply segment to this peer can carry (`0` = [`TLS_SEGMENT`]).
    pub most: usize,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SegVerdict {
    Wait,
    Answered,
    Repeat,
    NotOurs,
    False,
}

pub struct SegOffered {
    pub verdict: SegVerdict,
    pub out: Vec<Vec<u8>>,
    pub session: Option<Session>,
    pub shaper: Option<RecordShaper>,
    pub path: Option<PathJoin>,
    pub user_idx: usize,
    pub name: String,
}

#[derive(Clone, Default)]
struct SegPart {
    at: isize,
    b: Vec<u8>,
}

struct SegFlight {
    born: Instant,
    head: SegPart,
    others: Vec<SegPart>,
    answer: Option<Vec<Vec<u8>>>,
    sent_at: Instant,
    hello: Vec<u8>,
}

impl SegFlight {
    fn gather(&mut self, at: isize, seg: &[u8]) -> (Option<Vec<u8>>, bool) {
        if seg.len() > HELLO_MOST {
            return (None, false);
        }
        if is_hello_head(seg) {
            if self.head.b.is_empty()
                || at < 0
                || at != self.head.at
                || seg.len() > self.head.b.len()
            {
                self.head = SegPart {
                    at,
                    b: seg.to_vec(),
                };
            }
        } else if at == 0 {
            return (None, false);
        } else if self.others.len() < SEG_OTHERS {
            self.others.push(SegPart {
                at,
                b: seg.to_vec(),
            });
        }

        if self.head.b.is_empty() {
            return (None, true);
        }
        let whole =
            REC_HEADER_LEN + usize::from(u16::from_be_bytes([self.head.b[3], self.head.b[4]]));
        if self.head.b.len() > whole || whole > HELLO_MOST {
            return (None, false);
        }

        let mut more = true;
        while more && self.head.at >= 0 {
            more = false;
            let head_at = self.head.at;
            let mut head_len = self.head.b.len();
            let mut remaining = Vec::with_capacity(self.others.len());
            for o in self.others.drain(..) {
                let Some(head_end) = head_at.checked_add(head_len as isize) else {
                    remaining.push(o);
                    continue;
                };
                if o.at < head_at || o.at > head_end {
                    remaining.push(o);
                    continue;
                }
                let known = (head_end - o.at) as usize;
                let skip = known.min(o.b.len());
                let rest = &o.b[skip..];
                if !rest.is_empty() && head_len < whole {
                    let take = rest.len().min(whole - head_len);
                    self.head.b.extend_from_slice(&rest[..take]);
                    head_len = self.head.b.len();
                    more = true;
                }
            }
            self.others = remaining;
        }

        if self.head.b.len() == whole {
            return (Some(self.head.b.clone()), true);
        }
        for o in &self.others {
            if o.b.len() == whole - self.head.b.len() {
                let mut combined = Vec::with_capacity(whole);
                combined.extend_from_slice(&self.head.b);
                combined.extend_from_slice(&o.b);
                return (Some(combined), true);
            }
        }
        (None, true)
    }
}

/// Server-side reassembler and responder for TLS 1.3 mimic handshakes over FakeTCP segments.
pub struct SegAcceptor {
    psks: Vec<Psk>,
    server_caps: u64,
    cache: ReplayCache,
    flights: Mutex<HashMap<SocketAddr, SegFlight>>,
}

impl SegAcceptor {
    pub fn new(psks: Vec<Psk>, server_caps: u64) -> Self {
        Self {
            psks,
            server_caps,
            cache: ReplayCache::new(),
            flights: Mutex::new(HashMap::new()),
        }
    }

    pub fn offer(&self, from: SegFrom, seg: &[u8]) -> SegOffered {
        self.offer_at(from, seg, Instant::now())
    }

    fn offer_at(&self, from: SegFrom, seg: &[u8], now: Instant) -> SegOffered {
        let mut map = self.flights.lock();

        if let Some(f) = map.get(&from.addr)
            && (now.duration_since(f.born) > ACCEPTOR_REMEMBER
                || (from.at == 0 && f.answer.is_some() && !f.hello.starts_with(seg)))
        {
            map.remove(&from.addr);
        }

        if !map.contains_key(&from.addr) {
            if map.len() >= ACCEPTOR_MAX_FLIGHTS {
                map.retain(|_, old| now.duration_since(old.born) <= ACCEPTOR_REMEMBER);
                if map.len() >= ACCEPTOR_MAX_FLIGHTS {
                    let oldest = map
                        .iter()
                        .filter(|(_, old)| old.answer.is_none())
                        .min_by_key(|(_, old)| old.born)
                        .map(|(k, _)| *k);
                    let Some(victim) = oldest else {
                        return Self::empty(SegVerdict::Wait);
                    };
                    map.remove(&victim);
                }
            }
            map.insert(
                from.addr,
                SegFlight {
                    born: now,
                    head: SegPart::default(),
                    others: Vec::new(),
                    answer: None,
                    sent_at: now,
                    hello: Vec::new(),
                },
            );
        }

        let f = map.get_mut(&from.addr).expect("inserted above");
        if let Some(ref answer) = f.answer {
            let again = is_hello_head(seg) && f.hello.starts_with(seg);
            let subslice =
                !seg.is_empty() && f.hello.windows(seg.len()).any(|window| window == seg);
            if !again && !subslice && !is_finished(seg) {
                return SegOffered {
                    verdict: SegVerdict::False,
                    out: vec![tls_alert_record()],
                    session: None,
                    shaper: None,
                    path: None,
                    user_idx: 0,
                    name: String::new(),
                };
            }
            if !again || now.duration_since(f.sent_at) < SEG_RESEND_GAP {
                return Self::empty(SegVerdict::Repeat);
            }
            f.sent_at = now;
            return SegOffered {
                verdict: SegVerdict::Repeat,
                out: answer.clone(),
                session: None,
                shaper: None,
                path: None,
                user_idx: 0,
                name: String::new(),
            };
        }

        let (record_opt, ours) = f.gather(from.at, seg);
        if ours && record_opt.is_none() {
            return Self::empty(SegVerdict::Wait);
        }
        let Some(record) = record_opt else {
            let name = if seg.len() > REC_HEADER_LEN && is_hello_head(seg) {
                asked_name(&seg[REC_HEADER_LEN..])
            } else {
                String::new()
            };
            map.remove(&from.addr);
            let mut res = Self::empty(SegVerdict::NotOurs);
            res.name = name;
            return res;
        };

        let most = if from.most == 0 {
            TLS_SEGMENT
        } else {
            from.most
        };
        let sni = asked_name(&record[REC_HEADER_LEN..]);
        let Some(answered) = self.answer_tls_segments(&record, most) else {
            map.remove(&from.addr);
            let mut res = Self::empty(SegVerdict::NotOurs);
            res.name = sni;
            return res;
        };

        f.head = SegPart::default();
        f.others.clear();
        f.answer = Some(answered.0.clone());
        f.hello = record;
        f.sent_at = now;

        SegOffered {
            verdict: SegVerdict::Answered,
            out: answered.0,
            session: answered.1,
            shaper: answered.2,
            path: answered.3,
            user_idx: answered.4,
            name: sni,
        }
    }

    fn empty(verdict: SegVerdict) -> SegOffered {
        SegOffered {
            verdict,
            out: Vec::new(),
            session: None,
            shaper: None,
            path: None,
            user_idx: 0,
            name: String::new(),
        }
    }

    #[allow(clippy::type_complexity)]
    fn answer_tls_segments(
        &self,
        record: &[u8],
        most_in: usize,
    ) -> Option<(
        Vec<Vec<u8>>,
        Option<Session>,
        Option<RecordShaper>,
        Option<PathJoin>,
        usize,
    )> {
        let (typ, body, rest) = cut_record(record)?;
        if !rest.is_empty()
            || typ != REC_HANDSHAKE
            || body.len() < 4
            || body[0] != 1
            || 4 + ((usize::from(body[1]) << 16)
                | (usize::from(body[2]) << 8)
                | usize::from(body[3]))
                != body.len()
        {
            return None;
        }
        let (ch, _) = parse_client_hello(body).ok()?;
        if ch.session_id.len() != 32 {
            return None;
        }
        let suite = choose_suite(&ch.cipher_suites)?;
        let (x25519, kem_key, ech_payload, _) = ch.extract_mimic_fields()?;
        let mut init_nonce = [0u8; ECH_NONCE_LEN];
        init_nonce.copy_from_slice(&ech_payload[..ECH_NONCE_LEN]);
        let init = HybridInit {
            x25519,
            kem_key,
            nonce: init_nonce,
            sealed: ech_payload[ECH_NONCE_LEN..].to_vec(),
        };

        let mut hello_len =
            REC_HEADER_LEN + 4 + 2 + 32 + 1 + 32 + 2 + 1 + 2 + 6 + 4 + 4 + HYBRID_SERVER_SHARE_LEN;
        let returns = ch.extension(EXT_PRE_SHARED_KEY).is_some();
        if returns {
            hello_len += TICKET_TAKEN;
        }
        let front = hello_len + REC_HEADER_LEN + 1;
        let most = most_in
            .min(TLS_SEGMENT)
            .max(front + REC_HEADER_LEN + TLS_REPLY_MIN);

        let sizes = if returns {
            let first =
                TLS_AGAIN_MIN + (OsRng.next_u32() as usize % (TLS_AGAIN_MAX - TLS_AGAIN_MIN + 1));
            vec![first, tls_finished_len(suite)]
        } else {
            let sz = TLS_FLIGHT_MIN
                + (OsRng.next_u32() as usize % (TLS_FLIGHT_MAX - TLS_FLIGHT_MIN + 1));
            vec![sz]
        };
        let room = sizes[0].min(most - front - REC_HEADER_LEN);
        if room < TLS_REPLY_MIN {
            return None;
        }

        let accepted = pq::accept_hybrid_init_multi_or_path(
            &self.cache,
            &self.psks,
            &init,
            self.server_caps,
            room - ECH_NONCE_LEN,
        );

        let (user_idx, reply, maybe_sess, maybe_join) = match accepted {
            Ok(HybridAccept::Session {
                user_idx,
                reply,
                session,
            }) => (user_idx, reply, Some(*session), None),
            Ok(HybridAccept::PathJoin {
                user_idx,
                reply,
                join,
            }) => (user_idx, reply, None, Some(join)),
            Err((_, Some((user_idx, refusal)))) => (user_idx, refusal, None, None),
            Err((_, None)) => return None,
        };

        let sh = build_server_hello_with_ticket(
            &ch.session_id,
            suite,
            &reply.kem_cipher,
            &reply.x25519,
            returns,
        )
        .ok()?;
        let mut stream = Vec::with_capacity(front + sizes.iter().sum::<usize>() + 16);
        append_record(&mut stream, REC_HANDSHAKE, 0x0303, &sh);
        if stream.len() != hello_len {
            return None;
        }
        append_record(&mut stream, REC_CHANGE_CIPHER_SPEC, 0x0303, &[1]);
        for (i, &n) in sizes.iter().enumerate() {
            let mut rbody = vec![0u8; n];
            OsRng.fill_bytes(&mut rbody);
            if i == 0 {
                rbody[..ECH_NONCE_LEN].copy_from_slice(&reply.nonce);
                rbody[ECH_NONCE_LEN..ECH_NONCE_LEN + reply.sealed.len()]
                    .copy_from_slice(&reply.sealed);
            }
            append_record(&mut stream, REC_APPLICATION_DATA, 0x0303, &rbody);
        }

        let whole = maybe_sess
            .as_ref()
            .is_some_and(|s| s.peer_announced(CAP_ANY_CUT))
            && most == TLS_SEGMENT;
        let segments = if !whole && stream.len() > most {
            vec![stream[..most].to_vec(), stream[most..].to_vec()]
        } else {
            vec![stream]
        };
        let shaper = maybe_sess
            .as_ref()
            .map(|_| RecordShaper::new(&self.psks[user_idx]));

        Some((segments, maybe_sess, shaper, maybe_join, user_idx))
    }
}

/// TLS 1.3 ApplicationData record shaper for FakeTCP data packets (`PROTOCOL.md` §9.2):
/// `0x17 0x03 0x03 | len(u16 BE) | masked(sid[4] | ctr[8]) | sealed`.
#[derive(Clone)]
pub struct RecordShaper {
    hp: Aes128,
}

impl RecordShaper {
    pub fn new(psk: &Psk) -> Self {
        let hk = Hkdf::<Sha256>::from_prk(psk.as_bytes()).expect("PSK length is valid PRK");
        let mut key = [0u8; 16];
        hk.expand(b"tsubasa tls record hp v1", &mut key)
            .expect("16 bytes is below HKDF-SHA256 output limit");
        Self {
            hp: Aes128::new(GenericArray::from_slice(&key)),
        }
    }

    pub fn overhead(&self) -> usize {
        RECORD_OVERHEAD
    }

    fn mask(&self, sample: &[u8]) -> [u8; 16] {
        let mut ga = GenericArray::clone_from_slice(&sample[..SHORT_SAMPLE_LEN]);
        self.hp.encrypt_block(&mut ga);
        let mut out = [0u8; 16];
        out.copy_from_slice(&ga);
        out
    }

    pub fn wrap(&self, pkt: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(RECORD_OVERHEAD + pkt.len());
        self.wrap_into(pkt, &mut out);
        out
    }

    pub fn wrap_into(&self, pkt: &[u8], out: &mut Vec<u8>) {
        assert!(
            pkt.len() >= SHORT_HDR_INNER + SHORT_SAMPLE_LEN,
            "mimic: data packet shorter than header and AEAD tag"
        );
        out.clear();
        out.reserve(RECORD_OVERHEAD + pkt.len());
        out.extend_from_slice(&[REC_APPLICATION_DATA, 0x03, 0x03]);
        out.extend_from_slice(&(pkt.len() as u16).to_be_bytes());
        let at = out.len();
        out.extend_from_slice(pkt);
        let m = self.mask(&out[at + SHORT_HDR_INNER..]);
        for (dst, mb) in out[at..at + SHORT_HDR_INNER].iter_mut().zip(m.iter()) {
            *dst ^= *mb;
        }
    }

    pub fn unwrap(&self, wire: &[u8]) -> Option<Vec<u8>> {
        let (typ, body, rest) = cut_record(wire)?;
        if !rest.is_empty()
            || typ != REC_APPLICATION_DATA
            || body.len() < SHORT_HDR_INNER + SHORT_SAMPLE_LEN
        {
            return None;
        }
        let mut out = body.to_vec();
        let m = self.mask(&out[SHORT_HDR_INNER..]);
        for (dst, mb) in out[..SHORT_HDR_INNER].iter_mut().zip(m.iter()) {
            *dst ^= *mb;
        }
        Some(out)
    }

    pub fn peek_sid(&self, wire: &[u8]) -> Option<u32> {
        let (typ, body, rest) = cut_record(wire)?;
        if !rest.is_empty()
            || typ != REC_APPLICATION_DATA
            || body.len() < SHORT_HDR_INNER + SHORT_SAMPLE_LEN
        {
            return None;
        }
        let m = self.mask(&body[SHORT_HDR_INNER..]);
        let raw_sid = u32::from_be_bytes([body[0], body[1], body[2], body[3]]);
        let mask_sid = u32::from_be_bytes([m[0], m[1], m[2], m[3]]);
        Some(raw_sid ^ mask_sid)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::{CAP_DATAGRAM, CAP_PQ, CAP_STREAM, CAPABILITIES};

    #[test]
    fn tls_segments_handshake_any_cut_and_312_compat() {
        let psk = Psk::from_raw([0x49; 32]);
        let addr: SocketAddr = "127.0.0.1:41001".parse().unwrap();
        let acceptor = SegAcceptor::new(vec![psk.clone()], CAPABILITIES);

        // 313 client (`one_key = false`, `CAP_ANY_CUT` announced): 1 whole hello slice, 1 whole answer slice.
        let mut client =
            SegClient::new(&psk, CAPABILITIES, "www.example.com", false, false).unwrap();
        let hello = client.hello();
        assert_eq!(hello.len(), 1);

        // Simulate TCP splitting ClientHello at an arbitrary odd byte boundary (e.g. 613 bytes).
        let cut = 613;
        let o1 = acceptor.offer(
            SegFrom {
                addr,
                at: 0,
                most: 0,
            },
            &hello[0][..cut],
        );
        assert_eq!(o1.verdict, SegVerdict::Wait);
        let o2 = acceptor.offer(
            SegFrom {
                addr,
                at: cut as isize,
                most: 0,
            },
            &hello[0][cut..],
        );
        assert_eq!(o2.verdict, SegVerdict::Answered);
        assert_eq!(o2.name, "www.example.com");
        assert_eq!(o2.out.len(), 1); // CAP_ANY_CUT returns 1 whole stream!
        let srv_sess = o2.session.unwrap();
        let srv_shaper = o2.shaper.unwrap();

        // Client needs only the first 1400 bytes of the server's flight!
        let first_seg = &o2.out[0][..TLS_SEGMENT];
        let (cli_sess, cli_shaper) = client.on_segment(first_seg).unwrap().unwrap();
        assert_eq!(cli_sess.id(), srv_sess.id());

        // Client's Finished segment is silently accepted as Repeat by SegAcceptor.
        let fin = client.finished();
        let ofin = acceptor.offer(
            SegFrom {
                addr,
                at: hello[0].len() as isize,
                most: 0,
            },
            &fin,
        );
        assert_eq!(ofin.verdict, SegVerdict::Repeat);
        assert!(ofin.out.is_empty());

        // Data packet round-trip through RecordShaper.
        let (_, sealed) = cli_sess.seal(0, b"hello over tls record").unwrap();
        let wire = cli_shaper.wrap(&sealed);
        assert_eq!(&wire[..3], &[0x17, 0x03, 0x03]);
        assert_eq!(srv_shaper.peek_sid(&wire), Some(cli_sess.id()));
        let unwrapped = srv_shaper.unwrap(&wire).unwrap();
        assert_eq!(
            srv_sess.open(&unwrapped).unwrap().2,
            b"hello over tls record"
        );

        // <= 312.25 peer (`one_key = true`, without CAP_ANY_CUT): 2 hello segments (first 1400B), 2 answer segments.
        let addr_312: SocketAddr = "127.0.0.1:41002".parse().unwrap();
        let caps_312 = CAP_PQ | CAP_STREAM | CAP_DATAGRAM;
        let mut client_312 =
            SegClient::new(&psk, caps_312, "legacy.example.com", true, false).unwrap();
        let h312 = client_312.hello();
        assert_eq!(h312.len(), 2);
        assert_eq!(h312[0].len(), TLS_SEGMENT);
        assert_ne!(&h312[1][..4], &[0, 0, 0, 0]);

        assert_eq!(
            acceptor
                .offer(
                    SegFrom {
                        addr: addr_312,
                        at: -1,
                        most: TLS_SEGMENT,
                    },
                    &h312[0]
                )
                .verdict,
            SegVerdict::Wait
        );
        let ans_312 = acceptor.offer(
            SegFrom {
                addr: addr_312,
                at: -1,
                most: TLS_SEGMENT,
            },
            &h312[1],
        );
        assert_eq!(ans_312.verdict, SegVerdict::Answered);
        assert_eq!(ans_312.out.len(), 2);
        assert_eq!(ans_312.out[0].len(), TLS_SEGMENT);
        let (cli_312_sess, _) = client_312.on_segment(&ans_312.out[0]).unwrap().unwrap();
        assert_eq!(cli_312_sess.id(), ans_312.session.unwrap().id());
    }

    #[test]
    fn seg_acceptor_evicts_oldest_incomplete_flight_when_full() {
        let psk = Psk::from_raw([0x53; 32]);
        let acceptor = SegAcceptor::new(vec![psk.clone()], CAPABILITIES);
        let base = Instant::now();
        let partial = [
            REC_HANDSHAKE,
            0x03,
            0x01,
            0x04,
            0x00,
            0x01,
            0x00,
            0x03,
            0xfc,
            0x03,
            0x03,
        ];

        for i in 0..ACCEPTOR_MAX_FLIGHTS {
            let addr = SocketAddr::from(([10, 0, (i >> 8) as u8, (i & 0xff) as u8], 40000));
            let res = acceptor.offer_at(
                SegFrom {
                    addr,
                    at: 0,
                    most: 0,
                },
                &partial,
                base + Duration::from_millis(i as u64),
            );
            assert_eq!(res.verdict, SegVerdict::Wait);
        }

        let client = SegClient::new(&psk, CAPABILITIES, "www.example.com", false, false).unwrap();
        let hello = client.hello();
        let real_addr: SocketAddr = "198.51.100.7:50000".parse().unwrap();
        let res = acceptor.offer_at(
            SegFrom {
                addr: real_addr,
                at: 0,
                most: 0,
            },
            &hello[0],
            base + Duration::from_secs(2),
        );
        assert_eq!(res.verdict, SegVerdict::Answered);
        assert!(res.session.is_some());

        let flights = acceptor.flights.lock();
        assert_eq!(flights.len(), ACCEPTOR_MAX_FLIGHTS);
        let oldest_addr = SocketAddr::from(([10, 0, 0, 0], 40000));
        let second_addr = SocketAddr::from(([10, 0, 0, 1], 40000));
        assert!(!flights.contains_key(&oldest_addr));
        assert!(flights.contains_key(&second_addr));
    }

    #[test]
    fn seg_acceptor_offset_bounds() {
        let psk = Psk::from_raw([0x54; 32]);
        let acceptor = SegAcceptor::new(vec![psk], CAPABILITIES);
        let addr: SocketAddr = "198.51.100.8:50001".parse().unwrap();
        let partial = [
            REC_HANDSHAKE,
            0x03,
            0x01,
            0x04,
            0x00,
            0x01,
            0x00,
            0x03,
            0xfc,
            0x03,
            0x03,
        ];
        assert_eq!(
            acceptor
                .offer(
                    SegFrom {
                        addr,
                        at: 0,
                        most: TLS_SEGMENT,
                    },
                    &partial,
                )
                .verdict,
            SegVerdict::Wait
        );
        for extreme in [isize::MIN, isize::MIN + 1, -1, isize::MAX] {
            let res = acceptor.offer(
                SegFrom {
                    addr,
                    at: extreme,
                    most: TLS_SEGMENT,
                },
                &[0xaa; 16],
            );
            assert_eq!(res.verdict, SegVerdict::Wait);
        }
    }
}
