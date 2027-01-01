// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

//! Session layer cryptography for the tsubasa v2 wire protocol.
//!
//! Wire layout:
//! - Handshake-Init (C->S): `0x00000000 | ephC[32] | nonce[12] | GCM_kinit(ts | fields | pad)` (128..=280 bytes)
//! - Handshake-Resp (S->C): `ephS[32] | nonce[12] | GCM_kresp(ts | sid | fields | pad)` (128..=280 bytes)
//! - Data packet (both):    `sid[4] | counter[8] | GCM_session(frame)` (28-byte overhead)

use std::collections::HashMap;
use std::fmt;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::Result;
use argon2::{Algorithm, Argon2, Params, Version as ArgonVersion};
use aws_lc_rs::aead::{AES_256_GCM, Aad, LessSafeKey, Nonce as AwsNonce, UnboundKey};
use hkdf::Hkdf;
use parking_lot::Mutex;
use rand::RngCore;
use rand::rngs::OsRng;
use sha2::{Digest, Sha256};
use x25519_dalek::{PublicKey, StaticSecret};

/// Protocol version spoken by this implementation.
pub const VERSION: u8 = 2;
/// Oldest protocol version accepted by this implementation.
pub const MIN_VERSION: u8 = 2;

/// Capability bit: post-quantum ML-KEM-768 upgrade exchange after handshake.
pub const CAP_PQ: u64 = 1 << 0;
/// Capability bit: reliable multiplexed streams (PROTOCOL.md §3.3 bit 3).
pub const CAP_STREAM: u64 = 1 << 3;
/// Capability bit: UDP datagrams carried on streams (requires `CAP_STREAM`).
pub const CAP_DATAGRAM: u64 = 1 << 4;
/// Capability bit: carried sessions for relays/chains.
pub const CAP_CARRY: u64 = 1 << 5;
/// Capability bit: relay hop status reporting.
pub const CAP_HOPS: u64 = 1 << 6;
/// Capability bit: reads a stream report on more than 32 stripes (`PROTOCOL.md` §3.3 bit 7).
pub const CAP_ALL_STRIPES: u64 = 1 << 7;
/// Capability bit: reads the stream layer's frames 0x10 to 0x12 (bit 8), which this build does not.
pub const CAP_DATAGRAM_STRIPES: u64 = 1 << 8;
/// Capability bit: tsubasa 312 framing & TCP batch coalescing (`PROTOCOL.md` §3.3 / §9 bit 15).
pub const CAP_312: u64 = 1 << 15;
/// Capability bit: distinct X25519 keys in hybrid and standalone `key_share` entries.
pub const CAP_TWO_KEYS: u64 = 1 << 16;
/// Capability bit: TLS 1.3 handshake answer over FakeTCP may be cut at any segment boundary.
pub const CAP_ANY_CUT: u64 = 1 << 20;
/// Capability bit: reads a reception report in its short form (`PROTOCOL.md` §5.3 bit 25).
pub const CAP_BRIEF: u64 = 1 << 25;
/// Capability bit of `ext.send-earlydata`, not in the protocol: the server gives out tickets for
/// sessions without a handshake.
pub const CAP_RESUME: u64 = 1 << 48;
/// Default capabilities announced by this build.
pub const CAPABILITIES: u64 =
    CAP_PQ | CAP_STREAM | CAP_DATAGRAM | CAP_ALL_STRIPES | CAP_TWO_KEYS | CAP_ANY_CUT | CAP_BRIEF;

/// Minimum wire length of a generated handshake datagram.
pub const HANDSHAKE_MIN_LEN: usize = 128;
/// Maximum wire length of a generated handshake datagram.
pub const HANDSHAKE_MAX_LEN: usize = 280;

/// Pre-shared key length in bytes.
pub const PSK_SIZE: usize = 32;
/// X25519 ephemeral public key length in bytes.
pub const PUB_SIZE: usize = 32;
/// AES-256-GCM nonce length in bytes.
pub const NONCE_SIZE: usize = 12;
/// AES-256-GCM tag length in bytes.
pub const TAG_SIZE: usize = 16;
/// Cleartext data packet header size: `sid(4) + counter(8)`.
pub const HEADER_SIZE: usize = 4 + 8;
/// Total wire overhead added by a data packet: `sid(4) + counter(8) + tag(16)`.
pub const DATA_OVERHEAD: usize = HEADER_SIZE + TAG_SIZE;

/// Maximum accepted handshake timestamp skew in seconds (±120s).
pub const MAX_SKEW_SECS: u64 = 120;
/// Duration to retain seen `ephC` values in the responder replay cache (240s).
pub const REPLAY_CACHE_TTL_SECS: u64 = 2 * MAX_SKEW_SECS;

/// Maximum number of paths a session may address (0..16).
pub const MAX_PATHS: usize = 16;

// RFC 6479 ring-buffer anti-replay window parameters matching crypto/crypto.go.
const REPLAY_BLOCK_BITS: u64 = 64;
const REPLAY_RING_BLOCKS: usize = 128;
/// Anti-replay window depth in packet numbers (8128).
pub const REPLAY_WINDOW: u64 = (REPLAY_RING_BLOCKS as u64 - 1) * REPLAY_BLOCK_BITS;

// Handshake header and minimum accepted sizes.
const HS_INIT_HEAD: usize = 4 + PUB_SIZE + NONCE_SIZE; // 48
const HS_RESP_HEAD: usize = PUB_SIZE + NONCE_SIZE; // 44
const HS_INIT_MIN: usize = HS_INIT_HEAD + 8 + TAG_SIZE; // 72
const HS_RESP_MIN: usize = HS_RESP_HEAD + 8 + 4 + TAG_SIZE; // 72

// Counter bit layout.
const PHASE_BIT: u64 = 1u64 << 63;
const PATH_SHIFT: u32 = 56;
const NUMBER_MASK: u64 = (1u64 << PATH_SHIFT) - 1;

// Optional handshake field tags.
const FIELD_END: u8 = 0;
const FIELD_VERSIONS: u8 = 1;
const FIELD_CAPS: u8 = 2;
const FIELD_PATH: u8 = 3;

// Argon2id parameters (RFC 9106 §4, second recommended option).
const PSK_SALT: &[u8] = b"tsubasa-psk-v1\0\0";
const PSK_TIME_COST: u32 = 3;
const PSK_MEM_KIB: u32 = 64 * 1024;
const PSK_PARALLELISM: u32 = 4;

/// Returned when a handshake authenticates but the peers share no protocol version.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error(
    "crypto: no protocol version in common: peer speaks {peer_min}..={peer_max}, local speaks {min}..={max}"
)]
pub struct VersionError {
    pub peer_min: u8,
    pub peer_max: u8,
    pub min: u8,
    pub max: u8,
}

/// Errors produced by the tsubasa session layer.
#[derive(Debug, thiserror::Error)]
pub enum CryptoError {
    #[error("crypto: short packet")]
    ShortPacket,
    #[error("crypto: not a handshake-init")]
    NotInit,
    #[error("crypto: authentication failed")]
    AuthFailed,
    #[error("crypto: stale handshake timestamp")]
    StaleTimestamp,
    #[error("crypto: replayed packet")]
    Replay,
    #[error("crypto: packet counter older than the replay window")]
    ReplayTooOld,
    #[error("crypto: wrong session id")]
    WrongSession,
    #[error("crypto: malformed handshake")]
    Malformed,
    #[error("crypto: path out of range: {0}")]
    PathOutOfRange(u8),
    #[error("crypto: packet numbers exhausted")]
    CountersExhausted,
    #[error("crypto: session has no keys for phase {0}")]
    MissingPhaseKeys(usize),
    #[error("crypto: {0}")]
    InvalidKey(String),
}

/// A 32-byte pre-shared key derived from a tunnel password via Argon2id.
#[derive(Clone, PartialEq, Eq)]
pub struct Psk(pub [u8; PSK_SIZE]);

impl fmt::Debug for Psk {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Psk([REDACTED])")
    }
}

impl Psk {
    /// Derives a 32-byte PSK from a password using Argon2id
    /// (`salt = "tsubasa-psk-v1\0\0"`, `t = 3`, `m = 65536 KiB`, `p = 4`).
    pub fn derive(password: &str) -> Result<Self> {
        let params = Params::new(PSK_MEM_KIB, PSK_TIME_COST, PSK_PARALLELISM, Some(PSK_SIZE))
            .map_err(|e| anyhow::anyhow!("argon2 params: {e}"))?;
        let argon2 = Argon2::new(Algorithm::Argon2id, ArgonVersion::V0x13, params);
        let mut out = [0u8; PSK_SIZE];
        argon2
            .hash_password_into(password.as_bytes(), PSK_SALT, &mut out)
            .map_err(|e| anyhow::anyhow!("argon2 derive: {e}"))?;
        Ok(Self(out))
    }

    /// Wraps an already-derived 32-byte key.
    pub fn from_raw(bytes: [u8; PSK_SIZE]) -> Self {
        Self(bytes)
    }

    /// Returns the raw 32-byte key material.
    pub fn as_bytes(&self) -> &[u8; PSK_SIZE] {
        &self.0
    }

    /// Derives the domain-separated AES-256 obfuscation key matching
    /// `internal/obfs/obfs.go`: `SHA-256("tsubasa-obfs-v1\x00" || psk)`.
    pub fn obfs_key(&self) -> [u8; 32] {
        let mut hasher = Sha256::new();
        hasher.update(b"tsubasa-obfs-v1\x00");
        hasher.update(self.0);
        hasher.finalize().into()
    }
}

/// Checks whether `pkt` looks like a Handshake-Init datagram
/// (`len >= 128` and leading 4 bytes equal to zero).
pub fn is_handshake_init(pkt: &[u8]) -> bool {
    pkt.len() >= HANDSHAKE_MIN_LEN && pkt[..4] == [0, 0, 0, 0]
}

/// Reads the leading 4-byte big-endian session ID if present and nonzero.
pub fn peek_session_id(pkt: &[u8]) -> Option<u32> {
    if pkt.len() < 4 {
        return None;
    }
    let sid = u32::from_be_bytes([pkt[0], pkt[1], pkt[2], pkt[3]]);
    (sid != 0).then_some(sid)
}

/// Splits an 8-byte data packet counter into `(upgraded, path, number)`.
pub fn parse_counter(ctr: u64) -> (bool, u8, u64) {
    let upgraded = (ctr & PHASE_BIT) != 0;
    let path = ((ctr >> PATH_SHIFT) & 0x7f) as u8;
    let number = ctr & NUMBER_MASK;
    (upgraded, path, number)
}

pub(crate) fn unix_now_secs() -> u64 {
    unix_now()
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

fn handshake_size() -> usize {
    let span = (HANDSHAKE_MAX_LEN - HANDSHAKE_MIN_LEN + 1) as u64;
    HANDSHAKE_MIN_LEN + (OsRng.next_u64() % span) as usize
}

fn random_session_id() -> u32 {
    loop {
        let sid = OsRng.next_u32();
        if sid != 0 {
            return sid;
        }
    }
}

fn nonce_for(ctr: u64) -> [u8; NONCE_SIZE] {
    let mut n = [0u8; NONCE_SIZE];
    n[4..].copy_from_slice(&ctr.to_be_bytes());
    n
}

pub(crate) fn handshake_key_with_label(psk: &Psk, label: &[u8], context: &[u8]) -> [u8; PSK_SIZE] {
    let mut bind = Vec::with_capacity(label.len() + context.len());
    bind.extend_from_slice(label);
    bind.extend_from_slice(context);
    handshake_key(psk, &bind)
}

fn handshake_key(psk: &Psk, bind: &[u8]) -> [u8; PSK_SIZE] {
    let mut info = Vec::with_capacity(21 + bind.len());
    info.extend_from_slice(b"tsubasa-handshake-v1|");
    info.extend_from_slice(bind);
    let hk = Hkdf::<Sha256>::from_prk(psk.as_bytes()).expect("PSK length is valid PRK");
    let mut key = [0u8; PSK_SIZE];
    hk.expand(&info, &mut key)
        .expect("32 bytes is below HKDF-SHA256 output limit");
    key
}

fn new_gcm(key: &[u8; PSK_SIZE]) -> LessSafeKey {
    LessSafeKey::new(UnboundKey::new(&AES_256_GCM, key).expect("32-byte key selects AES-256-GCM"))
}

pub(crate) fn aead_seal_detached(
    key: &[u8; PSK_SIZE],
    nonce: &[u8; NONCE_SIZE],
    aad: &[u8],
    in_out: &mut [u8],
) -> Result<[u8; TAG_SIZE]> {
    let aead = new_gcm(key);
    let tag = aead
        .seal_in_place_separate_tag(
            AwsNonce::assume_unique_for_key(*nonce),
            Aad::from(aad),
            in_out,
        )
        .map_err(|_| CryptoError::AuthFailed)?;
    let mut out = [0u8; TAG_SIZE];
    out.copy_from_slice(tag.as_ref());
    Ok(out)
}

pub(crate) fn aead_seal_vec(
    key: &[u8; PSK_SIZE],
    nonce: &[u8; NONCE_SIZE],
    aad: &[u8],
    pt: &[u8],
) -> Result<Vec<u8>> {
    let mut buf = Vec::with_capacity(pt.len() + TAG_SIZE);
    buf.extend_from_slice(pt);
    let tag = aead_seal_detached(key, nonce, aad, &mut buf)?;
    buf.extend_from_slice(&tag);
    Ok(buf)
}

pub(crate) fn aead_open_vec(
    key: &[u8; PSK_SIZE],
    nonce: &[u8; NONCE_SIZE],
    aad: &[u8],
    ct_and_tag: &[u8],
) -> Result<Vec<u8>> {
    let aead = new_gcm(key);
    let mut buf = ct_and_tag.to_vec();
    let pt_len = aead
        .open_in_place(
            AwsNonce::assume_unique_for_key(*nonce),
            Aad::from(aad),
            &mut buf,
        )
        .map_err(|_| CryptoError::AuthFailed)?
        .len();
    buf.truncate(pt_len);
    Ok(buf)
}

pub(crate) fn append_hs_fields_with_path(
    out: &mut Vec<u8>,
    versions: &[u8],
    caps: u64,
    path_join: Option<(u32, u8)>,
) {
    out.push(FIELD_VERSIONS);
    out.push(versions.len() as u8);
    out.extend_from_slice(versions);
    out.push(FIELD_CAPS);
    out.push(8);
    out.extend_from_slice(&caps.to_le_bytes());
    if let Some((sid, path)) = path_join {
        out.push(FIELD_PATH);
        out.push(5);
        out.extend_from_slice(&sid.to_be_bytes());
        out.push(path);
    }
}

pub(crate) type ParsedHsFieldsOwned = (Vec<u8>, u64, Option<(u32, u8)>);
type ParsedHsFieldsRef<'a> = (&'a [u8], u64, Option<(u32, u8)>);

pub(crate) fn parse_hs_fields_with_path(data: &[u8]) -> Option<ParsedHsFieldsOwned> {
    parse_fields_with_path(data).map(|(versions, caps, path)| (versions.to_vec(), caps, path))
}

fn put_fields(buf: &mut [u8], versions: &[u8], caps: u64) {
    buf[0] = FIELD_VERSIONS;
    buf[1] = versions.len() as u8;
    let mut off = 2;
    buf[off..off + versions.len()].copy_from_slice(versions);
    off += versions.len();
    buf[off] = FIELD_CAPS;
    buf[off + 1] = 8;
    buf[off + 2..off + 10].copy_from_slice(&caps.to_le_bytes());
}

fn parse_fields(buf: &[u8]) -> Option<(&[u8], u64)> {
    parse_fields_with_path(buf).map(|(versions, caps, _)| (versions, caps))
}

fn parse_fields_with_path(mut buf: &[u8]) -> Option<ParsedHsFieldsRef<'_>> {
    let mut versions: &[u8] = &[];
    let mut caps = 0u64;
    let mut path_join: Option<(u32, u8)> = None;
    while buf.len() >= 2 && buf[0] != FIELD_END {
        let tag = buf[0];
        let len = buf[1] as usize;
        if 2 + len > buf.len() {
            return None;
        }
        let val = &buf[2..2 + len];
        match tag {
            FIELD_VERSIONS => versions = val,
            FIELD_CAPS => {
                let mut raw = [0u8; 8];
                let copy_len = val.len().min(8);
                raw[..copy_len].copy_from_slice(&val[..copy_len]);
                caps = u64::from_le_bytes(raw);
            }
            FIELD_PATH if len == 5 => {
                let sid = u32::from_be_bytes([val[0], val[1], val[2], val[3]]);
                path_join = Some((sid, val[4]));
            }
            _ => {}
        }
        buf = &buf[2 + len..];
    }
    Some((versions, caps, path_join))
}

struct PhaseKeys {
    send: LessSafeKey,
    recv: LessSafeKey,
}

fn derive_directional_keys(prk: &[u8], context: &[u8], initiator: bool) -> PhaseKeys {
    let hk = Hkdf::<Sha256>::from_prk(prk).expect("SHA-256 PRK length is valid");
    let mut info_c2s = Vec::with_capacity(16 + context.len());
    info_c2s.extend_from_slice(b"tsubasa key c2s ");
    info_c2s.extend_from_slice(context);
    let mut info_s2c = Vec::with_capacity(16 + context.len());
    info_s2c.extend_from_slice(b"tsubasa key s2c ");
    info_s2c.extend_from_slice(context);

    let mut k_c2s = [0u8; PSK_SIZE];
    let mut k_s2c = [0u8; PSK_SIZE];
    hk.expand(&info_c2s, &mut k_c2s)
        .expect("32 bytes is below HKDF limit");
    hk.expand(&info_s2c, &mut k_s2c)
        .expect("32 bytes is below HKDF limit");

    let (send_key, recv_key) = if initiator {
        (&k_c2s, &k_s2c)
    } else {
        (&k_s2c, &k_c2s)
    };
    PhaseKeys {
        send: new_gcm(send_key),
        recv: new_gcm(recv_key),
    }
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn new_session_from_dh(
    psk: &Psk,
    dh: &[u8; 32],
    eph_c: &[u8; PUB_SIZE],
    eph_s: &[u8; PUB_SIZE],
    sid: u32,
    initiator: bool,
    version: u8,
    mine: u64,
    peer: u64,
) -> Result<Session> {
    Ok(build_session(
        psk, dh, eph_c, eph_s, sid, initiator, version, mine, peer,
    ))
}

#[allow(clippy::too_many_arguments)]
fn build_session(
    psk: &Psk,
    dh: &[u8; 32],
    eph_c: &[u8; PUB_SIZE],
    eph_s: &[u8; PUB_SIZE],
    sid: u32,
    initiator: bool,
    version: u8,
    mine: u64,
    peer: u64,
) -> Session {
    let caps = mine & peer;
    let (prk, hk) = Hkdf::<Sha256>::extract(Some(psk.as_bytes()), dh);

    let mut transcript = [0u8; PUB_SIZE * 2 + 1];
    transcript[..PUB_SIZE].copy_from_slice(eph_c);
    transcript[PUB_SIZE..PUB_SIZE * 2].copy_from_slice(eph_s);
    transcript[PUB_SIZE * 2] = version;

    let mut context = Vec::with_capacity(3 + transcript.len());
    context.extend_from_slice(b"v0|");
    context.extend_from_slice(&transcript);

    let phase0 = derive_directional_keys(prk.as_slice(), &context, initiator);
    let chain = if (caps & CAP_PQ) != 0 {
        let mut info = Vec::with_capacity(17 + transcript.len() + 8);
        info.extend_from_slice(b"tsubasa chain v1|");
        info.extend_from_slice(&transcript);
        info.extend_from_slice(&caps.to_le_bytes());
        let mut ch = [0u8; PSK_SIZE];
        hk.expand(&info, &mut ch)
            .expect("32 bytes is below HKDF limit");
        Some(ch)
    } else {
        None
    };

    Session {
        id: sid,
        version,
        caps,
        peer_caps: peer,
        initiator,
        state: Mutex::new(SessionState {
            phases: [Some(Arc::new(phase0)), None],
            send_num: [[0; MAX_PATHS]; 2],
            windows: std::array::from_fn(|_| std::array::from_fn(|_| None)),
            upgraded: false,
            chain,
        }),
    }
}

/// Output of [`client_hello`] / [`client_hello_with_time`].
pub struct HandshakeInit {
    pub bytes: Vec<u8>,
    pub state: ClientHandshake,
}

/// Initiator state awaiting the responder's Handshake-Resp.
pub struct ClientHandshake {
    psk: Psk,
    secret: StaticSecret,
    eph_c: [u8; PUB_SIZE],
    min_version: u8,
    max_version: u8,
    caps: u64,
}

/// Generates a Handshake-Init datagram and its matching client state using the system clock.
pub fn client_hello(psk: &Psk, caps: u64) -> Result<HandshakeInit> {
    client_hello_with_time(psk, caps, unix_now())
}

/// Generates a Handshake-Init datagram and its matching client state with an explicit Unix timestamp.
pub fn client_hello_with_time(psk: &Psk, caps: u64, now_unix: u64) -> Result<HandshakeInit> {
    client_hello_versions(psk, caps, MIN_VERSION, VERSION, now_unix)
}

fn client_hello_versions(
    psk: &Psk,
    caps: u64,
    min_version: u8,
    max_version: u8,
    now_unix: u64,
) -> Result<HandshakeInit> {
    let secret = StaticSecret::random_from_rng(OsRng);
    let eph_c = PublicKey::from(&secret).to_bytes();

    let key = handshake_key(psk, &eph_c);

    let mut nonce = [0u8; NONCE_SIZE];
    OsRng.fill_bytes(&mut nonce);

    let size = handshake_size();
    let mut pt = vec![0u8; size - HS_INIT_HEAD - TAG_SIZE];
    pt[..8].copy_from_slice(&now_unix.to_be_bytes());
    put_fields(&mut pt[8..], &[min_version, max_version], caps);

    let ct = aead_seal_vec(&key, &nonce, &eph_c, &pt)?;

    let mut bytes = Vec::with_capacity(size);
    bytes.extend_from_slice(&[0u8; 4]);
    bytes.extend_from_slice(&eph_c);
    bytes.extend_from_slice(&nonce);
    bytes.extend_from_slice(&ct);

    Ok(HandshakeInit {
        bytes,
        state: ClientHandshake {
            psk: psk.clone(),
            secret,
            eph_c,
            min_version,
            max_version,
            caps,
        },
    })
}

impl ClientHandshake {
    /// Consumes the responder's Handshake-Resp using the system clock and returns an established [`Session`].
    pub fn finish(self, resp: &[u8]) -> Result<Session> {
        self.finish_with_time(resp, unix_now())
    }

    /// Consumes the responder's Handshake-Resp with an explicit Unix timestamp.
    pub fn finish_with_time(self, resp: &[u8], now_unix: u64) -> Result<Session> {
        if resp.len() < HS_RESP_MIN {
            return Err(CryptoError::ShortPacket.into());
        }
        let eph_s: [u8; PUB_SIZE] = resp[..PUB_SIZE].try_into().unwrap();
        let nonce = &resp[PUB_SIZE..HS_RESP_HEAD];
        let ct = &resp[HS_RESP_HEAD..];

        let mut bind = [0u8; PUB_SIZE * 2];
        bind[..PUB_SIZE].copy_from_slice(&self.eph_c);
        bind[PUB_SIZE..].copy_from_slice(&eph_s);
        let key = handshake_key(&self.psk, &bind);
        let nonce_arr: [u8; NONCE_SIZE] = nonce.try_into().map_err(|_| CryptoError::ShortPacket)?;
        let pt = aead_open_vec(&key, &nonce_arr, &eph_s, ct)?;
        if pt.len() < 12 {
            return Err(CryptoError::Malformed.into());
        }

        let raw_ts = u64::from_be_bytes(pt[..8].try_into().unwrap());
        if raw_ts > i64::MAX as u64 || raw_ts.abs_diff(now_unix) > MAX_SKEW_SECS {
            return Err(CryptoError::StaleTimestamp.into());
        }

        let sid = u32::from_be_bytes(pt[8..12].try_into().unwrap());
        let (versions, peer_caps) = parse_fields(&pt[12..]).ok_or(CryptoError::Malformed)?;

        if sid == 0 {
            if versions.len() == 2 {
                return Err(VersionError {
                    peer_min: versions[0],
                    peer_max: versions[1],
                    min: self.min_version,
                    max: self.max_version,
                }
                .into());
            }
            return Err(CryptoError::Malformed.into());
        }
        if versions.len() != 1 || versions[0] < self.min_version || versions[0] > self.max_version {
            return Err(CryptoError::Malformed.into());
        }

        let peer_pub = PublicKey::from(eph_s);
        let dh = self.secret.diffie_hellman(&peer_pub).to_bytes();
        Ok(build_session(
            &self.psk,
            &dh,
            &self.eph_c,
            &eph_s,
            sid,
            true,
            versions[0],
            self.caps,
            peer_caps,
        ))
    }
}

/// Thread-safe 240-second `ephC` replay cache for the handshake responder.
pub struct ReplayCache {
    seen: Mutex<HashMap<[u8; PUB_SIZE], u64>>,
}

impl Default for ReplayCache {
    fn default() -> Self {
        Self::new()
    }
}

/// Outcome of multi-PSK Handshake-Init verification, optionally carrying an encrypted refusal packet.
pub type AcceptInitResult =
    std::result::Result<(usize, Vec<u8>, Session), (anyhow::Error, Option<Vec<u8>>)>;

impl ReplayCache {
    /// Creates an empty replay cache.
    pub fn new() -> Self {
        Self {
            seen: Mutex::new(HashMap::new()),
        }
    }

    /// Validates a Handshake-Init under `psk` using the system clock and returns `(response, session)`.
    pub fn accept_init(
        &self,
        psk: &Psk,
        pkt: &[u8],
        server_caps: u64,
    ) -> Result<(Vec<u8>, Session)> {
        self.accept_init_with_time(psk, pkt, server_caps, unix_now())
    }

    /// Validates a Handshake-Init under `psk` with an explicit Unix timestamp.
    pub fn accept_init_with_time(
        &self,
        psk: &Psk,
        pkt: &[u8],
        server_caps: u64,
        now_unix: u64,
    ) -> Result<(Vec<u8>, Session)> {
        let (_, resp, sess) = self
            .accept_init_versions(
                std::slice::from_ref(psk),
                pkt,
                server_caps,
                MIN_VERSION,
                VERSION,
                now_unix,
            )
            .map_err(|(err, _)| err)?;
        Ok((resp, sess))
    }

    /// Validates a Handshake-Init against multiple PSKs and returns `(key_index, response, session)`.
    pub fn accept_init_multi(
        &self,
        psks: &[Psk],
        pkt: &[u8],
        server_caps: u64,
    ) -> Result<(usize, Vec<u8>, Session)> {
        self.accept_init_multi_with_time(psks, pkt, server_caps, unix_now())
    }

    /// Validates a Handshake-Init against multiple PSKs, returning an optional `sid = 0` refusal
    /// packet when the handshake authenticates with no protocol version in common.
    pub fn accept_init_multi_with_refusal(
        &self,
        psks: &[Psk],
        pkt: &[u8],
        server_caps: u64,
    ) -> AcceptInitResult {
        self.accept_init_versions(psks, pkt, server_caps, MIN_VERSION, VERSION, unix_now())
    }

    /// Validates a Handshake-Init against multiple PSKs with an explicit Unix timestamp.
    pub fn accept_init_multi_with_time(
        &self,
        psks: &[Psk],
        pkt: &[u8],
        server_caps: u64,
        now_unix: u64,
    ) -> Result<(usize, Vec<u8>, Session)> {
        self.accept_init_versions(psks, pkt, server_caps, MIN_VERSION, VERSION, now_unix)
            .map_err(|(err, _)| err)
    }

    pub(crate) fn check_and_record_eph_c(
        &self,
        eph_c: [u8; PUB_SIZE],
        now_unix: u64,
    ) -> Result<()> {
        let mut seen = self.seen.lock();
        seen.retain(|_, t| now_unix.saturating_sub(*t) <= REPLAY_CACHE_TTL_SECS);
        if seen.contains_key(&eph_c) {
            return Err(CryptoError::Replay.into());
        }
        seen.insert(eph_c, now_unix);
        Ok(())
    }

    fn accept_init_versions(
        &self,
        psks: &[Psk],
        pkt: &[u8],
        server_caps: u64,
        min_version: u8,
        max_version: u8,
        now_unix: u64,
    ) -> AcceptInitResult {
        if pkt.len() < HS_INIT_MIN {
            return Err((CryptoError::ShortPacket.into(), None));
        }
        if pkt[..4] != [0, 0, 0, 0] {
            return Err((CryptoError::NotInit.into(), None));
        }
        let eph_c: [u8; PUB_SIZE] = pkt[4..4 + PUB_SIZE].try_into().unwrap();
        let nonce: [u8; NONCE_SIZE] = pkt[4 + PUB_SIZE..HS_INIT_HEAD].try_into().unwrap();
        let ct = &pkt[HS_INIT_HEAD..];

        let mut matched: Option<(usize, Vec<u8>)> = None;
        for (idx, psk) in psks.iter().enumerate() {
            let key = handshake_key(psk, &eph_c);
            if let Ok(pt) = aead_open_vec(&key, &nonce, &eph_c, ct) {
                matched = Some((idx, pt));
                break;
            }
        }
        let Some((key_idx, pt)) = matched else {
            return Err((CryptoError::AuthFailed.into(), None));
        };
        let psk = &psks[key_idx];

        if pt.len() < 8 {
            return Err((CryptoError::Malformed.into(), None));
        }
        let raw_ts = u64::from_be_bytes(pt[..8].try_into().unwrap());
        if raw_ts > i64::MAX as u64 || raw_ts.abs_diff(now_unix) > MAX_SKEW_SECS {
            return Err((CryptoError::StaleTimestamp.into(), None));
        }
        let Some((versions, peer_caps)) = parse_fields(&pt[8..]) else {
            return Err((CryptoError::Malformed.into(), None));
        };
        if versions.len() != 2 || versions[0] > versions[1] {
            return Err((CryptoError::Malformed.into(), None));
        }

        // Check and record ephC in the replay cache only after full authentication and validation.
        if let Err(err) = self.check_and_record_eph_c(eph_c, now_unix) {
            return Err((err, None));
        }

        let version = versions[1].min(max_version);
        if version < versions[0] || version < min_version {
            // No common version: craft a refusal response (sid = 0, random ephS) and report VersionError.
            let mut none = [0u8; PUB_SIZE];
            OsRng.fill_bytes(&mut none);
            let refusal = build_response(
                psk,
                &eph_c,
                &none,
                now_unix,
                0,
                &[min_version, max_version],
                server_caps,
            )
            .ok();
            return Err((
                VersionError {
                    peer_min: versions[0],
                    peer_max: versions[1],
                    min: min_version,
                    max: max_version,
                }
                .into(),
                refusal,
            ));
        }

        let secret = StaticSecret::random_from_rng(OsRng);
        let eph_s = PublicKey::from(&secret).to_bytes();
        let peer_pub = PublicKey::from(eph_c);
        let dh = secret.diffie_hellman(&peer_pub).to_bytes();

        let sid = random_session_id();
        let session = build_session(
            psk,
            &dh,
            &eph_c,
            &eph_s,
            sid,
            false,
            version,
            server_caps,
            peer_caps,
        );
        let resp = match build_response(psk, &eph_c, &eph_s, now_unix, sid, &[version], server_caps)
        {
            Ok(r) => r,
            Err(err) => return Err((err, None)),
        };
        Ok((key_idx, resp, session))
    }
}

fn build_response(
    psk: &Psk,
    eph_c: &[u8; PUB_SIZE],
    eph_s: &[u8; PUB_SIZE],
    now_unix: u64,
    sid: u32,
    versions: &[u8],
    server_caps: u64,
) -> Result<Vec<u8>> {
    let mut nonce = [0u8; NONCE_SIZE];
    OsRng.fill_bytes(&mut nonce);

    let size = handshake_size();
    let mut pt = vec![0u8; size - HS_RESP_HEAD - TAG_SIZE];
    pt[..8].copy_from_slice(&now_unix.to_be_bytes());
    pt[8..12].copy_from_slice(&sid.to_be_bytes());
    put_fields(&mut pt[12..], versions, server_caps);

    let mut bind = [0u8; PUB_SIZE * 2];
    bind[..PUB_SIZE].copy_from_slice(eph_c);
    bind[PUB_SIZE..].copy_from_slice(eph_s);
    let key = handshake_key(psk, &bind);
    let ct = aead_seal_vec(&key, &nonce, eph_s, &pt)?;

    let mut resp = Vec::with_capacity(size);
    resp.extend_from_slice(eph_s);
    resp.extend_from_slice(&nonce);
    resp.extend_from_slice(&ct);
    Ok(resp)
}

struct SessionState {
    phases: [Option<Arc<PhaseKeys>>; 2],
    send_num: [[u64; MAX_PATHS]; 2],
    windows: [[Option<Box<ReplayWindow>>; MAX_PATHS]; 2],
    upgraded: bool,
    chain: Option<[u8; PSK_SIZE]>,
}

/// Established, thread-safe tsubasa data-plane session.
pub struct Session {
    id: u32,
    version: u8,
    caps: u64,
    peer_caps: u64,
    initiator: bool,
    state: Mutex<SessionState>,
}

impl std::fmt::Debug for Session {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Session")
            .field("id", &self.id)
            .field("version", &self.version)
            .field("caps", &self.caps)
            .field("peer_caps", &self.peer_caps)
            .field("initiator", &self.initiator)
            .finish()
    }
}

impl Session {
    /// A session by a random key that both ends got over another one. That one was as safe from
    /// quantum computers as it gets, so that no upgrade follows.
    pub(crate) fn without_handshake(
        key: &[u8; PSK_SIZE],
        sid: u32,
        initiator: bool,
        version: u8,
        caps: u64,
        peer_caps: u64,
    ) -> Self {
        let psk = Psk::from_raw(*key);
        let none = [0u8; PUB_SIZE];
        let peer_caps = peer_caps & !CAP_PQ;
        build_session(
            &psk, key, &none, &none, sid, initiator, version, caps, peer_caps,
        )
    }

    /// Whether the other end sealed `pkt`. Nothing changes by it.
    pub(crate) fn is_from_peer(&self, pkt: &[u8]) -> bool {
        if pkt.len() < DATA_OVERHEAD || pkt[..4] != self.id.to_be_bytes() {
            return false;
        }
        let ctr = u64::from_be_bytes(pkt[4..HEADER_SIZE].try_into().unwrap());
        let Some(keys) = self.state.lock().phases[usize::from(parse_counter(ctr).0)].clone() else {
            return false;
        };
        keys.recv
            .open_in_place(
                AwsNonce::assume_unique_for_key(nonce_for(ctr)),
                Aad::from(&pkt[..HEADER_SIZE]),
                &mut pkt[HEADER_SIZE..].to_vec(),
            )
            .is_ok()
    }

    /// Returns the random nonzero 4-byte session identifier.
    pub fn id(&self) -> u32 {
        self.id
    }

    /// Returns the capabilities announced by the peer in the handshake.
    pub fn peer_caps(&self) -> u64 {
        self.peer_caps
    }

    /// Reports whether the peer announced any bit in `cap`.
    pub fn peer_announced(&self, cap: u64) -> bool {
        (self.peer_caps & cap) != 0
    }

    /// Returns the capabilities announced by both ends.
    pub fn negotiated_caps(&self) -> u64 {
        self.caps
    }

    /// Reports whether both ends announced every capability bit in `cap`.
    pub fn has_cap(&self, cap: u64) -> bool {
        (self.caps & cap) == cap
    }

    /// Returns the negotiated protocol version.
    pub fn version(&self) -> u8 {
        self.version
    }

    /// Returns the per-packet wire overhead (`sid + counter + tag = 28` bytes).
    pub fn overhead() -> usize {
        DATA_OVERHEAD
    }

    /// Seals `plaintext` on `path`, returning `(counter, wire_packet)`.
    pub fn seal(&self, path: u8, plaintext: &[u8]) -> Result<(u64, Vec<u8>)> {
        let mut out = Vec::with_capacity(plaintext.len() + DATA_OVERHEAD);
        let ctr = self.seal_into(path, plaintext, &mut out)?;
        Ok((ctr, out))
    }

    /// Seals `plaintext` on `path`, clearing and writing the wire packet into `out`.
    /// Returns the full 64-bit wire counter written to the packet header.
    pub fn seal_into(&self, path: u8, plaintext: &[u8], out: &mut Vec<u8>) -> Result<u64> {
        if path as usize >= MAX_PATHS {
            return Err(CryptoError::PathOutOfRange(path).into());
        }

        let (ctr, phase_keys) = {
            let mut st = self.state.lock();
            let ph = usize::from(st.upgraded);
            let Some(keys) = st.phases[ph].clone() else {
                return Err(CryptoError::MissingPhaseKeys(ph).into());
            };
            let num = st.send_num[ph][path as usize];
            if num > NUMBER_MASK {
                return Err(CryptoError::CountersExhausted.into());
            }
            st.send_num[ph][path as usize] = num + 1;
            let ctr = ((ph as u64) << 63) | ((path as u64) << PATH_SHIFT) | num;
            (ctr, keys)
        };

        out.clear();
        out.reserve(HEADER_SIZE + plaintext.len() + TAG_SIZE);
        out.extend_from_slice(&self.id.to_be_bytes());
        out.extend_from_slice(&ctr.to_be_bytes());
        out.extend_from_slice(plaintext);

        let nonce = nonce_for(ctr);
        let aad = [
            out[0], out[1], out[2], out[3], out[4], out[5], out[6], out[7], out[8], out[9],
            out[10], out[11],
        ];
        let tag = phase_keys
            .send
            .seal_in_place_separate_tag(
                AwsNonce::assume_unique_for_key(nonce),
                Aad::from(&aad),
                &mut out[HEADER_SIZE..],
            )
            .map_err(|_| CryptoError::AuthFailed)?;
        out.extend_from_slice(tag.as_ref());
        Ok(ctr)
    }

    /// Authenticates and decrypts a wire data packet, returning `(path, counter, plaintext)`.
    ///
    /// The anti-replay window is mutated **only** after AEAD verification succeeds, so
    /// forged or tampered packets can never pollute the window.
    pub fn open(&self, pkt: &[u8]) -> Result<(u8, u64, Vec<u8>)> {
        let mut buf = pkt.to_vec();
        let (path, ctr, len) = self.open_in_place(&mut buf)?;
        buf.truncate(HEADER_SIZE + len);
        buf.drain(..HEADER_SIZE);
        Ok((path, ctr, buf))
    }

    /// Like [`Session::open`], in place: what was in the packet is behind its header afterwards, so
    /// many bytes as the last value says.
    pub fn open_in_place(&self, pkt: &mut [u8]) -> Result<(u8, u64, usize)> {
        if pkt.len() < DATA_OVERHEAD {
            return Err(CryptoError::ShortPacket.into());
        }
        let sid = u32::from_be_bytes([pkt[0], pkt[1], pkt[2], pkt[3]]);
        if sid != self.id {
            return Err(CryptoError::WrongSession.into());
        }
        let ctr = u64::from_be_bytes(pkt[4..HEADER_SIZE].try_into().unwrap());
        let (upgraded, path, number) = parse_counter(ctr);
        if path as usize >= MAX_PATHS {
            return Err(CryptoError::AuthFailed.into());
        }
        let ph = usize::from(upgraded);

        let phase_keys = {
            let st = self.state.lock();
            match &st.phases[ph] {
                Some(keys) => Arc::clone(keys),
                None => return Err(CryptoError::AuthFailed.into()),
            }
        };

        let nonce = nonce_for(ctr);
        let (header, sealed) = pkt.split_at_mut(HEADER_SIZE);
        let len = phase_keys
            .recv
            .open_in_place(
                AwsNonce::assume_unique_for_key(nonce),
                Aad::from(&*header),
                sealed,
            )
            .map_err(|_| CryptoError::AuthFailed)?
            .len();

        let verdict = {
            let mut st = self.state.lock();
            let slot = &mut st.windows[ph][path as usize];
            let w = slot.get_or_insert_with(|| Box::new(ReplayWindow::new()));
            w.admit(number)
        };
        match verdict {
            ReplayVerdict::Accepted => Ok((path, ctr, len)),
            ReplayVerdict::Duplicate => Err(CryptoError::Replay.into()),
            ReplayVerdict::TooOld => Err(CryptoError::ReplayTooOld.into()),
        }
    }

    /// The counter of the last packet sealed for `path` whose number ends in the
    /// three bytes `low`, if one has gone.
    pub fn sent_counter(&self, path: u8, low: u32) -> Option<u64> {
        let st = self.state.lock();
        let ph = usize::from(st.upgraded);
        let last = st.send_num[ph].get(path as usize)?.checked_sub(1)?;
        let behind = last.wrapping_sub(u64::from(low)) & 0xff_ffff;
        let num = last.checked_sub(behind)?;
        Some(((ph as u64) << 63) | (u64::from(path) << PATH_SHIFT) | num)
    }

    /// Reports whether `ctr` names a packet counter already sealed on `path`.
    pub fn was_sent(&self, path: u8, ctr: u64) -> bool {
        let (upgraded, ctr_path, number) = parse_counter(ctr);
        if ctr_path != path || (path as usize) >= MAX_PATHS {
            return false;
        }
        let st = self.state.lock();
        number < st.send_num[usize::from(upgraded)][path as usize]
    }

    /// Upgrades the session to phase-1 post-quantum keys using the shared secret and transcript.
    pub fn upgrade(&self, shared: &[u8], transcript: &[u8]) -> Result<()> {
        let mut st = self.state.lock();
        let chain = st
            .chain
            .take()
            .ok_or_else(|| anyhow::anyhow!("crypto: the session takes no upgrade"))?;
        let (prk, _) = Hkdf::<Sha256>::extract(Some(&chain), shared);
        let h = Sha256::digest(transcript);
        let mut context = Vec::with_capacity(6 + h.len());
        context.extend_from_slice(b"pq v1|");
        context.extend_from_slice(&h);
        let k = derive_directional_keys(prk.as_slice(), &context, self.initiator);
        st.phases[1] = Some(Arc::new(k));
        st.upgraded = true;
        Ok(())
    }

    /// Reports `(accepted_packets, expected_span)` across all phases and paths.
    pub fn arrived(&self) -> (u64, u64) {
        let st = self.state.lock();
        let mut got = 0u64;
        let mut of = 0u64;
        for phase in &st.windows {
            for win in phase.iter().flatten() {
                if win.init {
                    got += win.got;
                    of += win.last + 1;
                }
            }
        }
        (got, of)
    }

    /// Reports whether the session has been upgraded to phase-1 keys.
    pub fn is_upgraded(&self) -> bool {
        self.state.lock().upgraded
    }

    /// Clears phase-0 keys so packets under initial handshake keys can no longer be sealed or opened.
    pub(crate) fn clear_phase0(&self) {
        self.state.lock().phases[0] = None;
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ReplayVerdict {
    Accepted,
    Duplicate,
    TooOld,
}

/// RFC 6479 sliding ring-buffer anti-replay filter (8128-packet window).
struct ReplayWindow {
    last: u64,
    ring: [u64; REPLAY_RING_BLOCKS],
    init: bool,
    got: u64,
}

impl ReplayWindow {
    fn new() -> Self {
        Self {
            last: 0,
            ring: [0; REPLAY_RING_BLOCKS],
            init: false,
            got: 0,
        }
    }

    fn admit(&mut self, ctr: u64) -> ReplayVerdict {
        let v = self.verdict(ctr);
        if v == ReplayVerdict::Accepted {
            self.got += 1;
        }
        v
    }

    fn verdict(&mut self, ctr: u64) -> ReplayVerdict {
        if !self.init {
            self.init = true;
            self.last = ctr;
            self.mark(ctr);
            return ReplayVerdict::Accepted;
        }
        if ctr > self.last {
            let cur = self.last / REPLAY_BLOCK_BITS;
            let next = ctr / REPLAY_BLOCK_BITS;
            let mut b = cur + 1;
            let mut cleared = 0usize;
            while b <= next && cleared < REPLAY_RING_BLOCKS {
                self.ring[(b as usize) % REPLAY_RING_BLOCKS] = 0;
                b += 1;
                cleared += 1;
            }
            self.last = ctr;
            self.mark(ctr);
            return ReplayVerdict::Accepted;
        }
        if self.last - ctr >= REPLAY_WINDOW {
            return ReplayVerdict::TooOld;
        }
        let slot = &mut self.ring[((ctr / REPLAY_BLOCK_BITS) as usize) % REPLAY_RING_BLOCKS];
        let bit = 1u64 << (ctr % REPLAY_BLOCK_BITS);
        if (*slot & bit) != 0 {
            return ReplayVerdict::Duplicate;
        }
        *slot |= bit;
        ReplayVerdict::Accepted
    }

    fn mark(&mut self, ctr: u64) {
        self.ring[((ctr / REPLAY_BLOCK_BITS) as usize) % REPLAY_RING_BLOCKS] |=
            1u64 << (ctr % REPLAY_BLOCK_BITS);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_psk(seed: u8) -> Psk {
        Psk::from_raw([seed; PSK_SIZE])
    }

    #[test]
    fn psk_derive_deterministic_and_nonempty() {
        let a = Psk::derive("correct horse battery staple").unwrap();
        let b = Psk::derive("correct horse battery staple").unwrap();
        let c = Psk::derive("different password").unwrap();
        assert_eq!(a.as_bytes(), b.as_bytes());
        assert_ne!(a.as_bytes(), c.as_bytes());
        assert_ne!(a.as_bytes(), &[0u8; PSK_SIZE]);
    }

    #[test]
    fn handshake_round_trip_and_data_exchange() {
        let psk = test_psk(0x42);
        let init = client_hello(&psk, CAPABILITIES).unwrap();
        assert!(is_handshake_init(&init.bytes));
        assert!(init.bytes.len() >= HANDSHAKE_MIN_LEN && init.bytes.len() <= HANDSHAKE_MAX_LEN);
        assert_eq!(peek_session_id(&init.bytes), None);

        let cache = ReplayCache::new();
        let server_caps = CAP_PQ | CAP_STREAM;
        let (resp, server) = cache.accept_init(&psk, &init.bytes, server_caps).unwrap();
        assert!(resp.len() >= HANDSHAKE_MIN_LEN && resp.len() <= HANDSHAKE_MAX_LEN);

        let client = init.state.finish(&resp).unwrap();
        assert_eq!(client.id(), server.id());
        assert_ne!(client.id(), 0);
        assert_eq!(client.version(), VERSION);
        assert_eq!(server.version(), VERSION);
        assert_eq!(client.peer_caps(), server_caps);
        assert_eq!(server.peer_caps(), CAPABILITIES);
        assert_eq!(client.negotiated_caps(), CAP_PQ | CAP_STREAM);
        assert_eq!(server.negotiated_caps(), CAP_PQ | CAP_STREAM);

        let (ctr, wire) = client.seal(0, b"hello server").unwrap();
        assert_eq!(ctr, 0);
        assert_eq!(wire.len(), b"hello server".len() + Session::overhead());
        assert_eq!(peek_session_id(&wire), Some(client.id()));
        assert!(!is_handshake_init(&wire));

        let (path, open_ctr, pt) = server.open(&wire).unwrap();
        assert_eq!(path, 0);
        assert_eq!(open_ctr, 0);
        assert_eq!(pt, b"hello server");

        let mut buf = Vec::new();
        let sctr = server.seal_into(3, b"hello client", &mut buf).unwrap();
        let (spath, sopen_ctr, spt) = client.open(&buf).unwrap();
        assert_eq!(spath, 3);
        assert_eq!(sopen_ctr, sctr);
        assert_eq!(parse_counter(sctr), (false, 3, 0));
        assert_eq!(spt, b"hello client");
    }

    #[test]
    fn multi_user_key_matching() {
        let psks = vec![test_psk(1), test_psk(2), test_psk(3)];
        let cache = ReplayCache::new();

        let init = client_hello(&psks[1], CAP_STREAM).unwrap();
        let (idx, resp, server) = cache
            .accept_init_multi(&psks, &init.bytes, CAP_STREAM)
            .unwrap();
        assert_eq!(idx, 1);
        let client = init.state.finish(&resp).unwrap();
        assert_eq!(client.id(), server.id());

        let unknown = client_hello(&test_psk(99), CAP_STREAM).unwrap();
        assert!(
            cache
                .accept_init_multi(&psks, &unknown.bytes, CAP_STREAM)
                .is_err()
        );
    }

    #[test]
    fn handshake_replay_and_timestamp_window() {
        let psk = test_psk(7);
        let cache = ReplayCache::new();
        let now = 1_700_000_000u64;

        let init = client_hello_with_time(&psk, CAP_STREAM, now).unwrap();
        assert!(
            cache
                .accept_init_with_time(&psk, &init.bytes, CAP_STREAM, now)
                .is_ok()
        );
        // Replayed init must be rejected within both skew (±120s) and replay TTL (240s).
        let err = cache
            .accept_init_with_time(&psk, &init.bytes, CAP_STREAM, now + 100)
            .unwrap_err();
        assert!(matches!(
            err.downcast_ref::<CryptoError>(),
            Some(CryptoError::Replay)
        ));

        // Stale timestamp (> ±120s) rejected.
        let stale = client_hello_with_time(&psk, CAP_STREAM, now).unwrap();
        let err = cache
            .accept_init_with_time(&psk, &stale.bytes, CAP_STREAM, now + MAX_SKEW_SECS + 1)
            .unwrap_err();
        assert!(matches!(
            err.downcast_ref::<CryptoError>(),
            Some(CryptoError::StaleTimestamp)
        ));
    }

    #[test]
    fn data_replay_window_reorder_and_too_old() {
        let psk = test_psk(9);
        let cache = ReplayCache::new();
        let init = client_hello(&psk, CAP_STREAM).unwrap();
        let (resp, server) = cache.accept_init(&psk, &init.bytes, CAP_STREAM).unwrap();
        let client = init.state.finish(&resp).unwrap();

        let mut packets = Vec::new();
        for i in 0..=REPLAY_WINDOW + 10 {
            packets.push(client.seal(0, &i.to_be_bytes()).unwrap().1);
        }

        // Hold back packet 10 (inside window after 5000, too old after REPLAY_WINDOW + 10).
        for (i, pkt) in packets.iter().enumerate().take(5001) {
            if i == 10 {
                continue;
            }
            server.open(pkt).unwrap();
        }
        // Deeply reordered packet inside window is accepted once, then rejected as duplicate.
        let (_, ctr, pt) = server.open(&packets[10]).unwrap();
        assert_eq!(ctr, 10);
        assert_eq!(pt, 10u64.to_be_bytes());
        assert!(matches!(
            server
                .open(&packets[10])
                .unwrap_err()
                .downcast_ref::<CryptoError>(),
            Some(CryptoError::Replay)
        ));

        // Advance head past REPLAY_WINDOW from packet 0.
        server.open(&packets[REPLAY_WINDOW as usize + 10]).unwrap();
        assert!(matches!(
            server
                .open(&packets[0])
                .unwrap_err()
                .downcast_ref::<CryptoError>(),
            Some(CryptoError::ReplayTooOld)
        ));
    }

    #[test]
    fn tampered_ciphertext_does_not_mutate_replay_window() {
        let psk = test_psk(11);
        let cache = ReplayCache::new();
        let init = client_hello(&psk, CAP_STREAM).unwrap();
        let (resp, server) = cache.accept_init(&psk, &init.bytes, CAP_STREAM).unwrap();
        let client = init.state.finish(&resp).unwrap();

        let (_, valid) = client.seal(0, b"authentic payload").unwrap();
        let mut tampered = valid.clone();
        let last = tampered.len() - 1;
        tampered[last] ^= 0x01;

        assert!(matches!(
            server
                .open(&tampered)
                .unwrap_err()
                .downcast_ref::<CryptoError>(),
            Some(CryptoError::AuthFailed)
        ));
        // Authentic packet with same counter must still succeed.
        let (_, _, pt) = server.open(&valid).unwrap();
        assert_eq!(pt, b"authentic payload");
    }

    #[test]
    fn version_mismatch_returns_version_error() {
        let psk = test_psk(13);
        let cache = ReplayCache::new();
        let now = unix_now();
        let init = client_hello_versions(&psk, CAP_STREAM, 1, 1, now).unwrap();
        let (err, refusal) = cache
            .accept_init_versions(
                std::slice::from_ref(&psk),
                &init.bytes,
                CAP_STREAM,
                2,
                2,
                now,
            )
            .unwrap_err();
        let ve = err.downcast_ref::<VersionError>().expect("VersionError");
        assert_eq!(ve.peer_min, 1);
        assert_eq!(ve.peer_max, 1);
        assert_eq!(ve.min, 2);
        assert_eq!(ve.max, 2);

        // Responder refusal packet (sid = 0) decodes to VersionError on client side.
        let refusal = refusal.expect("version mismatch must emit sid=0 refusal packet");
        let cerr = init.state.finish_with_time(&refusal, now).unwrap_err();
        let cve = cerr.downcast_ref::<VersionError>().expect("VersionError");
        assert_eq!(cve.peer_min, 2);
        assert_eq!(cve.peer_max, 2);
    }

    #[test]
    fn ring_window_boundary_and_randomized_reference() {
        let mut w = ReplayWindow::new();
        let head = 3 * REPLAY_WINDOW;
        assert_eq!(w.admit(head), ReplayVerdict::Accepted);
        assert_eq!(w.admit(head - (REPLAY_WINDOW - 1)), ReplayVerdict::Accepted);
        assert_eq!(w.admit(head - REPLAY_WINDOW), ReplayVerdict::TooOld);

        // Compare against unbounded reference window using deterministic xorshift stream.
        let mut w = ReplayWindow::new();
        let mut seen = std::collections::HashSet::new();
        let mut ref_init = false;
        let mut ref_last = 0u64;
        let mut base = 1000u64;
        let mut rng = 0x9e3779b97f4a7c15u64;
        let mut next = || {
            rng ^= rng << 13;
            rng ^= rng >> 7;
            rng ^= rng << 17;
            rng
        };
        let mut hist = Vec::new();
        for _ in 0..20_000 {
            let k = next() % 100;
            let ctr = if k < 55 {
                base += 1 + (next() % 3);
                base
            } else if k < 80 {
                let back = next() % (REPLAY_WINDOW + 2000);
                base.saturating_sub(back)
            } else if k < 92 && !hist.is_empty() {
                hist[(next() as usize) % hist.len()]
            } else {
                base += next() % (2 * REPLAY_WINDOW);
                base
            };
            if hist.len() < 1024 {
                hist.push(ctr);
            } else {
                let idx = (next() as usize) % hist.len();
                hist[idx] = ctr;
            }
            let want = if !ref_init {
                ref_init = true;
                ref_last = ctr;
                seen.insert(ctr);
                ReplayVerdict::Accepted
            } else if ctr > ref_last {
                ref_last = ctr;
                seen.insert(ctr);
                ReplayVerdict::Accepted
            } else if ref_last - ctr >= REPLAY_WINDOW {
                ReplayVerdict::TooOld
            } else if seen.contains(&ctr) {
                ReplayVerdict::Duplicate
            } else {
                seen.insert(ctr);
                ReplayVerdict::Accepted
            };
            assert_eq!(w.admit(ctr), want);
        }
    }
}
