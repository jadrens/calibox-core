// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

//! Post-quantum ML-KEM-768 support for `calibox-tsubasa`.
//!
//! Provides both:
//! - The 1-RTT hybrid handshake (`crypto/hybrid.go`), where the ML-KEM-768 encapsulation key
//!   and ciphertext ride inside the carrier's first flight and the session starts upgraded with
//!   phase-0 keys cleared.
//! - The two-step in-session post-quantum exchange (`link/pq.go`), splitting the ML-KEM-768
//!   encapsulation key and ciphertext into GF(2^8) RLNC-protected `KEM` frames of handshake size.

use std::collections::HashSet;
use std::sync::Arc;

use anyhow::{Result, anyhow, ensure};
use aws_lc_rs::kem::{Ciphertext, DecapsulationKey, EncapsulationKey, ML_KEM_768};
use rand::RngCore;
use rand::rngs::OsRng;
use x25519_dalek::{PublicKey, StaticSecret};

use crate::crypto::{
    CAP_PQ, CryptoError, DATA_OVERHEAD, HANDSHAKE_MAX_LEN, HANDSHAKE_MIN_LEN, MAX_SKEW_SECS,
    MIN_VERSION, NONCE_SIZE, PSK_SIZE, PUB_SIZE, Psk, ReplayCache, Session, TAG_SIZE, VERSION,
    VersionError, aead_open_vec, aead_seal_vec, append_hs_fields_with_path,
    handshake_key_with_label, new_session_from_dh, parse_hs_fields_with_path, unix_now_secs,
};
use crate::fec::{self, Repair, SYM_LEN_HDR};

/// Length of an ML-KEM-768 encapsulation key in bytes.
pub const HYBRID_KEM_KEY_SIZE: usize = 1184;
/// Length of an ML-KEM-768 ciphertext in bytes.
pub const HYBRID_KEM_CIPHER_SIZE: usize = 1088;
/// Shortest accepted sealed part of a [`HybridInit`]: `ts(8) + fields(16) + tag(16)`.
pub const HYBRID_INIT_MIN: usize = 8 + 16 + TAG_SIZE;
/// Shortest accepted sealed part of a [`HybridReply`]: `ts(8) + sid(4) + fields(16) + tag(16)`.
pub const HYBRID_REPLY_MIN: usize = 8 + 4 + 16 + TAG_SIZE;

/// Inner frame type byte for `KEM` frames (`internal/frame/frame.go`: `TypeKEM`).
pub const PQ_FRAME_TYPE: u8 = 0x0E;
/// Fixed header size of a `KEM` frame: `type(1) + kind(1) + n(1) + idx(1) + seed(4) + len(1)`.
pub const PQ_KEM_HDR: usize = 9;
/// Minimum plaintext size of a padded `KEM` frame (`HANDSHAKE_MIN_LEN - DATA_OVERHEAD = 100`).
pub const PQ_FRAME_MIN: usize = HANDSHAKE_MIN_LEN - DATA_OVERHEAD;
/// Maximum plaintext size of a padded `KEM` frame (`HANDSHAKE_MAX_LEN - DATA_OVERHEAD = 252`).
pub const PQ_FRAME_MAX: usize = HANDSHAKE_MAX_LEN - DATA_OVERHEAD;
/// Source symbol payload length in bytes (`PQ_FRAME_MIN - PQ_KEM_HDR - SYM_LEN_HDR = 89`).
pub const PQ_SYMBOL: usize = 89;
/// Extra repair symbols generated beyond `n`.
pub const PQ_EXTRA: usize = 8;
/// Number of source symbols needed to carry an ML-KEM-768 encapsulation key (`14`).
pub const PQ_KEY_SYMBOLS: usize = HYBRID_KEM_KEY_SIZE.div_ceil(PQ_SYMBOL);
/// Number of source symbols needed to carry an ML-KEM-768 ciphertext (`13`).
pub const PQ_CIPHER_SYMBOLS: usize = HYBRID_KEM_CIPHER_SIZE.div_ceil(PQ_SYMBOL);

/// `KEM` frame kind: source symbol `index` of `n` of the initiator's encapsulation key.
pub const KEM_KEY_SOURCE: u8 = 1;
/// `KEM` frame kind: GF(2^8) repair symbol over the encapsulation key's `n` sources.
pub const KEM_KEY_REPAIR: u8 = 2;
/// `KEM` frame kind: source symbol `index` of `n` of the responder's ciphertext.
pub const KEM_CIPHER_SOURCE: u8 = 3;
/// `KEM` frame kind: GF(2^8) repair symbol over the ciphertext's `n` sources.
pub const KEM_CIPHER_REPAIR: u8 = 4;
/// `KEM` frame kind: initiator reports holding `n` ciphertext symbols; `index` counts askings.
pub const KEM_HAVE: u8 = 5;

const HYBRID_LABEL: &[u8] = b"tsubasa-hybrid-v1|";
const HYBRID_INIT_LABEL: &[u8] = b"tsubasa-hybrid-v1|init|";
const HYBRID_REPLY_LABEL: &[u8] = b"tsubasa-hybrid-v1|reply|";
const FRAME_TYPE_MASK: u8 = 0x3F;
const PQ_CODED_LEN: usize = PQ_SYMBOL + SYM_LEN_HDR;

fn concat_slices(a: &[u8], b: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(a.len() + b.len());
    out.extend_from_slice(a);
    out.extend_from_slice(b);
    out
}

fn random_session_id() -> u32 {
    loop {
        let sid = OsRng.next_u32();
        if sid != 0 {
            return sid;
        }
    }
}

fn pq_pad_len() -> usize {
    let span = (PQ_FRAME_MAX - PQ_FRAME_MIN + 1) as u64;
    PQ_FRAME_MIN + (OsRng.next_u64() % span) as usize
}

fn initial_flight_len(n: usize) -> usize {
    2 * n + (OsRng.next_u32() as usize % (PQ_EXTRA / 2 + 1))
}

fn hybrid_init_key(psk: &Psk, eph_c: &[u8; PUB_SIZE]) -> [u8; PSK_SIZE] {
    handshake_key_with_label(psk, HYBRID_INIT_LABEL, eph_c)
}

fn hybrid_reply_key(psk: &Psk, eph_c: &[u8; PUB_SIZE], eph_s: &[u8; PUB_SIZE]) -> [u8; PSK_SIZE] {
    let mut ctx = [0u8; PUB_SIZE * 2];
    ctx[..PUB_SIZE].copy_from_slice(eph_c);
    ctx[PUB_SIZE..].copy_from_slice(eph_s);
    handshake_key_with_label(psk, HYBRID_REPLY_LABEL, &ctx)
}

#[allow(clippy::too_many_arguments)]
fn hybrid_session(
    psk: &Psk,
    dh: &[u8; 32],
    eph_c: &[u8; PUB_SIZE],
    eph_s: &[u8; PUB_SIZE],
    sid: u32,
    initiator: bool,
    version: u8,
    mine: u64,
    peer: u64,
    shared: &[u8],
    kem_key: &[u8],
    kem_cipher: &[u8],
) -> Result<Session> {
    let session = new_session_from_dh(
        psk,
        dh,
        eph_c,
        eph_s,
        sid,
        initiator,
        version,
        mine | CAP_PQ,
        peer | CAP_PQ,
    )?;
    let mut transcript = Vec::with_capacity(HYBRID_LABEL.len() + kem_key.len() + kem_cipher.len());
    transcript.extend_from_slice(HYBRID_LABEL);
    transcript.extend_from_slice(kem_key);
    transcript.extend_from_slice(kem_cipher);
    session.upgrade(shared, &transcript)?;
    session.clear_phase0();
    Ok(session)
}

/// Initiator's 1-RTT hybrid handshake message.
#[derive(Clone, Debug)]
pub struct HybridInit {
    pub x25519: [u8; 32],
    pub kem_key: Vec<u8>,
    pub nonce: [u8; 12],
    pub sealed: Vec<u8>,
}

/// Responder's 1-RTT hybrid handshake reply.
#[derive(Clone, Debug)]
pub struct HybridReply {
    pub x25519: [u8; 32],
    pub kem_cipher: Vec<u8>,
    pub nonce: [u8; 12],
    pub sealed: Vec<u8>,
}

/// Names a further path of an existing session opened via a hybrid `PathJoin` handshake.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PathJoin {
    pub sid: u32,
    pub path: u8,
}

/// Result of accepting a hybrid handshake init: either a new session or a path join.
pub enum HybridAccept {
    Session {
        user_idx: usize,
        reply: HybridReply,
        session: Box<Session>,
    },
    PathJoin {
        user_idx: usize,
        reply: HybridReply,
        join: PathJoin,
    },
}

/// Initiator state for a single 1-RTT ML-KEM-768 + X25519 hybrid handshake.
pub struct HybridInitiator {
    psk: Psk,
    secret: StaticSecret,
    eph_c: [u8; PUB_SIZE],
    dk: DecapsulationKey,
    ek: Vec<u8>,
    min_version: u8,
    max_version: u8,
    caps: u64,
    path_join: Option<PathJoin>,
}

impl HybridInitiator {
    /// Generates ephemeral X25519 + ML-KEM-768 keys and builds a minimum-length [`HybridInit`].
    pub fn new(psk: &Psk, caps: u64) -> Result<(Self, HybridInit)> {
        Self::new_with_len(psk, caps, HYBRID_INIT_MIN)
    }

    /// Generates ephemeral X25519 + ML-KEM-768 keys and builds a [`HybridInit`] whose `sealed`
    /// field is padded to `sealed_len` bytes (at least [`HYBRID_INIT_MIN`]).
    pub fn new_with_len(psk: &Psk, caps: u64, sealed_len: usize) -> Result<(Self, HybridInit)> {
        Self::new_with_len_and_path(psk, caps, sealed_len, None)
    }

    /// Generates ephemeral X25519 + ML-KEM-768 keys and builds a [`HybridInit`] for joining
    /// an extra `path` of an existing session `sid` (`fieldPath = 3`).
    pub fn new_for_path(
        psk: &Psk,
        caps: u64,
        sealed_len: usize,
        join: PathJoin,
    ) -> Result<(Self, HybridInit)> {
        Self::new_with_len_and_path(psk, caps, sealed_len, Some(join))
    }

    fn new_with_len_and_path(
        psk: &Psk,
        caps: u64,
        sealed_len: usize,
        path_join: Option<PathJoin>,
    ) -> Result<(Self, HybridInit)> {
        Self::new_inner(psk, caps, sealed_len, path_join, (MIN_VERSION, VERSION))
    }

    #[cfg(test)]
    pub(crate) fn new_with_versions_for_test(
        psk: &Psk,
        caps: u64,
        sealed_len: usize,
        versions: (u8, u8),
    ) -> Result<(Self, HybridInit)> {
        Self::new_inner(psk, caps, sealed_len, None, versions)
    }

    fn new_inner(
        psk: &Psk,
        caps: u64,
        sealed_len: usize,
        path_join: Option<PathJoin>,
        (min_ver, max_ver): (u8, u8),
    ) -> Result<(Self, HybridInit)> {
        let min_len = if path_join.is_some() {
            HYBRID_INIT_MIN + 7
        } else {
            HYBRID_INIT_MIN
        };
        ensure!(
            sealed_len >= min_len,
            "crypto: hybrid init shorter than its fields"
        );
        let secret = StaticSecret::random_from_rng(OsRng);
        let eph_c = PublicKey::from(&secret).to_bytes();
        let dk = DecapsulationKey::generate(&ML_KEM_768)
            .map_err(|_| anyhow!("pq: ML-KEM-768 keygen failed"))?;
        let ek_obj = dk
            .encapsulation_key()
            .map_err(|_| anyhow!("pq: ML-KEM-768 encapsulation key failed"))?;
        let ek = ek_obj
            .key_bytes()
            .map_err(|_| anyhow!("pq: ML-KEM-768 encapsulation key bytes failed"))?
            .as_ref()
            .to_vec();
        ensure!(
            ek.len() == HYBRID_KEM_KEY_SIZE,
            "pq: unexpected ML-KEM-768 encapsulation key length: {}",
            ek.len()
        );

        let key = hybrid_init_key(psk, &eph_c);
        let mut nonce = [0u8; NONCE_SIZE];
        OsRng.fill_bytes(&mut nonce);

        let pt_len = sealed_len - TAG_SIZE;
        let mut pt = Vec::with_capacity(pt_len);
        pt.extend_from_slice(&unix_now_secs().to_be_bytes());
        append_hs_fields_with_path(
            &mut pt,
            &[min_ver, max_ver],
            caps,
            path_join.map(|j| (j.sid, j.path)),
        );
        ensure!(pt.len() <= pt_len, "crypto: hybrid init fields overflow");
        pt.resize(pt_len, 0);

        let aad = concat_slices(&eph_c, &ek);
        let sealed = aead_seal_vec(&key, &nonce, &aad, &pt)?;

        let init = HybridInit {
            x25519: eph_c,
            kem_key: ek.clone(),
            nonce,
            sealed,
        };
        let state = Self {
            psk: psk.clone(),
            secret,
            eph_c,
            dk,
            ek,
            min_version: min_ver,
            max_version: max_ver,
            caps,
            path_join,
        };
        Ok((state, init))
    }

    pub(crate) fn can_open(&self, reply: &HybridReply) -> bool {
        match self.verify_reply(reply) {
            Ok(_) => true,
            Err(err) => !matches!(
                err.downcast_ref::<CryptoError>(),
                Some(CryptoError::AuthFailed | CryptoError::ShortPacket)
            ),
        }
    }

    fn verify_reply(&self, reply: &HybridReply) -> Result<(u32, u8, u64)> {
        if reply.kem_cipher.len() != HYBRID_KEM_CIPHER_SIZE || reply.sealed.len() < HYBRID_REPLY_MIN
        {
            return Err(CryptoError::ShortPacket.into());
        }
        let key = hybrid_reply_key(&self.psk, &self.eph_c, &reply.x25519);
        let aad = concat_slices(&reply.x25519, &reply.kem_cipher);
        let pt = aead_open_vec(&key, &reply.nonce, &aad, &reply.sealed)?;
        if pt.len() < 12 {
            return Err(CryptoError::Malformed.into());
        }

        let raw_ts = u64::from_be_bytes(pt[..8].try_into().unwrap());
        let now = unix_now_secs();
        if raw_ts > i64::MAX as u64 || raw_ts.abs_diff(now) > MAX_SKEW_SECS {
            return Err(CryptoError::StaleTimestamp.into());
        }

        let sid = u32::from_be_bytes(pt[8..12].try_into().unwrap());
        let (versions, peer_caps, _) =
            parse_hs_fields_with_path(&pt[12..]).ok_or(CryptoError::Malformed)?;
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
        Ok((sid, versions[0], peer_caps))
    }

    /// Authenticates `reply` for a `PathJoin` handshake without allocating a session.
    ///
    /// The session number in it says nothing: upstream answers with that of a session which it
    /// then throws away, not with the one that the path is of.
    pub fn finish_path(self, reply: &HybridReply) -> Result<()> {
        ensure!(self.path_join.is_some(), "pq: not a path-join handshake");
        self.verify_reply(reply).map(drop)
    }

    /// Authenticates `reply`, derives the hybrid keys, and returns an upgraded [`Session`] with
    /// phase-0 keys cleared.
    pub fn finish(self, reply: &HybridReply) -> Result<Session> {
        let (sid, version, peer_caps) = self.verify_reply(reply)?;
        let peer_pub = PublicKey::from(reply.x25519);
        let dh = self.secret.diffie_hellman(&peer_pub).to_bytes();
        let shared = self
            .dk
            .decapsulate(Ciphertext::from(reply.kem_cipher.as_slice()))
            .map_err(|_| CryptoError::AuthFailed)?;

        hybrid_session(
            &self.psk,
            &dh,
            &self.eph_c,
            &reply.x25519,
            sid,
            true,
            version,
            self.caps,
            peer_caps,
            shared.as_ref(),
            &self.ek,
            &reply.kem_cipher,
        )
    }
}

#[allow(clippy::too_many_arguments)]
fn seal_hybrid_reply(
    psk: &Psk,
    eph_c: &[u8; PUB_SIZE],
    eph_s: [u8; PUB_SIZE],
    kem_cipher: Vec<u8>,
    now_unix: u64,
    sid: u32,
    versions: &[u8],
    server_caps: u64,
    reply_sealed_len: usize,
) -> Result<HybridReply> {
    let mut nonce = [0u8; NONCE_SIZE];
    OsRng.fill_bytes(&mut nonce);

    let pt_len = reply_sealed_len - TAG_SIZE;
    let mut pt = Vec::with_capacity(pt_len);
    pt.extend_from_slice(&now_unix.to_be_bytes());
    pt.extend_from_slice(&sid.to_be_bytes());
    append_hs_fields_with_path(&mut pt, versions, server_caps, None);
    ensure!(pt.len() <= pt_len, "crypto: hybrid reply fields overflow");
    pt.resize(pt_len, 0);

    let key = hybrid_reply_key(psk, eph_c, &eph_s);
    let aad = concat_slices(&eph_s, &kem_cipher);
    let sealed = aead_seal_vec(&key, &nonce, &aad, &pt)?;

    Ok(HybridReply {
        x25519: eph_s,
        kem_cipher,
        nonce,
        sealed,
    })
}

/// Validates a [`HybridInit`] against multiple PSKs, supporting both new sessions and `PathJoin`
/// (`fieldPath = 3`) handshakes, and emitting an optional `sid = 0` version refusal reply.
pub fn accept_hybrid_init_multi_or_path(
    cache: &ReplayCache,
    psks: &[Psk],
    init: &HybridInit,
    server_caps: u64,
    reply_sealed_len: usize,
) -> std::result::Result<HybridAccept, (anyhow::Error, Option<(usize, HybridReply)>)> {
    if init.kem_key.len() != HYBRID_KEM_KEY_SIZE || init.sealed.len() < HYBRID_INIT_MIN {
        return Err((CryptoError::ShortPacket.into(), None));
    }
    if reply_sealed_len < HYBRID_REPLY_MIN {
        return Err((
            anyhow!("crypto: hybrid reply shorter than its fields"),
            None,
        ));
    }

    let aad = concat_slices(&init.x25519, &init.kem_key);
    let mut matched: Option<(usize, Vec<u8>)> = None;
    for (idx, psk) in psks.iter().enumerate() {
        let key = hybrid_init_key(psk, &init.x25519);
        if let Ok(pt) = aead_open_vec(&key, &init.nonce, &aad, &init.sealed) {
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
    let now = unix_now_secs();
    let raw_ts = u64::from_be_bytes(pt[..8].try_into().unwrap());
    if raw_ts > i64::MAX as u64 || raw_ts.abs_diff(now) > MAX_SKEW_SECS {
        return Err((CryptoError::StaleTimestamp.into(), None));
    }
    let Some((versions, peer_caps, path_join)) = parse_hs_fields_with_path(&pt[8..]) else {
        return Err((CryptoError::Malformed.into(), None));
    };
    if versions.len() != 2 || versions[0] > versions[1] {
        return Err((CryptoError::Malformed.into(), None));
    }

    if let Err(err) = cache.check_and_record_eph_c(init.x25519, now) {
        return Err((err, None));
    }

    let ek = match EncapsulationKey::new(&ML_KEM_768, &init.kem_key) {
        Ok(ek) => ek,
        Err(_) => return Err((CryptoError::Malformed.into(), None)),
    };
    let (ct, shared) = match ek.encapsulate() {
        Ok(pair) => pair,
        Err(_) => return Err((CryptoError::Malformed.into(), None)),
    };
    let ct_bytes = ct.as_ref().to_vec();

    let version = versions[1].min(VERSION);
    if version < versions[0] || version < MIN_VERSION {
        let mut eph_s = [0u8; PUB_SIZE];
        OsRng.fill_bytes(&mut eph_s);
        let refusal = seal_hybrid_reply(
            psk,
            &init.x25519,
            eph_s,
            ct_bytes,
            now,
            0,
            &[MIN_VERSION, VERSION],
            server_caps,
            reply_sealed_len,
        )
        .ok();
        return Err((
            VersionError {
                peer_min: versions[0],
                peer_max: versions[1],
                min: MIN_VERSION,
                max: VERSION,
            }
            .into(),
            refusal.map(|r| (key_idx, r)),
        ));
    }

    let secret = StaticSecret::random_from_rng(OsRng);
    let eph_s = PublicKey::from(&secret).to_bytes();

    if let Some((sid, path)) = path_join {
        let reply = match seal_hybrid_reply(
            psk,
            &init.x25519,
            eph_s,
            ct_bytes,
            now,
            sid,
            &[version],
            server_caps,
            reply_sealed_len,
        ) {
            Ok(r) => r,
            Err(err) => return Err((err, None)),
        };
        return Ok(HybridAccept::PathJoin {
            user_idx: key_idx,
            reply,
            join: PathJoin { sid, path },
        });
    }

    let peer_pub = PublicKey::from(init.x25519);
    let dh = secret.diffie_hellman(&peer_pub).to_bytes();

    let sid = random_session_id();
    let session = match hybrid_session(
        psk,
        &dh,
        &init.x25519,
        &eph_s,
        sid,
        false,
        version,
        server_caps,
        peer_caps,
        shared.as_ref(),
        &init.kem_key,
        &ct_bytes,
    ) {
        Ok(s) => s,
        Err(err) => return Err((err, None)),
    };
    let reply = match seal_hybrid_reply(
        psk,
        &init.x25519,
        eph_s,
        ct_bytes,
        now,
        sid,
        &[version],
        server_caps,
        reply_sealed_len,
    ) {
        Ok(r) => r,
        Err(err) => return Err((err, None)),
    };
    Ok(HybridAccept::Session {
        user_idx: key_idx,
        reply,
        session: Box::new(session),
    })
}

/// Validates a [`HybridInit`] against multiple PSKs and returns `(key_index, reply, session)`.
///
/// The returned session is immediately upgraded with the ML-KEM-768 shared secret and has its
/// phase-0 keys cleared.
pub fn accept_hybrid_init_multi(
    cache: &ReplayCache,
    psks: &[Psk],
    init: &HybridInit,
    server_caps: u64,
    reply_sealed_len: usize,
) -> Result<(usize, HybridReply, Session)> {
    match accept_hybrid_init_multi_or_path(cache, psks, init, server_caps, reply_sealed_len) {
        Ok(HybridAccept::Session {
            user_idx,
            reply,
            session,
        }) => Ok((user_idx, reply, *session)),
        Ok(HybridAccept::PathJoin { .. }) => Err(CryptoError::Malformed.into()),
        Err((err, _)) => Err(err),
    }
}

/// Validates a [`HybridInit`] against a single PSK and returns `(reply, session)`.
pub fn accept_hybrid_init(
    cache: &ReplayCache,
    psk: &Psk,
    init: &HybridInit,
    server_caps: u64,
    reply_sealed_len: usize,
) -> Result<(HybridReply, Session)> {
    let (_, reply, session) = accept_hybrid_init_multi(
        cache,
        std::slice::from_ref(psk),
        init,
        server_caps,
        reply_sealed_len,
    )?;
    Ok((reply, session))
}

/// Decoded `KEM` inner frame carrying one symbol or a `KEM_HAVE` count.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KemFrame {
    pub kind: u8,
    pub n: u8,
    pub index: u8,
    pub seed: u32,
    pub data: Vec<u8>,
}

impl KemFrame {
    /// Encodes this frame and zero-pads it to a random length in [`PQ_FRAME_MIN`]..=[`PQ_FRAME_MAX`].
    pub fn encode(&self) -> Vec<u8> {
        let len = self.data.len().min(u8::MAX as usize);
        let need = PQ_KEM_HDR + len;
        let pad_to = pq_pad_len().max(need);
        let mut out = Vec::with_capacity(pad_to);
        out.push(PQ_FRAME_TYPE);
        out.push(self.kind);
        out.push(self.n);
        out.push(self.index);
        out.extend_from_slice(&self.seed.to_be_bytes());
        out.push(len as u8);
        out.extend_from_slice(&self.data[..len]);
        out.resize(pad_to, 0);
        out
    }

    /// Encodes this frame and zero-pads it to at least `pad_to` bytes.
    pub fn encode_padded(&self, pad_to: usize) -> Result<Vec<u8>> {
        ensure!(
            self.data.len() <= u8::MAX as usize,
            "pq: KEM frame data exceeds 255 bytes"
        );
        let need = PQ_KEM_HDR + self.data.len();
        let total = pad_to.max(need);
        let mut out = Vec::with_capacity(total);
        out.push(PQ_FRAME_TYPE);
        out.push(self.kind);
        out.push(self.n);
        out.push(self.index);
        out.extend_from_slice(&self.seed.to_be_bytes());
        out.push(self.data.len() as u8);
        out.extend_from_slice(&self.data);
        out.resize(total, 0);
        Ok(out)
    }

    /// Decodes a `KEM` frame from a plaintext frame body (ignoring upper flag bits on byte 0).
    pub fn decode(body: &[u8]) -> Option<Self> {
        if body.len() < PQ_KEM_HDR || (body[0] & FRAME_TYPE_MASK) != PQ_FRAME_TYPE {
            return None;
        }
        let data_len = body[8] as usize;
        if PQ_KEM_HDR + data_len > body.len() {
            return None;
        }
        let seed = u32::from_be_bytes(body[4..8].try_into().ok()?);
        Some(Self {
            kind: body[1],
            n: body[2],
            index: body[3],
            seed,
            data: body[PQ_KEM_HDR..PQ_KEM_HDR + data_len].to_vec(),
        })
    }
}

struct PqSender {
    frames: Vec<KemFrame>,
    n: usize,
    next: usize,
}

impl PqSender {
    fn new(blob: &[u8], source: u8, repair: u8) -> Self {
        let n = blob.len().div_ceil(PQ_SYMBOL);
        let mut padded = vec![0u8; n * PQ_SYMBOL];
        padded[..blob.len()].copy_from_slice(blob);

        let mut frames = Vec::with_capacity(2 * n + PQ_EXTRA);
        let src_slices: Vec<&[u8]> = (0..n)
            .map(|i| &padded[i * PQ_SYMBOL..(i + 1) * PQ_SYMBOL])
            .collect();
        for (i, &src) in src_slices.iter().enumerate() {
            frames.push(KemFrame {
                kind: source,
                n: n as u8,
                index: i as u8,
                seed: 0,
                data: src.to_vec(),
            });
        }
        for rep in fec::encode_symbols_xorshift(&src_slices, n + PQ_EXTRA) {
            frames.push(KemFrame {
                kind: repair,
                n: n as u8,
                index: 0,
                seed: rep.seed,
                data: rep.coded,
            });
        }
        Self { frames, n, next: 0 }
    }

    fn take(&mut self, count: usize) -> Vec<KemFrame> {
        let mut out = Vec::with_capacity(count);
        for _ in 0..count {
            out.push(self.frames[self.next % self.frames.len()].clone());
            self.next += 1;
        }
        out
    }
}

struct PqReceiver {
    n: usize,
    size: usize,
    source: u8,
    repair: u8,
    got: Vec<Option<Vec<u8>>>,
    repairs: Vec<Repair>,
    seen_seeds: HashSet<u32>,
    done: bool,
}

impl PqReceiver {
    fn new(size: usize, source: u8, repair: u8) -> Self {
        let n = size.div_ceil(PQ_SYMBOL);
        Self {
            n,
            size,
            source,
            repair,
            got: vec![None; n],
            repairs: Vec::new(),
            seen_seeds: HashSet::new(),
            done: false,
        }
    }

    fn got_count(&self) -> usize {
        self.got.iter().filter(|s| s.is_some()).count()
    }

    fn add(&mut self, f: &KemFrame) -> bool {
        if f.n as usize != self.n || self.done {
            return self.done;
        }
        if f.kind == self.source {
            let idx = f.index as usize;
            if f.data.len() != PQ_SYMBOL || idx >= self.n {
                return false;
            }
            if self.got[idx].is_none() {
                self.got[idx] = Some(f.data.clone());
            }
        } else if f.kind == self.repair {
            if f.data.len() != PQ_CODED_LEN {
                return false;
            }
            if self.seen_seeds.insert(f.seed) {
                self.repairs.push(Repair {
                    seed: f.seed,
                    coded: f.data.clone(),
                });
            }
        } else {
            return false;
        }

        let count = self.got_count();
        if count == self.n {
            self.done = true;
            return true;
        }
        if count + self.repairs.len() >= self.n {
            let have: Vec<Option<&[u8]>> = self.got.iter().map(|s| s.as_deref()).collect();
            if let Some(recovered) = fec::rebuild_xorshift(&have, &self.repairs, PQ_CODED_LEN) {
                for (idx, payload) in recovered {
                    if idx < self.n && payload.len() == PQ_SYMBOL {
                        self.got[idx] = Some(payload);
                    }
                }
                if self.got_count() == self.n {
                    self.done = true;
                }
            }
        }
        self.done
    }

    fn held(&self) -> usize {
        if self.done {
            self.n
        } else {
            (self.got_count() + self.seen_seeds.len()).min(self.n.saturating_sub(1))
        }
    }

    fn blob(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(self.n * PQ_SYMBOL);
        for sym in self.got.iter().flatten() {
            out.extend_from_slice(sym);
        }
        out.truncate(self.size);
        out
    }
}

/// Initiator state machine for the two-step in-session ML-KEM-768 upgrade exchange.
pub struct PqInitiator {
    session: Arc<Session>,
    dk: Option<DecapsulationKey>,
    key: Vec<u8>,
    out: PqSender,
    in_rx: PqReceiver,
    tries: u8,
    done: bool,
}

impl PqInitiator {
    /// Generates an ephemeral ML-KEM-768 keypair bound to `session`.
    pub fn new(session: Arc<Session>) -> Result<Self> {
        let dk = DecapsulationKey::generate(&ML_KEM_768)
            .map_err(|_| anyhow!("pq: ML-KEM-768 keygen failed"))?;
        let ek_obj = dk
            .encapsulation_key()
            .map_err(|_| anyhow!("pq: ML-KEM-768 encapsulation key failed"))?;
        let key = ek_obj
            .key_bytes()
            .map_err(|_| anyhow!("pq: ML-KEM-768 encapsulation key bytes failed"))?
            .as_ref()
            .to_vec();
        ensure!(
            key.len() == HYBRID_KEM_KEY_SIZE,
            "pq: unexpected ML-KEM-768 encapsulation key length: {}",
            key.len()
        );
        let out = PqSender::new(&key, KEM_KEY_SOURCE, KEM_KEY_REPAIR);
        let in_rx = PqReceiver::new(HYBRID_KEM_CIPHER_SIZE, KEM_CIPHER_SOURCE, KEM_CIPHER_REPAIR);
        Ok(Self {
            session,
            dk: Some(dk),
            key,
            out,
            in_rx,
            tries: 0,
            done: false,
        })
    }

    /// Returns the initial flight of encapsulation key source and repair symbols.
    pub fn initial_frames(&mut self) -> Vec<KemFrame> {
        if self.done {
            return Vec::new();
        }
        self.out.take(initial_flight_len(self.out.n))
    }

    /// Processes an incoming `KEM` frame from the responder. Returns `Ok(true)` when the
    /// session transitions to phase-1 post-quantum keys.
    pub fn on_frame(&mut self, f: &KemFrame) -> Result<bool> {
        if self.done || (f.kind != KEM_CIPHER_SOURCE && f.kind != KEM_CIPHER_REPAIR) {
            return Ok(false);
        }
        if !self.in_rx.add(f) {
            return Ok(false);
        }
        let ct = self.in_rx.blob();
        let dk = self
            .dk
            .take()
            .ok_or_else(|| anyhow!("pq: decapsulation key already consumed"))?;
        let shared = dk
            .decapsulate(Ciphertext::from(ct.as_slice()))
            .map_err(|_| anyhow!("pq: ML-KEM-768 decapsulate failed"))?;
        let transcript = concat_slices(&self.key, &ct);
        self.session.upgrade(shared.as_ref(), &transcript)?;
        self.done = true;
        Ok(true)
    }

    /// Returns a phase-1 confirmation `FRAME_NONE` signal (`true`) if the initiator should
    /// notify the responder that phase-0 `KEM` replies may be released (matches `link/pq.go:363`).
    pub fn should_confirm_upgrade(&self) -> bool {
        self.done
    }

    /// Timer hook: while not upgraded, re-emits encapsulation key symbols if nothing from the
    /// ciphertext has arrived, followed by a `KEM_HAVE` count.
    pub fn on_tick(&mut self) -> Vec<KemFrame> {
        if self.done {
            return Vec::new();
        }
        let held = self.in_rx.held();
        let mut frames = if held == 0 {
            self.out.take(self.out.n.div_ceil(2))
        } else {
            Vec::new()
        };
        self.tries = self.tries.wrapping_add(1);
        frames.push(KemFrame {
            kind: KEM_HAVE,
            n: held as u8,
            index: self.tries,
            seed: 0,
            data: Vec::new(),
        });
        frames
    }

    /// Reports whether the session has been upgraded to phase-1 keys.
    pub fn is_done(&self) -> bool {
        self.done
    }
}

/// Responder state machine for the two-step in-session ML-KEM-768 upgrade exchange.
pub struct PqResponder {
    session: Arc<Session>,
    in_rx: PqReceiver,
    out: Option<PqSender>,
    answered: HashSet<u8>,
    done: bool,
}

impl PqResponder {
    /// Creates a responder state machine bound to `session`.
    pub fn new(session: Arc<Session>) -> Self {
        Self {
            session,
            in_rx: PqReceiver::new(HYBRID_KEM_KEY_SIZE, KEM_KEY_SOURCE, KEM_KEY_REPAIR),
            out: None,
            answered: HashSet::new(),
            done: false,
        }
    }

    /// Processes an incoming `KEM` frame from the initiator, returning `(reply_frames, just_upgraded)`.
    pub fn on_frame(&mut self, f: &KemFrame) -> Result<(Vec<KemFrame>, bool)> {
        match f.kind {
            KEM_KEY_SOURCE | KEM_KEY_REPAIR => {
                if self.done || !self.in_rx.add(f) {
                    return Ok((Vec::new(), false));
                }
                let key = self.in_rx.blob();
                let ek = EncapsulationKey::new(&ML_KEM_768, &key)
                    .map_err(|_| anyhow!("pq: invalid ML-KEM-768 encapsulation key"))?;
                let (ct, shared) = ek
                    .encapsulate()
                    .map_err(|_| anyhow!("pq: ML-KEM-768 encapsulate failed"))?;
                let ct_bytes = ct.as_ref();
                let transcript = concat_slices(&key, ct_bytes);
                self.session.upgrade(shared.as_ref(), &transcript)?;

                let mut out = PqSender::new(ct_bytes, KEM_CIPHER_SOURCE, KEM_CIPHER_REPAIR);
                let reply = out.take(initial_flight_len(out.n));
                self.out = Some(out);
                self.done = true;
                Ok((reply, true))
            }
            KEM_HAVE => {
                if !self.done || self.answered.contains(&f.index) {
                    return Ok((Vec::new(), false));
                }
                let Some(out) = self.out.as_mut() else {
                    return Ok((Vec::new(), false));
                };
                self.answered.insert(f.index);
                let missing = out.n.saturating_sub(f.n as usize);
                if missing == 0 {
                    return Ok((Vec::new(), false));
                }
                Ok((out.take(missing + 2), false))
            }
            _ => Ok((Vec::new(), false)),
        }
    }

    /// Reports whether the session has been upgraded to phase-1 keys.
    pub fn is_done(&self) -> bool {
        self.done
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::{CAPABILITIES, client_hello, parse_counter};

    fn test_psk(seed: u8) -> Psk {
        Psk::from_raw([seed; PSK_SIZE])
    }

    #[test]
    fn a_path_opens_whatever_session_number_the_answer_has() {
        let psk = test_psk(0x25);
        let join = PathJoin { sid: 7, path: 1 };
        let (client, init) = HybridInitiator::new_for_path(&psk, CAPABILITIES, 400, join).unwrap();
        // As upstream answers: with the number of a session made for this and thrown away.
        let eph_s = PublicKey::from(&StaticSecret::random_from_rng(OsRng)).to_bytes();
        let reply = seal_hybrid_reply(
            &psk,
            &init.x25519,
            eph_s,
            vec![0; HYBRID_KEM_CIPHER_SIZE],
            unix_now_secs(),
            8,
            &[VERSION],
            CAPABILITIES,
            HYBRID_REPLY_MIN,
        )
        .unwrap();
        client.finish_path(&reply).unwrap();
    }

    #[test]
    fn two_step_pq_exchange_with_30_percent_loss() {
        let psk = test_psk(0x24);
        let cache = ReplayCache::new();
        let init = client_hello(&psk, CAPABILITIES).unwrap();
        let (resp, server_sess) = cache.accept_init(&psk, &init.bytes, CAPABILITIES).unwrap();
        let client_sess = init.state.finish(&resp).unwrap();

        let client_sess = Arc::new(client_sess);
        let server_sess = Arc::new(server_sess);
        let mut pq_c = PqInitiator::new(Arc::clone(&client_sess)).unwrap();
        let mut pq_s = PqResponder::new(Arc::clone(&server_sess));

        let mut rng = 0x517c_c1b7_2722_0a95u64;
        let mut keep = || {
            rng ^= rng << 13;
            rng ^= rng >> 7;
            rng ^= rng << 17;
            (rng % 100) >= 30
        };

        let mut c2s = pq_c.initial_frames();
        let mut s2c = Vec::new();
        let mut rounds = 0usize;

        while !(pq_c.is_done() && pq_s.is_done()) {
            assert!(rounds < 32, "two-step PQ exchange did not converge");
            rounds += 1;

            let mut next_s2c = Vec::new();
            for frame in c2s.drain(..) {
                let wire = frame.encode();
                assert!(wire.len() >= PQ_FRAME_MIN && wire.len() <= PQ_FRAME_MAX);
                let decoded = KemFrame::decode(&wire).expect("valid KEM frame");
                assert_eq!(decoded, frame);
                if keep() {
                    let (reply, _) = pq_s.on_frame(&decoded).unwrap();
                    next_s2c.extend(reply);
                }
            }
            s2c.extend(next_s2c);

            for frame in s2c.drain(..) {
                let wire = frame.encode();
                assert!(wire.len() >= PQ_FRAME_MIN && wire.len() <= PQ_FRAME_MAX);
                let decoded = KemFrame::decode(&wire).expect("valid KEM frame");
                assert_eq!(decoded, frame);
                if keep() {
                    pq_c.on_frame(&decoded).unwrap();
                }
            }

            if !pq_c.is_done() {
                c2s.extend(pq_c.on_tick());
            }
        }

        assert!(client_sess.is_upgraded());
        assert!(server_sess.is_upgraded());

        let (ctr_c, pkt_c) = client_sess.seal(0, b"pq phase1 c2s").unwrap();
        assert!(parse_counter(ctr_c).0, "expected upgraded phase-1 counter");
        let (_, _, pt_c) = server_sess.open(&pkt_c).unwrap();
        assert_eq!(pt_c, b"pq phase1 c2s");

        let (ctr_s, pkt_s) = server_sess.seal(2, b"pq phase1 s2c").unwrap();
        assert!(parse_counter(ctr_s).0, "expected upgraded phase-1 counter");
        let (path_s, _, pt_s) = client_sess.open(&pkt_s).unwrap();
        assert_eq!(path_s, 2);
        assert_eq!(pt_s, b"pq phase1 s2c");
    }

    #[test]
    fn hybrid_handshake_round_trip_and_phase0_cleared() {
        let psk = test_psk(0x55);
        let cache = ReplayCache::new();
        let (init_state, init_msg) = HybridInitiator::new_with_len(&psk, CAPABILITIES, 96).unwrap();
        assert_eq!(init_msg.kem_key.len(), HYBRID_KEM_KEY_SIZE);
        assert_eq!(init_msg.sealed.len(), 96);

        let (reply, server_sess) =
            accept_hybrid_init(&cache, &psk, &init_msg, CAPABILITIES, 112).unwrap();
        assert_eq!(reply.kem_cipher.len(), HYBRID_KEM_CIPHER_SIZE);
        assert_eq!(reply.sealed.len(), 112);

        let client_sess = init_state.finish(&reply).unwrap();
        assert_eq!(client_sess.id(), server_sess.id());
        assert!(client_sess.is_upgraded());
        assert!(server_sess.is_upgraded());
        assert!(client_sess.has_cap(CAP_PQ));
        assert!(server_sess.has_cap(CAP_PQ));

        // Phase-1 bidirectional exchange works immediately.
        let (ctr_c, pkt_c) = client_sess.seal(0, b"hybrid hello server").unwrap();
        assert!(parse_counter(ctr_c).0);
        let (_, _, pt_c) = server_sess.open(&pkt_c).unwrap();
        assert_eq!(pt_c, b"hybrid hello server");

        let (ctr_s, pkt_s) = server_sess.seal(1, b"hybrid hello client").unwrap();
        assert!(parse_counter(ctr_s).0);
        let (path_s, _, pt_s) = client_sess.open(&pkt_s).unwrap();
        assert_eq!(path_s, 1);
        assert_eq!(pt_s, b"hybrid hello client");

        // Replaying the same hybrid init must be rejected.
        let replay_err =
            accept_hybrid_init(&cache, &psk, &init_msg, CAPABILITIES, 112).unwrap_err();
        assert!(matches!(
            replay_err.downcast_ref::<CryptoError>(),
            Some(CryptoError::Replay)
        ));

        // Phase-0 keys are cleared: opening a phase-0 packet (upgraded bit = 0) must fail.
        let mut forged_phase0 = vec![0u8; DATA_OVERHEAD + 4];
        forged_phase0[..4].copy_from_slice(&server_sess.id().to_be_bytes());
        assert!(server_sess.open(&forged_phase0).is_err());

        // Clearing phase 0 on a non-upgraded session causes seal to return MissingPhaseKeys(0).
        let raw_init = client_hello(&psk, CAPABILITIES).unwrap();
        let (raw_resp, plain_server) = cache
            .accept_init(&psk, &raw_init.bytes, CAPABILITIES)
            .unwrap();
        let plain_client = raw_init.state.finish(&raw_resp).unwrap();
        let (_, phase0_pkt) = plain_client.seal(0, b"phase0").unwrap();
        plain_server.clear_phase0();
        assert!(matches!(
            plain_server
                .seal(0, b"blocked")
                .unwrap_err()
                .downcast_ref::<CryptoError>(),
            Some(CryptoError::MissingPhaseKeys(0))
        ));
        assert!(plain_server.open(&phase0_pkt).is_err());
    }

    #[test]
    fn hybrid_handshake_multi_user_and_tamper_rejected() {
        let psks = vec![test_psk(1), test_psk(2), test_psk(3)];
        let cache = ReplayCache::new();

        // Matching user index 2 succeeds.
        let (init_state, init_msg) = HybridInitiator::new(&psks[2], CAPABILITIES).unwrap();
        let (idx, reply, server_sess) =
            accept_hybrid_init_multi(&cache, &psks, &init_msg, CAPABILITIES, HYBRID_REPLY_MIN)
                .unwrap();
        assert_eq!(idx, 2);
        let client_sess = init_state.finish(&reply).unwrap();
        assert_eq!(client_sess.id(), server_sess.id());

        // Unknown PSK fails.
        let (_, unknown_init) = HybridInitiator::new(&test_psk(99), CAPABILITIES).unwrap();
        assert!(
            accept_hybrid_init_multi(&cache, &psks, &unknown_init, CAPABILITIES, HYBRID_REPLY_MIN)
                .is_err()
        );

        // Tampering with kem_key (bound in init AAD) is rejected.
        let (_, mut bad_init) = HybridInitiator::new(&psks[0], CAPABILITIES).unwrap();
        bad_init.kem_key[0] ^= 0x01;
        assert!(matches!(
            accept_hybrid_init_multi(&cache, &psks, &bad_init, CAPABILITIES, HYBRID_REPLY_MIN)
                .unwrap_err()
                .downcast_ref::<CryptoError>(),
            Some(CryptoError::AuthFailed)
        ));

        // Tampering with kem_cipher (bound in reply AAD) is rejected.
        let (init_state2, init_msg2) = HybridInitiator::new(&psks[1], CAPABILITIES).unwrap();
        let (_, mut bad_reply, _) =
            accept_hybrid_init_multi(&cache, &psks, &init_msg2, CAPABILITIES, HYBRID_REPLY_MIN)
                .unwrap();
        bad_reply.kem_cipher[0] ^= 0x01;
        assert!(matches!(
            init_state2
                .finish(&bad_reply)
                .unwrap_err()
                .downcast_ref::<CryptoError>(),
            Some(CryptoError::AuthFailed)
        ));
    }
}
