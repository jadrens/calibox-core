//! ADTP v1 cryptography: BLAKE3 KDF, PSK 0-RTT early keys, ±30s + double-bucket
//! anti-replay guard, X25519 1-RTT forward-secret key schedule, AEAD (ChaCha20-Poly1305
//! & AES-128-GCM), and trailing 16B Tag-based Header Protection.

use std::collections::HashSet;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use aws_lc_rs::aead::{self, Aad, LessSafeKey, Nonce, UnboundKey};
use aws_lc_rs::cipher::{AES_128, EncryptingKey, UnboundCipherKey};
use chacha20::{
    ChaCha8, ChaCha12,
    cipher::{KeyIvInit as StreamKeyIvInit, StreamCipher, StreamCipherSeek},
};
use subtle::ConstantTimeEq;
use x25519_dalek::{PublicKey, StaticSecret};

use crate::config::CipherSuite;
use crate::error::{AdtpError, Result};

/// Protocol version in the long header. Peers with another one are refused.
pub const ADTP_VERSION: u16 = 0x0003;
/// Reserved version for `VERSION_NEGOTIATION` packets.
pub const ADTP_VERSION_NEGOTIATION: u16 = 0x0000;
/// Protocol version in the short header.
pub const ADTP_SHORT_VER: u8 = 0x02;
/// AEAD authentication tag length (16 bytes).
pub const AEAD_TAG_LEN: usize = 16;
/// Lightweight BLAKE3 keyed MAC length for `cipher=none` + PSK handshakes (16 bytes).
pub const HANDSHAKE_MAC_LEN: usize = 16;
/// Unified Base Header fixed length (10 bytes).
pub const BASE_HDR_LEN: usize = 10;

/// Compute 4-byte `psk_id = BLAKE3_derive("adtp-v1 psk id", PSK)[0..4]`.
pub fn derive_psk_id(psk: &[u8; 32]) -> u32 {
    let derived = blake3::derive_key("adtp-v1 psk id", psk);
    u32::from_be_bytes([derived[0], derived[1], derived[2], derived[3]])
}

/// Derive 32-byte key for encrypting `VERSION_NEGOTIATION` and `RETRY` packets.
pub fn derive_vn_key(psk: &[u8; 32]) -> [u8; 32] {
    blake3::derive_key("adtp-v1 vn key", psk)
}

/// Derive a 32-byte `early_secret = BLAKE3_keyed(PSK, "adtp-v1 early" || client_nonce || version_u16)`.
pub fn derive_early_secret(psk: &[u8; 32], client_nonce: &[u8; 16], version: u16) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new_keyed(psk);
    hasher.update(b"adtp-v1 early");
    hasher.update(client_nonce);
    hasher.update(&version.to_be_bytes());
    *hasher.finalize().as_bytes()
}

/// Derive a 32-byte subkey/material from a secret + label using BLAKE3 keyed mode.
fn expand_label(secret: &[u8; 32], label: &[u8]) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new_keyed(secret);
    hasher.update(label);
    *hasher.finalize().as_bytes()
}

/// AES-128 of single blocks, with the AES instructions of the CPU.
#[derive(Clone)]
pub(crate) struct AesBlock(Arc<EncryptingKey>);

impl AesBlock {
    pub(crate) fn new(key: &[u8]) -> Self {
        let key = UnboundCipherKey::new(&AES_128, key).expect("16-byte key");
        Self(Arc::new(EncryptingKey::ecb(key).expect("AES has ECB")))
    }

    #[inline]
    pub(crate) fn encrypt(&self, mut block: [u8; 16]) -> [u8; 16] {
        self.0.encrypt(&mut block).expect("one whole block");
        block
    }
}

/// `key` has to be as long as the algorithm wants it.
pub(crate) fn aead_key(algorithm: &'static aead::Algorithm, key: &[u8]) -> LessSafeKey {
    LessSafeKey::new(UnboundKey::new(algorithm, key).expect("key of the right length"))
}

/// Encrypt `payload` in place and return the tag.
#[inline]
pub(crate) fn seal_detached(
    key: &LessSafeKey,
    nonce: [u8; 12],
    aad: &[u8],
    payload: &mut [u8],
) -> Option<[u8; AEAD_TAG_LEN]> {
    let nonce = Nonce::assume_unique_for_key(nonce);
    let tag = key
        .seal_in_place_separate_tag(nonce, Aad::from(aad), payload)
        .ok()?;
    tag.as_ref().try_into().ok()
}

/// Decrypt `payload` in place. What it holds after a failure is not the ciphertext anymore.
#[inline]
pub(crate) fn open_detached(
    key: &LessSafeKey,
    nonce: [u8; 12],
    aad: &[u8],
    payload: &mut [u8],
    tag: &[u8; AEAD_TAG_LEN],
) -> Option<()> {
    let nonce = Nonce::assume_unique_for_key(nonce);
    key.open_in_place_separate_tag(nonce, Aad::from(aad), tag, payload)
        .ok()
        .map(|_| ())
}

/// Pre-expanded AEAD + Header Protection cipher state cached inside [`DirectionKeys`]
/// so steady-state TX/RX never repeats AES key schedule / GHASH table expansion per packet.
#[derive(Clone)]
enum PrecomputedCipher {
    None,
    ChaCha20Poly1305(Arc<LessSafeKey>),
    Aes128Gcm {
        aead: Arc<LessSafeKey>,
        hp: AesBlock,
    },
    ChaCha8Poly1305,
    ChaCha12Poly1305,
    ChaCha8Lite {
        sip_k0: u64,
        sip_k1: u64,
        hp_k0: u64,
        hp_k1: u64,
    },
}

impl PrecomputedCipher {
    fn new(suite: CipherSuite, key: &[u8; 32], hp_key: &[u8; 32]) -> Self {
        match suite.resolve() {
            CipherSuite::None => Self::None,
            CipherSuite::ChaCha20Poly1305 => {
                Self::ChaCha20Poly1305(Arc::new(aead_key(&aead::CHACHA20_POLY1305, key)))
            }
            CipherSuite::Aes128Gcm => Self::Aes128Gcm {
                aead: Arc::new(aead_key(&aead::AES_128_GCM, &key[..16])),
                hp: AesBlock::new(&hp_key[..16]),
            },
            CipherSuite::ChaCha8Poly1305 => Self::ChaCha8Poly1305,
            CipherSuite::ChaCha12Poly1305 => Self::ChaCha12Poly1305,
            CipherSuite::ChaCha8Lite => {
                let mac_key = expand_label(key, b"adtp-v1 chacha8-lite mac");
                Self::ChaCha8Lite {
                    sip_k0: u64::from_le_bytes(mac_key[0..8].try_into().unwrap()),
                    sip_k1: u64::from_le_bytes(mac_key[8..16].try_into().unwrap()),
                    hp_k0: u64::from_le_bytes(hp_key[0..8].try_into().unwrap()),
                    hp_k1: u64::from_le_bytes(hp_key[8..16].try_into().unwrap()),
                }
            }
            CipherSuite::Auto | CipherSuite::AutoFast => unreachable!(),
        }
    }
}

/// Directional AEAD + Header Protection key material.
#[derive(Clone)]
pub struct DirectionKeys {
    pub suite: CipherSuite,
    pub key: [u8; 32],
    pub iv: [u8; 12],
    pub hp_key: [u8; 32],
    cipher: PrecomputedCipher,
}

impl std::fmt::Debug for DirectionKeys {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DirectionKeys")
            .field("suite", &self.suite)
            .finish_non_exhaustive()
    }
}

impl DirectionKeys {
    /// Zero-crypto directional keys for `CipherSuite::None`.
    pub const fn none() -> Self {
        Self {
            suite: CipherSuite::None,
            key: [0u8; 32],
            iv: [0u8; 12],
            hp_key: [0u8; 32],
            cipher: PrecomputedCipher::None,
        }
    }

    pub fn from_secret(suite: CipherSuite, secret: &[u8; 32], prefix: &str) -> Self {
        let suite = suite.resolve();
        if suite.is_none() {
            return Self::none();
        }
        let key = expand_label(secret, format!("{prefix} key").as_bytes());
        let iv_full = expand_label(secret, format!("{prefix} iv").as_bytes());
        let hp_key = expand_label(secret, format!("{prefix} hp").as_bytes());
        let mut iv = [0u8; 12];
        iv.copy_from_slice(&iv_full[..12]);
        let cipher = PrecomputedCipher::new(suite, &key, &hp_key);
        Self {
            suite,
            key,
            iv,
            hp_key,
            cipher,
        }
    }

    /// Derive next-phase keys for seamless Key Update (`flags.K`).
    pub fn next_phase(&self) -> Self {
        if self.suite.is_none() {
            return Self::none();
        }
        let next_key = expand_label(&self.key, b"adtp-v1 key update");
        let iv_full = expand_label(&next_key, b"adtp-v1 key update iv");
        let mut iv = [0u8; 12];
        iv.copy_from_slice(&iv_full[..12]);
        let cipher = PrecomputedCipher::new(self.suite, &next_key, &self.hp_key);
        Self {
            suite: self.suite,
            key: next_key,
            iv,
            hp_key: self.hp_key,
            cipher,
        }
    }

    /// Construct 12-byte AEAD nonce = `iv ^ (0u32 || pn_u64_be)`.
    #[inline]
    pub fn make_nonce(&self, pn: u64) -> [u8; 12] {
        let mut nonce = self.iv;
        let pn_bytes = pn.to_be_bytes();
        for i in 0..8 {
            nonce[4 + i] ^= pn_bytes[i];
        }
        nonce
    }

    /// Encrypt `payload` in place on a mutable slice and return the 16-byte detached AEAD tag
    /// (no-op for `CipherSuite::None`). Avoids intermediate `Vec` allocations on the TX hot path.
    #[inline]
    pub fn seal_in_place_slice(
        &self,
        pn: u64,
        aad: &[u8],
        payload: &mut [u8],
    ) -> Result<[u8; AEAD_TAG_LEN]> {
        match &self.cipher {
            PrecomputedCipher::None => Ok([0u8; AEAD_TAG_LEN]),
            PrecomputedCipher::ChaCha20Poly1305(cipher) => {
                seal_detached(cipher, self.make_nonce(pn), aad, payload)
                    .ok_or_else(|| AdtpError::Crypto("ChaCha20-Poly1305 encrypt failed".into()))
            }
            PrecomputedCipher::Aes128Gcm { aead, .. } => {
                seal_detached(aead, self.make_nonce(pn), aad, payload)
                    .ok_or_else(|| AdtpError::Crypto("AES-128-GCM encrypt failed".into()))
            }
            PrecomputedCipher::ChaCha8Poly1305 => {
                let nonce_bytes = self.make_nonce(pn);
                let mut otk = [0u8; 32];
                let mut cipher = ChaCha8::new((&self.key).into(), (&nonce_bytes).into());
                cipher.apply_keystream(&mut otk);
                cipher.seek(64u32);
                cipher.apply_keystream(payload);
                Ok(poly1305_tag_aad(&otk, aad, payload))
            }
            PrecomputedCipher::ChaCha12Poly1305 => {
                let nonce_bytes = self.make_nonce(pn);
                let mut otk = [0u8; 32];
                let mut cipher = ChaCha12::new((&self.key).into(), (&nonce_bytes).into());
                cipher.apply_keystream(&mut otk);
                cipher.seek(64u32);
                cipher.apply_keystream(payload);
                Ok(poly1305_tag_aad(&otk, aad, payload))
            }
            PrecomputedCipher::ChaCha8Lite { sip_k0, sip_k1, .. } => {
                let nonce_bytes = self.make_nonce(pn);
                let mut cipher = ChaCha8::new((&self.key).into(), (&nonce_bytes).into());
                cipher.apply_keystream(payload);
                Ok(siphash13_128_packet(*sip_k0, *sip_k1, pn, aad, payload))
            }
        }
    }

    /// Encrypt `payload` in place and append the 16-byte AEAD tag (no-op for `CipherSuite::None`).
    pub fn seal_in_place(
        &self,
        pn: u64,
        aad: &[u8],
        buf: &mut Vec<u8>,
    ) -> Result<[u8; AEAD_TAG_LEN]> {
        if matches!(self.cipher, PrecomputedCipher::None) {
            return Ok([0u8; AEAD_TAG_LEN]);
        }
        let tag_arr = self.seal_in_place_slice(pn, aad, buf.as_mut_slice())?;
        buf.extend_from_slice(&tag_arr);
        Ok(tag_arr)
    }

    /// Decrypt `ciphertext` in place using a detached 16-byte AEAD tag (no-op for `CipherSuite::None`).
    /// After a failure it is of no use for another try.
    #[inline]
    pub fn open_in_place_slice(
        &self,
        pn: u64,
        aad: &[u8],
        ciphertext: &mut [u8],
        tag: &[u8; AEAD_TAG_LEN],
    ) -> Result<()> {
        match &self.cipher {
            PrecomputedCipher::None => Ok(()),
            PrecomputedCipher::ChaCha20Poly1305(cipher) => {
                open_detached(cipher, self.make_nonce(pn), aad, ciphertext, tag)
                    .ok_or_else(|| AdtpError::Crypto("ChaCha20-Poly1305 auth failed".into()))
            }
            PrecomputedCipher::Aes128Gcm { aead, .. } => {
                open_detached(aead, self.make_nonce(pn), aad, ciphertext, tag)
                    .ok_or_else(|| AdtpError::Crypto("AES-128-GCM auth failed".into()))
            }
            PrecomputedCipher::ChaCha8Poly1305 => {
                let nonce_bytes = self.make_nonce(pn);
                let mut otk = [0u8; 32];
                let mut cipher = ChaCha8::new((&self.key).into(), (&nonce_bytes).into());
                cipher.apply_keystream(&mut otk);
                let expected = poly1305_tag_aad(&otk, aad, ciphertext);
                if expected.ct_eq(tag).unwrap_u8() != 1 {
                    return Err(AdtpError::Crypto("ChaCha8-Poly1305 auth failed".into()));
                }
                cipher.seek(64u32);
                cipher.apply_keystream(ciphertext);
                Ok(())
            }
            PrecomputedCipher::ChaCha12Poly1305 => {
                let nonce_bytes = self.make_nonce(pn);
                let mut otk = [0u8; 32];
                let mut cipher = ChaCha12::new((&self.key).into(), (&nonce_bytes).into());
                cipher.apply_keystream(&mut otk);
                let expected = poly1305_tag_aad(&otk, aad, ciphertext);
                if expected.ct_eq(tag).unwrap_u8() != 1 {
                    return Err(AdtpError::Crypto("ChaCha12-Poly1305 auth failed".into()));
                }
                cipher.seek(64u32);
                cipher.apply_keystream(ciphertext);
                Ok(())
            }
            PrecomputedCipher::ChaCha8Lite { sip_k0, sip_k1, .. } => {
                let expected = siphash13_128_packet(*sip_k0, *sip_k1, pn, aad, ciphertext);
                if expected.ct_eq(tag).unwrap_u8() != 1 {
                    return Err(AdtpError::Crypto(
                        "ChaCha8-Lite SipHash-1-3 auth failed".into(),
                    ));
                }
                let nonce_bytes = self.make_nonce(pn);
                let mut cipher = ChaCha8::new((&self.key).into(), (&nonce_bytes).into());
                cipher.apply_keystream(ciphertext);
                Ok(())
            }
        }
    }

    /// Decrypt `ciphertext_and_tag` in place, truncating the trailing 16-byte tag on success
    /// (no-op for `CipherSuite::None`).
    pub fn open_in_place(&self, pn: u64, aad: &[u8], buf: &mut Vec<u8>) -> Result<()> {
        if matches!(self.cipher, PrecomputedCipher::None) {
            return Ok(());
        }
        if buf.len() < AEAD_TAG_LEN {
            return Err(AdtpError::Crypto("ciphertext shorter than 16B tag".into()));
        }
        let ct_len = buf.len() - AEAD_TAG_LEN;
        let mut tag = [0u8; AEAD_TAG_LEN];
        tag.copy_from_slice(&buf[ct_len..]);
        buf.truncate(ct_len);
        self.open_in_place_slice(pn, aad, buf.as_mut_slice(), &tag)
    }

    /// Compute the 5-byte Header Protection mask from the trailing 16-byte AEAD tag sample.
    ///
    /// - `None`: `[0; 5]` (no Header Protection)
    /// - `ChaCha20Poly1305`: `ChaCha20(key = hp_key, counter = u32_le(tag[0..4]), nonce = tag[4..16], [0;5])`
    /// - `Aes128Gcm`: `AES-128-ECB(key = hp_key[..16], block = tag[0..16])[0..5]`
    #[inline]
    pub fn hp_mask(&self, tag_sample: &[u8; AEAD_TAG_LEN]) -> [u8; 5] {
        match &self.cipher {
            PrecomputedCipher::None => [0u8; 5],
            PrecomputedCipher::ChaCha20Poly1305(_) => {
                let counter = u32::from_le_bytes([
                    tag_sample[0],
                    tag_sample[1],
                    tag_sample[2],
                    tag_sample[3],
                ]);
                let mut nonce = [0u8; 12];
                nonce.copy_from_slice(&tag_sample[4..16]);
                let block = chacha_block(&self.hp_key, counter, &nonce, 10);
                [block[0], block[1], block[2], block[3], block[4]]
            }
            PrecomputedCipher::ChaCha12Poly1305 => {
                let counter = u32::from_le_bytes([
                    tag_sample[0],
                    tag_sample[1],
                    tag_sample[2],
                    tag_sample[3],
                ]);
                let mut nonce = [0u8; 12];
                nonce.copy_from_slice(&tag_sample[4..16]);
                let block = chacha_block(&self.hp_key, counter, &nonce, 6);
                [block[0], block[1], block[2], block[3], block[4]]
            }
            PrecomputedCipher::ChaCha8Poly1305 => {
                let counter = u32::from_le_bytes([
                    tag_sample[0],
                    tag_sample[1],
                    tag_sample[2],
                    tag_sample[3],
                ]);
                let mut nonce = [0u8; 12];
                nonce.copy_from_slice(&tag_sample[4..16]);
                let block = chacha_block(&self.hp_key, counter, &nonce, 4);
                [block[0], block[1], block[2], block[3], block[4]]
            }
            PrecomputedCipher::ChaCha8Lite { hp_k0, hp_k1, .. } => {
                let h = siphash13_64(*hp_k0, *hp_k1, tag_sample).to_le_bytes();
                [h[0], h[1], h[2], h[3], h[4]]
            }
            PrecomputedCipher::Aes128Gcm { hp, .. } => {
                let block = hp.encrypt(*tag_sample);
                [block[0], block[1], block[2], block[3], block[4]]
            }
        }
    }

    /// Apply or remove Header Protection on a 10-byte Unified Base Header in place.
    /// Masks `packet_number` bytes `6..10` while preserving `Byte 0` (`ver|pkt_type|ext`),
    /// `Byte 1` (`flags|chk2`), and `Bytes 2..6` (`conn_id` + `cid & 1` mode bit) so ingress
    /// 2-bit checksum verification and O(1) connection routing work before decryption.
    /// No-op for `CipherSuite::None`.
    #[inline]
    pub fn apply_header_hp(&self, hdr: &mut [u8; BASE_HDR_LEN], tag_sample: &[u8; AEAD_TAG_LEN]) {
        if self.suite.is_none() {
            return;
        }
        let mask = self.hp_mask(tag_sample);
        hdr[6] ^= mask[1];
        hdr[7] ^= mask[2];
        hdr[8] ^= mask[3];
        hdr[9] ^= mask[4];
    }
}

/// Derive lightweight `(c2s_mac_key, s2c_mac_key)` for `cipher=none` + PSK handshake authentication.
pub fn derive_handshake_mac_keys(
    psk: &[u8; 32],
    client_nonce: &[u8; 16],
    version: u16,
) -> ([u8; 32], [u8; 32]) {
    let early_secret = derive_early_secret(psk, client_nonce, version);
    let c2s = expand_label(&early_secret, b"adtp-v1 c2s early mac");
    let s2c = expand_label(&early_secret, b"adtp-v1 s2c hs mac");
    (c2s, s2c)
}

/// Compute a 16-byte keyed BLAKE3 MAC over `(aad_len || aad || body)`.
pub fn blake3_mac16(key: &[u8; 32], aad: &[u8], body: &[u8]) -> [u8; HANDSHAKE_MAC_LEN] {
    let mut hasher = blake3::Hasher::new_keyed(key);
    hasher.update(&(aad.len() as u32).to_be_bytes());
    hasher.update(aad);
    hasher.update(body);
    let digest = hasher.finalize();
    let mut mac = [0u8; HANDSHAKE_MAC_LEN];
    mac.copy_from_slice(&digest.as_bytes()[..HANDSHAKE_MAC_LEN]);
    mac
}

/// Append a 16-byte keyed BLAKE3 MAC to `buf` (for `cipher=none` + PSK handshake auth).
pub fn seal_handshake_mac(key: &[u8; 32], aad: &[u8], buf: &mut Vec<u8>) {
    let mac = blake3_mac16(key, aad, buf);
    buf.extend_from_slice(&mac);
}

/// Verify and strip a trailing 16-byte keyed BLAKE3 MAC in constant time.
pub fn open_handshake_mac(key: &[u8; 32], aad: &[u8], buf: &mut Vec<u8>) -> Result<()> {
    if buf.len() < HANDSHAKE_MAC_LEN {
        return Err(AdtpError::Crypto(
            "handshake payload shorter than 16B BLAKE3 MAC".into(),
        ));
    }
    let body_len = buf.len() - HANDSHAKE_MAC_LEN;
    let expected = blake3_mac16(key, aad, &buf[..body_len]);
    let mut diff = 0u8;
    for (a, b) in expected.iter().zip(&buf[body_len..]) {
        diff |= a ^ b;
    }
    if diff != 0 {
        return Err(AdtpError::Crypto("handshake BLAKE3 MAC auth failed".into()));
    }
    buf.truncate(body_len);
    Ok(())
}

/// 0-RTT early key set derived from `PSK + client_nonce + version`.
#[derive(Clone, Debug)]
pub struct EarlyKeys {
    pub c2s_early: DirectionKeys,
    pub s2c_hs: DirectionKeys,
}

impl EarlyKeys {
    pub fn derive(psk: &[u8; 32], client_nonce: &[u8; 16], version: u16) -> Self {
        let early_secret = derive_early_secret(psk, client_nonce, version);
        // 0-RTT handshake packets always use ChaCha20-Poly1305 until SERVER_HELLO confirms the suite.
        let c2s_early = DirectionKeys::from_secret(
            CipherSuite::ChaCha20Poly1305,
            &early_secret,
            "adtp-v1 c2s early",
        );
        let s2c_hs = DirectionKeys::from_secret(
            CipherSuite::ChaCha20Poly1305,
            &early_secret,
            "adtp-v1 s2c hs",
        );
        Self { c2s_early, s2c_hs }
    }
}

/// 1-RTT Forward-Secret session keys derived from `PSK + X25519(sk, peer_pk) + transcript`.
#[derive(Clone, Debug)]
pub struct SessionKeys {
    pub c2s_app: DirectionKeys,
    pub s2c_app: DirectionKeys,
    pub master_secret: [u8; 32],
}

impl SessionKeys {
    /// Zero-crypto session keys for `CipherSuite::None`.
    pub const fn none() -> Self {
        Self {
            c2s_app: DirectionKeys::none(),
            s2c_app: DirectionKeys::none(),
            master_secret: [0u8; 32],
        }
    }

    pub fn derive(
        psk: &[u8; 32],
        local_sk: &StaticSecret,
        peer_pk: &[u8; 32],
        transcript_hash: &[u8; 32],
        suite: CipherSuite,
    ) -> Self {
        Self::derive_with_hybrid(psk, local_sk, peer_pk, transcript_hash, None, suite)
    }

    pub fn derive_with_hybrid(
        psk: &[u8; 32],
        local_sk: &StaticSecret,
        peer_pk: &[u8; 32],
        transcript_hash: &[u8; 32],
        hybrid_secret: Option<&[u8; 64]>,
        suite: CipherSuite,
    ) -> Self {
        if suite.resolve().is_none() {
            return Self::none();
        }
        let peer = PublicKey::from(*peer_pk);
        let shared = local_sk.diffie_hellman(&peer);

        let mut hasher = blake3::Hasher::new_keyed(psk);
        hasher.update(shared.as_bytes());
        if let Some(hybrid) = hybrid_secret {
            hasher.update(b"adtp-v1 tls13-x25519mlkem768");
            hasher.update(hybrid);
        }
        hasher.update(transcript_hash);
        let master_secret = *hasher.finalize().as_bytes();

        let c2s_app = DirectionKeys::from_secret(suite, &master_secret, "adtp-v1 c2s app");
        let s2c_app = DirectionKeys::from_secret(suite, &master_secret, "adtp-v1 s2c app");
        Self {
            c2s_app,
            s2c_app,
            master_secret,
        }
    }
}

/// Generate a fresh X25519 ephemeral keypair.
pub fn generate_x25519_keypair() -> (StaticSecret, [u8; 32]) {
    let sk = StaticSecret::random_from_rng(rand::rngs::OsRng);
    let pk = PublicKey::from(&sk);
    (sk, *pk.as_bytes())
}

/// Compute handshake transcript hash binding both headers and bodies (prevents version downgrade).
pub fn compute_transcript_hash(
    ch_hdr: &[u8],
    ch_body: &[u8],
    sh_hdr: &[u8],
    sh_body: &[u8],
) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"adtp-v1 transcript");
    hasher.update(&(ch_hdr.len() as u32).to_be_bytes());
    hasher.update(ch_hdr);
    hasher.update(&(ch_body.len() as u32).to_be_bytes());
    hasher.update(ch_body);
    hasher.update(&(sh_hdr.len() as u32).to_be_bytes());
    hasher.update(sh_hdr);
    hasher.update(&(sh_body.len() as u32).to_be_bytes());
    hasher.update(sh_body);
    *hasher.finalize().as_bytes()
}

/// Encrypt/decrypt `VERSION_NEGOTIATION` payload using `vn_key`.
pub fn vn_direction_keys(psk: &[u8; 32]) -> DirectionKeys {
    let vn_key = derive_vn_key(psk);
    DirectionKeys::from_secret(CipherSuite::ChaCha20Poly1305, &vn_key, "adtp-v1 vn")
}

/// Current UTC timestamp in milliseconds.
pub fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

/// Server-side 0-RTT anti-replay guard: `±replay_window_ms` clock skew check +
/// 3-bucket rotating nonce set (retains nonces for at least `2 * window_ms` to cover
/// the full `±window_ms` validity span including future-skewed timestamps, and fails
/// closed on capacity saturation so the caller falls back to 1-RTT `RETRY`).
#[derive(Debug)]
pub struct EarlyReplayGuard {
    window_ms: u64,
    capacity: usize,
    current_bucket_start_ms: u64,
    current: HashSet<[u8; 16]>,
    prev1: HashSet<[u8; 16]>,
    prev2: HashSet<[u8; 16]>,
}

impl EarlyReplayGuard {
    pub fn new(window_ms: u64, capacity: usize) -> Self {
        Self::new_at(window_ms, capacity, now_unix_ms())
    }

    pub fn new_at(window_ms: u64, capacity: usize, now_ms: u64) -> Self {
        Self {
            window_ms: window_ms.max(1),
            capacity: capacity.max(16),
            current_bucket_start_ms: now_ms,
            current: HashSet::new(),
            prev1: HashSet::new(),
            prev2: HashSet::new(),
        }
    }

    /// Whether a nonce that was not seen before cannot be recorded because others take the room.
    pub fn is_full_for(&self, nonce: &[u8; 16]) -> bool {
        self.current.len() >= self.capacity
            && !self.current.contains(nonce)
            && !self.prev1.contains(nonce)
            && !self.prev2.contains(nonce)
    }

    /// Check timestamp & nonce uniqueness. Returns `Ok(())` if fresh, `Err(AdtpError::Replay)` otherwise.
    pub fn check_and_record(
        &mut self,
        client_ts_ms: u64,
        nonce: [u8; 16],
        server_now_ms: u64,
    ) -> Result<()> {
        let diff = server_now_ms.abs_diff(client_ts_ms);
        if diff > self.window_ms {
            return Err(AdtpError::Replay(format!(
                "timestamp skew {diff}ms exceeds ±{}ms window",
                self.window_ms
            )));
        }

        // Rotate buckets every `window_ms`; retain 3 buckets (`current`, `prev1`, `prev2`)
        // so any nonce accepted with up to `+window_ms` future skew remains tracked for
        // its entire `2 * window_ms` validity lifetime.
        let elapsed = server_now_ms.saturating_sub(self.current_bucket_start_ms);
        if elapsed >= self.window_ms {
            let steps = elapsed / self.window_ms;
            if steps >= 3 {
                self.current.clear();
                self.prev1.clear();
                self.prev2.clear();
            } else if steps == 2 {
                self.prev2.clear();
                std::mem::swap(&mut self.prev2, &mut self.current);
                self.prev1.clear();
            } else {
                self.prev2.clear();
                std::mem::swap(&mut self.prev2, &mut self.prev1);
                std::mem::swap(&mut self.prev1, &mut self.current);
            }
            self.current_bucket_start_ms = self
                .current_bucket_start_ms
                .saturating_add(steps.saturating_mul(self.window_ms));
        }

        if self.current.contains(&nonce)
            || self.prev1.contains(&nonce)
            || self.prev2.contains(&nonce)
        {
            return Err(AdtpError::Replay("duplicate 0-RTT client_nonce".into()));
        }

        // Fail closed on capacity saturation instead of evicting unexpired nonces;
        // the server responds with RETRY for safe 1-RTT fallback.
        if self.current.len() >= self.capacity {
            return Err(AdtpError::Replay(
                "0-RTT replay cache full; fallback to RETRY".into(),
            ));
        }

        self.current.insert(nonce);
        Ok(())
    }
}

/// Reconstruct 64-bit packet number from truncated 32-bit wire PN (RFC 9000 Appendix A).
pub fn decode_pn_u32(largest_pn: u64, truncated_pn: u32) -> u64 {
    decode_pn(largest_pn, u64::from(truncated_pn), 32)
}

fn decode_pn(largest_pn: u64, truncated_pn: u64, bits: u32) -> u64 {
    let expected_pn = largest_pn.wrapping_add(1);
    let pn_win: u64 = 1u64 << bits;
    let pn_hwin: u64 = pn_win / 2;
    let pn_mask: u64 = pn_win - 1;

    let candidate = (expected_pn & !pn_mask) | truncated_pn;
    if candidate + pn_hwin <= expected_pn && candidate < (1u64 << 62) - pn_win {
        candidate + pn_win
    } else if candidate > expected_pn + pn_hwin && candidate >= pn_win {
        candidate - pn_win
    } else {
        candidate
    }
}

/// Low bits of the 32-bit wire packet number that count packets on a connection with several
/// paths. The 3 bits above them name the path.
const PATH_SEQ_BITS: u32 = 29;

/// Full packet number of packet `seq` on `path`: every path counts for itself, and no two packets
/// of a connection share a number (and so a nonce).
pub fn path_pn(path: u8, seq: u64) -> u64 {
    let low = seq & ((1 << PATH_SEQ_BITS) - 1);
    ((seq >> PATH_SEQ_BITS) << 32) | (u64::from(path & 7) << PATH_SEQ_BITS) | low
}

/// `seq` of a number made by [`path_pn`].
pub fn seq_of_path_pn(pn: u64) -> u64 {
    ((pn >> 32) << PATH_SEQ_BITS) | (pn & ((1 << PATH_SEQ_BITS) - 1))
}

/// The path named by a wire packet number.
pub fn path_of_wire_pn(wire_pn: u32) -> u8 {
    (wire_pn >> PATH_SEQ_BITS) as u8
}

/// Packet `seq` on its path, from the wire packet number and the largest `seq` seen there.
pub fn seq_of_wire_pn(largest_seq: u64, wire_pn: u32) -> u64 {
    let low = u64::from(wire_pn) & ((1 << PATH_SEQ_BITS) - 1);
    decode_pn(largest_seq, low, PATH_SEQ_BITS)
}

/// Sliding bitmap replay window for short-header 64-bit packet numbers (default 2048 packets).
#[derive(Debug, Clone)]
pub struct PacketReplayWindow {
    largest_pn: Option<u64>,
    window_bits: usize,
    words: Vec<u64>,
}

impl PacketReplayWindow {
    pub fn new(window_packets: usize) -> Self {
        let bits = window_packets.max(64).next_multiple_of(64);
        Self {
            largest_pn: None,
            window_bits: bits,
            words: vec![0u64; bits / 64],
        }
    }

    pub fn largest_pn(&self) -> u64 {
        self.largest_pn.unwrap_or(0)
    }

    /// Check whether `pn` is acceptable (not duplicate and not too old) without mutating state.
    pub fn is_acceptable(&self, pn: u64) -> bool {
        let Some(largest) = self.largest_pn else {
            return true;
        };
        if pn > largest {
            return true;
        }
        let diff = (largest - pn) as usize;
        if diff >= self.window_bits {
            return false;
        }
        let idx = (pn as usize) % self.window_bits;
        (self.words[idx / 64] & (1u64 << (idx % 64))) == 0
    }

    /// Mark `pn` as received after AEAD authentication succeeds.
    pub fn mark_received(&mut self, pn: u64) {
        match self.largest_pn {
            None => {
                self.largest_pn = Some(pn);
                let idx = (pn as usize) % self.window_bits;
                self.words[idx / 64] |= 1u64 << (idx % 64);
            }
            Some(largest) if pn > largest => {
                let advance = pn - largest;
                if advance as usize >= self.window_bits {
                    self.words.fill(0);
                } else {
                    for p in (largest + 1)..=pn {
                        let idx = (p as usize) % self.window_bits;
                        self.words[idx / 64] &= !(1u64 << (idx % 64));
                    }
                }
                let idx = (pn as usize) % self.window_bits;
                self.words[idx / 64] |= 1u64 << (idx % 64);
                self.largest_pn = Some(pn);
            }
            Some(largest) => {
                let diff = (largest - pn) as usize;
                if diff < self.window_bits {
                    let idx = (pn as usize) % self.window_bits;
                    self.words[idx / 64] |= 1u64 << (idx % 64);
                }
            }
        }
    }
}

/// RFC 8439 ChaCha single-block function (`double_rounds` = 10 for ChaCha20, 6 for ChaCha12, 4 for ChaCha8)
/// used for Header Protection mask generation.
fn chacha_block(key: &[u8; 32], counter: u32, nonce: &[u8; 12], double_rounds: usize) -> [u8; 64] {
    #[inline]
    fn qr(s: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize) {
        s[a] = s[a].wrapping_add(s[b]);
        s[d] ^= s[a];
        s[d] = s[d].rotate_left(16);

        s[c] = s[c].wrapping_add(s[d]);
        s[b] ^= s[c];
        s[b] = s[b].rotate_left(12);

        s[a] = s[a].wrapping_add(s[b]);
        s[d] ^= s[a];
        s[d] = s[d].rotate_left(8);

        s[c] = s[c].wrapping_add(s[d]);
        s[b] ^= s[c];
        s[b] = s[b].rotate_left(7);
    }

    let mut state = [0u32; 16];
    state[0] = 0x6170_7865;
    state[1] = 0x3320_646e;
    state[2] = 0x7962_2d32;
    state[3] = 0x6b20_6574;
    for i in 0..8 {
        state[4 + i] = u32::from_le_bytes(key[i * 4..(i + 1) * 4].try_into().unwrap());
    }
    state[12] = counter;
    for i in 0..3 {
        state[13 + i] = u32::from_le_bytes(nonce[i * 4..(i + 1) * 4].try_into().unwrap());
    }

    let mut working = state;
    for _ in 0..double_rounds {
        qr(&mut working, 0, 4, 8, 12);
        qr(&mut working, 1, 5, 9, 13);
        qr(&mut working, 2, 6, 10, 14);
        qr(&mut working, 3, 7, 11, 15);
        qr(&mut working, 0, 5, 10, 15);
        qr(&mut working, 1, 6, 11, 12);
        qr(&mut working, 2, 7, 8, 13);
        qr(&mut working, 3, 4, 9, 14);
    }

    let mut out = [0u8; 64];
    for i in 0..16 {
        let word = working[i].wrapping_add(state[i]);
        out[i * 4..(i + 1) * 4].copy_from_slice(&word.to_le_bytes());
    }
    out
}

/// RFC 8439 §2.8 Poly1305 AEAD authenticator using constant-time 64-bit `u128`
/// 3-limb (`2^44 / 2^44 / 2^42`) evaluation (9 multiplies/block, zero per-packet
/// key-power precomputation — faster than `poly1305-0.8` on both non-AVX2 and AVX2 CPUs
/// for MTU-sized packets).
#[inline]
fn poly1305_tag_aad(otk: &[u8; 32], aad: &[u8], ciphertext: &[u8]) -> [u8; AEAD_TAG_LEN] {
    poly1305_donna64_aad(otk, aad, ciphertext)
}

/// Constant-time 64-bit `u128` radix-2^44 RFC 8439 Poly1305 AEAD construction.
#[inline]
pub fn poly1305_donna64_aad(otk: &[u8; 32], aad: &[u8], ciphertext: &[u8]) -> [u8; AEAD_TAG_LEN] {
    const MASK44: u64 = (1u64 << 44) - 1;
    const MASK42: u64 = (1u64 << 42) - 1;

    let t0 = u64::from_le_bytes(otk[0..8].try_into().unwrap()) & 0x0fff_fffc_0fff_ffff;
    let t1 = u64::from_le_bytes(otk[8..16].try_into().unwrap()) & 0x0fff_fffc_0fff_fffc;

    let r0 = t0 & MASK44;
    let r1 = ((t0 >> 44) | (t1 << 20)) & MASK44;
    let r2 = (t1 >> 24) & MASK42;
    let s1 = r1 * 20;
    let s2 = r2 * 20;

    let mut h0 = 0u64;
    let mut h1 = 0u64;
    let mut h2 = 0u64;

    #[inline(always)]
    fn absorb_block(
        blk: &[u8; 16],
        h0: &mut u64,
        h1: &mut u64,
        h2: &mut u64,
        r: (u64, u64, u64, u64, u64),
    ) {
        let (r0, r1, r2, s1, s2) = r;
        let m0 = u64::from_le_bytes(blk[0..8].try_into().unwrap());
        let m1 = u64::from_le_bytes(blk[8..16].try_into().unwrap());
        *h0 += m0 & MASK44;
        *h1 += ((m0 >> 44) | (m1 << 20)) & MASK44;
        *h2 += ((m1 >> 24) & MASK42) | (1u64 << 40);

        let d0 = u128::from(*h0) * u128::from(r0)
            + u128::from(*h1) * u128::from(s2)
            + u128::from(*h2) * u128::from(s1);
        let mut d1 = u128::from(*h0) * u128::from(r1)
            + u128::from(*h1) * u128::from(r0)
            + u128::from(*h2) * u128::from(s2);
        let mut d2 = u128::from(*h0) * u128::from(r2)
            + u128::from(*h1) * u128::from(r1)
            + u128::from(*h2) * u128::from(r0);

        let mut c = (d0 >> 44) as u64;
        *h0 = (d0 as u64) & MASK44;
        d1 += u128::from(c);
        c = (d1 >> 44) as u64;
        *h1 = (d1 as u64) & MASK44;
        d2 += u128::from(c);
        c = (d2 >> 42) as u64;
        *h2 = (d2 as u64) & MASK42;
        *h0 += c * 5;
        c = *h0 >> 44;
        *h0 &= MASK44;
        *h1 += c;
    }

    let r_tuple = (r0, r1, r2, s1, s2);
    for section in [aad, ciphertext] {
        let mut chunks = section.chunks_exact(16);
        for chunk in &mut chunks {
            let blk: &[u8; 16] = chunk.try_into().unwrap();
            absorb_block(blk, &mut h0, &mut h1, &mut h2, r_tuple);
        }
        let rem = chunks.remainder();
        if !rem.is_empty() {
            let mut padded = [0u8; 16];
            padded[..rem.len()].copy_from_slice(rem);
            absorb_block(&padded, &mut h0, &mut h1, &mut h2, r_tuple);
        }
    }

    let mut lens = [0u8; 16];
    lens[0..8].copy_from_slice(&(aad.len() as u64).to_le_bytes());
    lens[8..16].copy_from_slice(&(ciphertext.len() as u64).to_le_bytes());
    absorb_block(&lens, &mut h0, &mut h1, &mut h2, r_tuple);

    let mut c = h1 >> 44;
    h1 &= MASK44;
    h2 += c;
    c = h2 >> 42;
    h2 &= MASK42;
    h0 += c * 5;
    c = h0 >> 44;
    h0 &= MASK44;
    h1 += c;
    c = h1 >> 44;
    h1 &= MASK44;
    h2 += c;
    c = h2 >> 42;
    h2 &= MASK42;
    h0 += c * 5;
    c = h0 >> 44;
    h0 &= MASK44;
    h1 += c;

    let mut g0 = h0.wrapping_add(5);
    c = g0 >> 44;
    g0 &= MASK44;
    let mut g1 = h1.wrapping_add(c);
    c = g1 >> 44;
    g1 &= MASK44;
    let g2 = h2.wrapping_add(c).wrapping_sub(1u64 << 42);

    let mask = (g2 >> 63).wrapping_sub(1);
    h0 = (h0 & !mask) | (g0 & mask);
    h1 = (h1 & !mask) | (g1 & mask);
    h2 = (h2 & !mask) | ((g2 & MASK42) & mask);

    let h_lo = h0 | (h1 << 44);
    let h_hi = (h1 >> 20) | (h2 << 24);
    let acc = (u128::from(h_hi) << 64) | u128::from(h_lo);
    let pad_s = u128::from_le_bytes(otk[16..32].try_into().unwrap());
    acc.wrapping_add(pad_s).to_le_bytes()
}

#[inline(always)]
pub fn sipround(v0: &mut u64, v1: &mut u64, v2: &mut u64, v3: &mut u64) {
    *v0 = v0.wrapping_add(*v1);
    *v1 = v1.rotate_left(13);
    *v1 ^= *v0;
    *v0 = v0.rotate_left(32);
    *v2 = v2.wrapping_add(*v3);
    *v3 = v3.rotate_left(16);
    *v3 ^= *v2;
    *v0 = v0.wrapping_add(*v3);
    *v3 = v3.rotate_left(21);
    *v3 ^= *v0;
    *v2 = v2.wrapping_add(*v1);
    *v1 = v1.rotate_left(17);
    *v1 ^= *v2;
    *v2 = v2.rotate_left(32);
}

/// 64-bit SipHash-1-3 over a fixed slice (used for ultra-fast Header Protection in `ChaCha8Lite`).
#[inline]
fn siphash13_64(k0: u64, k1: u64, data: &[u8]) -> u64 {
    let mut v0 = 0x736f_6d65_7073_6575 ^ k0;
    let mut v1 = 0x646f_7261_6e64_6f6d ^ k1;
    let mut v2 = 0x6c79_6765_6e65_7261 ^ k0;
    let mut v3 = 0x7465_6462_7974_6573 ^ k1;

    let mut chunks = data.chunks_exact(8);
    for chunk in &mut chunks {
        let m = u64::from_le_bytes(chunk.try_into().unwrap());
        v3 ^= m;
        sipround(&mut v0, &mut v1, &mut v2, &mut v3);
        v0 ^= m;
    }
    let rem = chunks.remainder();
    let mut b = (data.len() as u64) << 56;
    for (i, &byte) in rem.iter().enumerate() {
        b |= u64::from(byte) << (i * 8);
    }
    v3 ^= b;
    sipround(&mut v0, &mut v1, &mut v2, &mut v3);
    v0 ^= b;
    v2 ^= 0xff;
    sipround(&mut v0, &mut v1, &mut v2, &mut v3);
    sipround(&mut v0, &mut v1, &mut v2, &mut v3);
    sipround(&mut v0, &mut v1, &mut v2, &mut v3);
    v0 ^ v1 ^ v2 ^ v3
}

/// 128-bit SipHash-1-3-128 packet authenticator binding `(pn || aad_len || aad || ciphertext)`.
#[inline]
fn siphash13_128_packet(
    k0: u64,
    k1: u64,
    pn: u64,
    aad: &[u8],
    ciphertext: &[u8],
) -> [u8; AEAD_TAG_LEN] {
    let mut v0 = 0x736f_6d65_7073_6575 ^ k0;
    let mut v1 = (0x646f_7261_6e64_6f6d ^ k1) ^ 0xee;
    let mut v2 = 0x6c79_6765_6e65_7261 ^ k0;
    let mut v3 = 0x7465_6462_7974_6573 ^ k1;

    // Absorb packet number and AAD length as domain-separated 64-bit words
    let meta0 = pn;
    v3 ^= meta0;
    sipround(&mut v0, &mut v1, &mut v2, &mut v3);
    v0 ^= meta0;

    let meta1 = ((aad.len() as u64) << 32) | ((ciphertext.len() as u64) & 0xffff_ffff);
    v3 ^= meta1;
    sipround(&mut v0, &mut v1, &mut v2, &mut v3);
    v0 ^= meta1;

    // Zero-padded AAD followed by ciphertext
    let mut aad_chunks = aad.chunks_exact(8);
    for chunk in &mut aad_chunks {
        let m = u64::from_le_bytes(chunk.try_into().unwrap());
        v3 ^= m;
        sipround(&mut v0, &mut v1, &mut v2, &mut v3);
        v0 ^= m;
    }
    let aad_rem = aad_chunks.remainder();
    if !aad_rem.is_empty() {
        let mut m = 0u64;
        for (i, &byte) in aad_rem.iter().enumerate() {
            m |= u64::from(byte) << (i * 8);
        }
        v3 ^= m;
        sipround(&mut v0, &mut v1, &mut v2, &mut v3);
        v0 ^= m;
    }

    let mut ct_chunks = ciphertext.chunks_exact(8);
    for chunk in &mut ct_chunks {
        let m = u64::from_le_bytes(chunk.try_into().unwrap());
        v3 ^= m;
        sipround(&mut v0, &mut v1, &mut v2, &mut v3);
        v0 ^= m;
    }
    let ct_rem = ct_chunks.remainder();
    let total_len = 16usize
        .wrapping_add(aad.len().next_multiple_of(8))
        .wrapping_add(ciphertext.len());
    let mut b = (total_len as u64) << 56;
    for (i, &byte) in ct_rem.iter().enumerate() {
        b |= u64::from(byte) << (i * 8);
    }
    v3 ^= b;
    sipround(&mut v0, &mut v1, &mut v2, &mut v3);
    v0 ^= b;

    v2 ^= 0xee;
    sipround(&mut v0, &mut v1, &mut v2, &mut v3);
    sipround(&mut v0, &mut v1, &mut v2, &mut v3);
    sipround(&mut v0, &mut v1, &mut v2, &mut v3);
    let lo = v0 ^ v1 ^ v2 ^ v3;

    v1 ^= 0xdd;
    sipround(&mut v0, &mut v1, &mut v2, &mut v3);
    sipround(&mut v0, &mut v1, &mut v2, &mut v3);
    sipround(&mut v0, &mut v1, &mut v2, &mut v3);
    let hi = v0 ^ v1 ^ v2 ^ v3;

    let mut out = [0u8; AEAD_TAG_LEN];
    out[0..8].copy_from_slice(&lo.to_le_bytes());
    out[8..16].copy_from_slice(&hi.to_le_bytes());
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Fixes the wire format: what we seal has to open in peers with another implementation.
    #[test]
    fn ciphers_agree_with_another_implementation() {
        use aes::cipher::BlockEncrypt;
        use aes_gcm::aead::{AeadInPlace, KeyInit};

        for suite in [CipherSuite::Aes128Gcm, CipherSuite::ChaCha20Poly1305] {
            let keys = DirectionKeys::from_secret(suite, &[7; 32], "test");
            for len in [0, 1, 15, 16, 17, 64, 1200, 1452, 9000] {
                let plain: Vec<u8> = (0..len).map(|i| (i * 7) as u8).collect();
                let pn = 0x1_0000_0000 + len as u64;
                let nonce = keys.make_nonce(pn).into();
                let mut theirs = plain.clone();
                let tag: [u8; 16] = if suite == CipherSuite::Aes128Gcm {
                    aes_gcm::Aes128Gcm::new_from_slice(&keys.key[..16])
                        .unwrap()
                        .encrypt_in_place_detached(&nonce, b"header", &mut theirs)
                } else {
                    chacha20poly1305::ChaCha20Poly1305::new(&keys.key.into())
                        .encrypt_in_place_detached(&nonce, b"header", &mut theirs)
                }
                .unwrap()
                .into();
                let mut ours = plain.clone();
                assert_eq!(
                    keys.seal_in_place_slice(pn, b"header", &mut ours).unwrap(),
                    tag
                );
                assert_eq!(ours, theirs);
                keys.open_in_place_slice(pn, b"header", &mut ours, &tag)
                    .unwrap();
                assert_eq!(ours, plain);
            }
        }

        let sample = [0x5a; 16];
        let mut block = sample.into();
        aes::Aes128::new_from_slice(&[9; 16])
            .unwrap()
            .encrypt_block(&mut block);
        assert_eq!(AesBlock::new(&[9; 16]).encrypt(sample), block[..]);
    }

    #[test]
    fn aead_and_hp_roundtrip_both_suites() {
        let psk = [0x42u8; 32];
        let (c_sk, c_pk) = generate_x25519_keypair();
        let (s_sk, s_pk) = generate_x25519_keypair();
        let transcript = compute_transcript_hash(b"ch_h", b"ch_b", b"sh_h", b"sh_b");

        for suite in [
            CipherSuite::ChaCha20Poly1305,
            CipherSuite::Aes128Gcm,
            CipherSuite::ChaCha8Poly1305,
            CipherSuite::ChaCha12Poly1305,
            CipherSuite::ChaCha8Lite,
        ] {
            let c_keys = SessionKeys::derive(&psk, &c_sk, &s_pk, &transcript, suite);
            let s_keys = SessionKeys::derive(&psk, &s_sk, &c_pk, &transcript, suite);
            assert_eq!(c_keys.master_secret, s_keys.master_secret);

            let mut hdr = [0u8; BASE_HDR_LEN];
            hdr[0] = ADTP_SHORT_VER << 4; // Short, ext=0
            hdr[1] = 0x30; // flags + chk2
            hdr[2..6].copy_from_slice(&0x1122_3344u32.to_be_bytes());
            hdr[6..10].copy_from_slice(&42u32.to_be_bytes());
            let plain_hdr = hdr;

            let mut payload = b"hello adtp fast cipher suite".to_vec();
            let tag = c_keys
                .c2s_app
                .seal_in_place(42, &plain_hdr, &mut payload)
                .unwrap();

            // Tamper checks must fail closed
            let mut bad_payload = payload.clone();
            bad_payload[0] ^= 0x01;
            assert!(
                s_keys
                    .c2s_app
                    .open_in_place(42, &plain_hdr, &mut bad_payload)
                    .is_err()
            );

            let mut bad_aad_payload = payload.clone();
            let mut wrong_hdr = plain_hdr;
            wrong_hdr[1] ^= 0x04;
            assert!(
                s_keys
                    .c2s_app
                    .open_in_place(42, &wrong_hdr, &mut bad_aad_payload)
                    .is_err()
            );

            // Apply HP
            c_keys.c2s_app.apply_header_hp(&mut hdr, &tag);
            assert_eq!(&hdr[0..6], &plain_hdr[0..6]);
            assert_ne!(&hdr[6..10], &plain_hdr[6..10]);

            // Remove HP
            s_keys.c2s_app.apply_header_hp(&mut hdr, &tag);
            assert_eq!(hdr, plain_hdr);

            s_keys
                .c2s_app
                .open_in_place(42, &hdr, &mut payload)
                .unwrap();
            assert_eq!(payload, b"hello adtp fast cipher suite");
        }
    }

    #[test]
    fn poly1305_donna64_matches_rfc8439_reference_across_all_lengths() {
        use poly1305::{
            Poly1305,
            universal_hash::{KeyInit as _, UniversalHash},
        };
        for seed in 0..32u8 {
            let mut otk = [0u8; 32];
            for (i, b) in otk.iter_mut().enumerate() {
                *b = seed
                    .wrapping_mul(37)
                    .wrapping_add((i as u8).wrapping_mul(13));
            }
            for aad_len in [0usize, 1, 10, 15, 16, 17, 31, 32, 45] {
                let aad: Vec<u8> = (0..aad_len).map(|i| (i as u8) ^ seed).collect();
                for ct_len in [0usize, 1, 7, 15, 16, 17, 31, 32, 63, 64, 129, 517, 1400] {
                    let ct: Vec<u8> = (0..ct_len)
                        .map(|i| (i.wrapping_mul(29) as u8).wrapping_add(seed))
                        .collect();
                    let mut ref_mac = Poly1305::new((&otk).into());
                    if !aad.is_empty() {
                        ref_mac.update_padded(&aad);
                    }
                    if !ct.is_empty() {
                        ref_mac.update_padded(&ct);
                    }
                    let mut lens = [0u8; 16];
                    lens[0..8].copy_from_slice(&(aad.len() as u64).to_le_bytes());
                    lens[8..16].copy_from_slice(&(ct.len() as u64).to_le_bytes());
                    ref_mac.update(&[lens.into()]);
                    let expected: [u8; 16] = ref_mac.finalize().into();

                    let actual = poly1305_donna64_aad(&otk, &aad, &ct);
                    assert_eq!(
                        actual, expected,
                        "poly1305_donna64 mismatch for seed={seed}, aad_len={aad_len}, ct_len={ct_len}"
                    );
                }
            }
        }
    }

    #[test]
    fn early_replay_guard_time_skew_and_double_bucket() {
        let mut guard = EarlyReplayGuard::new_at(30_000, 128, 1_000_000);
        let n1 = [1u8; 16];
        // Fresh within ±30s
        assert!(guard.check_and_record(1_000_000, n1, 1_000_000).is_ok());
        // Immediate replay rejected
        assert!(guard.check_and_record(1_000_000, n1, 1_000_005).is_err());
        // Skew > 30s rejected
        assert!(
            guard
                .check_and_record(1_040_000, [2u8; 16], 1_000_000)
                .is_err()
        );
        assert!(
            guard
                .check_and_record(960_000, [3u8; 16], 1_000_000)
                .is_err()
        );
        // After 1 window rotation, n1 is still in `previous` bucket -> rejected
        assert!(guard.check_and_record(1_030_000, n1, 1_030_000).is_err());
        // After 2 window rotations, old bucket cleared -> accepted again if ts fresh
        assert!(guard.check_and_record(1_090_000, n1, 1_090_000).is_ok());
    }

    #[test]
    fn early_replay_guard_future_skew_three_buckets_and_capacity_fail_closed() {
        // Nonce sent with +29s future skew remains timestamp-valid for ~59s
        // (nearly 2 full windows). The 3-bucket ring must reject replays across
        // 2 rotations until its timestamp can no longer pass the skew check.
        let mut guard = EarlyReplayGuard::new_at(30_000, 128, 1_000_000);
        let future_nonce = [0xAAu8; 16];
        let ts = 1_029_000;
        assert!(guard.check_and_record(ts, future_nonce, 1_000_000).is_ok());
        // After 1 rotation (now = 1_030_000): still in prev1
        assert!(guard.check_and_record(ts, future_nonce, 1_030_000).is_err());
        // After 2 rotations (now = 1_058_000, ts still within -29s of now): still in prev2
        assert!(guard.check_and_record(ts, future_nonce, 1_058_000).is_err());

        // Capacity saturation must fail closed rather than evicting unexpired entries
        let mut cap_guard = EarlyReplayGuard::new_at(30_000, 16, 2_000_000);
        for i in 0..16u8 {
            assert!(
                cap_guard
                    .check_and_record(2_000_000, [i; 16], 2_000_000)
                    .is_ok()
            );
        }
        // 17th distinct nonce in same window rejected (capacity full)
        assert!(
            cap_guard
                .check_and_record(2_000_000, [0xFFu8; 16], 2_000_000)
                .is_err()
        );
        // Earlier nonces remain protected against replay
        assert!(
            cap_guard
                .check_and_record(2_000_000, [0u8; 16], 2_000_001)
                .is_err()
        );
    }

    #[test]
    fn packet_replay_window_and_pn_decode() {
        let mut win = PacketReplayWindow::new(2048);
        assert!(win.is_acceptable(0));
        win.mark_received(0);
        assert!(!win.is_acceptable(0));
        assert!(win.is_acceptable(5));
        win.mark_received(5);
        assert!(win.is_acceptable(3));
        win.mark_received(3);
        assert!(!win.is_acceptable(3));

        // Wraparound PN reconstruction
        let largest = (1u64 << 32) - 5;
        assert_eq!(decode_pn_u32(largest, 3), (1u64 << 32) + 3);
    }

    #[test]
    fn path_packet_numbers_are_unique_and_round_trip() {
        assert_eq!(path_pn(0, 77), 77);
        let mut seen = std::collections::HashSet::new();
        for path in 0..8u8 {
            for base in [1u64, (1 << 29) - 2, 1 << 32, (5 << 32) - 1] {
                for seq in base..base + 4 {
                    let pn = path_pn(path, seq);
                    assert!(seen.insert(pn));
                    assert_eq!(path_of_wire_pn(pn as u32), path);
                    assert_eq!(seq_of_path_pn(pn), seq);
                    for largest in [seq - 1, seq + 1000, seq.saturating_sub(1000)] {
                        assert_eq!(seq_of_wire_pn(largest, pn as u32), seq);
                    }
                }
            }
        }
    }

    #[test]
    fn cipher_none_zero_overhead_and_handshake_mac() {
        let keys = DirectionKeys::none();
        let mut hdr = [0u8; BASE_HDR_LEN];
        hdr[0] = ADTP_SHORT_VER << 4;
        hdr[1] = 0x30;
        hdr[2..6].copy_from_slice(&0x1122_3344u32.to_be_bytes());
        hdr[6..10].copy_from_slice(&7u32.to_be_bytes());
        let plain_hdr = hdr;

        let mut payload = b"plaintext-ss2022-frame".to_vec();
        let orig_len = payload.len();
        let tag = keys.seal_in_place(7, &plain_hdr, &mut payload).unwrap();
        assert_eq!(
            payload.len(),
            orig_len,
            "CipherSuite::None must not append 16B tag"
        );
        assert_eq!(payload, b"plaintext-ss2022-frame");

        keys.apply_header_hp(&mut hdr, &tag);
        assert_eq!(
            hdr, plain_hdr,
            "CipherSuite::None must leave header unmasked"
        );

        keys.open_in_place(7, &hdr, &mut payload).unwrap();
        assert_eq!(payload, b"plaintext-ss2022-frame");

        // Lightweight BLAKE3 handshake MAC verification & tamper rejection
        let psk = [0x99u8; 32];
        let nonce = [0x11u8; 16];
        let (c2s_mac, s2c_mac) = derive_handshake_mac_keys(&psk, &nonce, ADTP_VERSION);
        assert_ne!(c2s_mac, s2c_mac);

        let mut buf = b"hello-handshake".to_vec();
        seal_handshake_mac(&c2s_mac, b"aad-hdr", &mut buf);
        assert_eq!(buf.len(), b"hello-handshake".len() + HANDSHAKE_MAC_LEN);

        let mut tampered = buf.clone();
        tampered[0] ^= 0x01;
        assert!(open_handshake_mac(&c2s_mac, b"aad-hdr", &mut tampered).is_err());
        assert!(open_handshake_mac(&c2s_mac, b"wrong-aad", &mut buf.clone()).is_err());
        assert!(open_handshake_mac(&s2c_mac, b"aad-hdr", &mut buf.clone()).is_err());

        open_handshake_mac(&c2s_mac, b"aad-hdr", &mut buf).unwrap();
        assert_eq!(buf, b"hello-handshake");
    }
}
