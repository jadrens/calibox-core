// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

//! Outer UDP obfuscation layer matching `internal/obfs/obfs.go` and `PROTOCOL.md` §7.
//!
//! Wire layout (constant 17-byte overhead across all modes):
//!
//! ```text
//! prefix[5] | nonce[12] | body
//! body = AES-256-CTR(key = SHA-256("tsubasa-obfs-v1\x00" || psk),
//!                    counter block = nonce || 0x00000000) XOR plain
//! ```
//!
//! The receiver ignores the 5-byte prefix completely. This layer provides no
//! confidentiality or authentication by itself; the inner AEAD session does both.

use std::sync::atomic::{AtomicU8, Ordering};

use aws_lc_rs::cipher::{AES_256, EncryptingKey, EncryptionContext, UnboundCipherKey};
use aws_lc_rs::iv::FixedLength;
use rand::RngCore;
use rand::rngs::OsRng;

use crate::crypto::Psk;

/// Length of the decorative prefix slot in bytes.
pub const PREFIX_LEN: usize = 5;
/// Length of the per-datagram random nonce in bytes.
pub const NONCE_LEN: usize = 12;
/// Constant overhead added by obfuscation (`PREFIX_LEN + NONCE_LEN = 17`).
pub const OVERHEAD: usize = PREFIX_LEN + NONCE_LEN;

/// Selects the contents of the 5-byte decorative prefix slot.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
#[repr(u8)]
pub enum Mode {
    /// 5 random bytes (uniformly random datagram).
    #[default]
    Plain = 0,
    /// TLS application-data record header: `0x17 0x03 0x03 | (nonce+body len u16 BE)`.
    Tls = 1,
}

impl Mode {
    fn from_u8(v: u8) -> Self {
        match v {
            1 => Self::Tls,
            _ => Self::Plain,
        }
    }
}

/// Thread-safe AES-256-CTR datagram obfuscator backed by `aws-lc-rs`
/// (runtime-dispatched AVX-512 VAES on x86_64 and ARMv8 Crypto on aarch64).
pub struct Obfuscator {
    cipher: EncryptingKey,
    mode: AtomicU8,
}

impl Obfuscator {
    /// Constructs an obfuscator from a tunnel PSK using `Mode::Plain`.
    pub fn new(psk: &Psk) -> Self {
        Self::with_mode(psk, Mode::Plain)
    }

    /// Constructs an obfuscator from a tunnel PSK with the given initial prefix mode.
    pub fn with_mode(psk: &Psk, mode: Mode) -> Self {
        let key = psk.obfs_key();
        let cipher = EncryptingKey::ctr(
            UnboundCipherKey::new(&AES_256, &key).expect("32-byte key selects AES-256"),
        )
        .expect("AES-256-CTR supported");
        Self {
            cipher,
            mode: AtomicU8::new(mode as u8),
        }
    }

    /// Constructs an obfuscator directly from a pre-derived 32-byte obfuscation key.
    pub fn from_bytes(key: &[u8; 32]) -> Self {
        let cipher = EncryptingKey::ctr(
            UnboundCipherKey::new(&AES_256, key).expect("32-byte key selects AES-256"),
        )
        .expect("AES-256-CTR supported");
        Self {
            cipher,
            mode: AtomicU8::new(Mode::Plain as u8),
        }
    }

    /// Constant overhead added per wrapped datagram (17 bytes).
    pub fn overhead(&self) -> usize {
        OVERHEAD
    }

    /// Returns the current sender prefix mode.
    pub fn mode(&self) -> Mode {
        Mode::from_u8(self.mode.load(Ordering::Relaxed))
    }

    /// Changes the sender prefix mode at runtime (receiver is mode-agnostic).
    pub fn set_mode(&self, mode: Mode) {
        self.mode.store(mode as u8, Ordering::Relaxed);
    }

    /// Wraps `plain` into a newly allocated obfuscated datagram.
    pub fn wrap(&self, plain: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(OVERHEAD + plain.len());
        self.wrap_into(plain, &mut out);
        out
    }

    /// Clears `out` and writes the obfuscated form of `plain` into it.
    pub fn wrap_into(&self, plain: &[u8], out: &mut Vec<u8>) {
        out.clear();
        out.resize(OVERHEAD + plain.len(), 0);
        match self.mode() {
            Mode::Tls => {
                let rlen = (NONCE_LEN + plain.len()) as u16;
                out[0] = 0x17;
                out[1] = 0x03;
                out[2] = 0x03;
                let lb = rlen.to_be_bytes();
                out[3] = lb[0];
                out[4] = lb[1];
                OsRng.fill_bytes(&mut out[PREFIX_LEN..OVERHEAD]);
            }
            Mode::Plain => {
                OsRng.fill_bytes(&mut out[..OVERHEAD]);
            }
        }
        let mut nonce = [0u8; NONCE_LEN];
        nonce.copy_from_slice(&out[PREFIX_LEN..OVERHEAD]);
        self.xor_ctr(&nonce, plain, &mut out[OVERHEAD..]);
    }

    /// Unwraps an obfuscated datagram, returning `None` if it is shorter than `OVERHEAD`.
    pub fn unwrap(&self, wire: &[u8]) -> Option<Vec<u8>> {
        if wire.len() < OVERHEAD {
            return None;
        }
        let nonce: [u8; NONCE_LEN] = wire[PREFIX_LEN..OVERHEAD].try_into().unwrap();
        let body = &wire[OVERHEAD..];
        let mut plain = vec![0u8; body.len()];
        self.xor_ctr(&nonce, body, &mut plain);
        Some(plain)
    }

    /// Un-obfuscates only the leading 4 bytes (session ID, or `0` for handshake-init).
    pub fn peek_sid(&self, wire: &[u8]) -> Option<u32> {
        if wire.len() < OVERHEAD + 4 {
            return None;
        }
        let nonce: [u8; NONCE_LEN] = wire[PREFIX_LEN..OVERHEAD].try_into().unwrap();
        let mut b = [0u8; 4];
        self.xor_ctr(&nonce, &wire[OVERHEAD..OVERHEAD + 4], &mut b);
        Some(u32::from_be_bytes(b))
    }

    /// Applies AES-256-CTR starting at counter block `nonce || 0x00000000` (big-endian 32-bit counter).
    fn xor_ctr(&self, nonce: &[u8; NONCE_LEN], src: &[u8], dst: &mut [u8]) {
        debug_assert_eq!(src.len(), dst.len());
        if src.is_empty() {
            return;
        }
        let mut iv = [0u8; 16];
        iv[..NONCE_LEN].copy_from_slice(nonce);
        dst.copy_from_slice(src);
        self.cipher
            .less_safe_encrypt(dst, EncryptionContext::Iv128(FixedLength::from(iv)))
            .expect("AES-256-CTR encryption");
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use aes::Aes256;
    use aes::cipher::{BlockEncrypt, KeyInit, generic_array::GenericArray};

    #[test]
    fn aes256_fips_197_appendix_c3_vector() {
        let key: [u8; 32] = [
            0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d,
            0x0e, 0x0f, 0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b,
            0x1c, 0x1d, 0x1e, 0x1f,
        ];
        let pt: [u8; 16] = [
            0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd,
            0xee, 0xff,
        ];
        let expected: [u8; 16] = [
            0x8e, 0xa2, 0xb7, 0xca, 0x51, 0x67, 0x45, 0xbf, 0xea, 0xfc, 0x49, 0x90, 0x4b, 0x49,
            0x60, 0x89,
        ];
        let cipher = Aes256::new(GenericArray::from_slice(&key));
        let mut block = GenericArray::from(pt);
        cipher.encrypt_block(&mut block);
        assert_eq!(block.as_slice(), &expected);
    }

    #[test]
    fn ctr32be_counter_layout_matches_nonce_plus_be_counter() {
        let key = [0x42u8; 32];
        let nonce = [
            0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c,
        ];
        let obfs = Obfuscator::from_bytes(&key);
        let zeros = [0u8; 40];
        let mut ks = [0u8; 40];
        obfs.xor_ctr(&nonce, &zeros, &mut ks);

        let cipher = Aes256::new(GenericArray::from_slice(&key));
        let mut expected = [0u8; 40];
        for blk in 0u32..3 {
            let mut ctr_block = [0u8; 16];
            ctr_block[..NONCE_LEN].copy_from_slice(&nonce);
            ctr_block[NONCE_LEN..].copy_from_slice(&blk.to_be_bytes());
            let mut block = GenericArray::from(ctr_block);
            cipher.encrypt_block(&mut block);
            let start = blk as usize * 16;
            let end = (start + 16).min(expected.len());
            expected[start..end].copy_from_slice(&block[..end - start]);
        }
        assert_eq!(ks, expected);
    }

    #[test]
    fn wrap_unwrap_round_trip_both_modes() {
        let psk = Psk::from_raw([0xab; 32]);
        let obfs = Obfuscator::new(&psk);
        assert_eq!(obfs.overhead(), OVERHEAD);

        for plain in [&b""[..], &b"a"[..], &b"tsubasa-test-payload-1234567890"[..]] {
            let wire = obfs.wrap(plain);
            assert_eq!(wire.len(), plain.len() + OVERHEAD);
            assert_eq!(obfs.unwrap(&wire).as_deref(), Some(plain));
        }

        // TLS mode emits 0x17 0x03 0x03 <len> prefix and receiver remains mode-agnostic.
        let receiver = Obfuscator::new(&psk);
        obfs.set_mode(Mode::Tls);
        let payload = vec![0x5a; 137];
        let wire = obfs.wrap(&payload);
        assert_eq!(&wire[..3], &[0x17, 0x03, 0x03]);
        assert_eq!(
            u16::from_be_bytes([wire[3], wire[4]]) as usize,
            NONCE_LEN + payload.len()
        );
        assert_eq!(receiver.unwrap(&wire).as_deref(), Some(payload.as_slice()));
    }

    #[test]
    fn short_packet_tamper_and_wrong_key() {
        let psk = Psk::from_raw([0x11; 32]);
        let wrong = Psk::from_raw([0x22; 32]);
        let o1 = Obfuscator::new(&psk);
        let o2 = Obfuscator::new(&wrong);

        assert_eq!(o1.unwrap(&[0u8; OVERHEAD - 1]), None);
        assert_eq!(o1.peek_sid(&[0u8; OVERHEAD + 3]), None);

        let plain = b"\xde\xad\xbe\xefhello world payload";
        let wire = o1.wrap(plain);
        assert_eq!(o1.peek_sid(&wire), Some(0xdead_beef));

        // Wrong key produces different plaintext (rejected by inner AEAD layer).
        let wrong_plain = o2.unwrap(&wire).unwrap();
        assert_ne!(wrong_plain.as_slice(), plain);

        // Tampering body flips corresponding output byte (rejected by inner AEAD).
        let mut tampered = wire.clone();
        tampered[OVERHEAD + 2] ^= 0x80;
        let bad = o1.unwrap(&tampered).unwrap();
        assert_ne!(bad.as_slice(), plain);

        // Prefix is decorative and ignored by receiver.
        let mut reprefixed = wire.clone();
        reprefixed[0] ^= 0xff;
        assert_eq!(o1.unwrap(&reprefixed).as_deref(), Some(plain.as_slice()));
    }

    #[test]
    fn wrap_into_reuses_buffer_and_rejects_short_with_session() {
        let psk = Psk::from_raw([0x77; 32]);
        let cache = crate::crypto::ReplayCache::new();
        let init = crate::crypto::client_hello(&psk, crate::crypto::CAP_STREAM).unwrap();
        let o_c = Obfuscator::new(&psk);
        let o_s = Obfuscator::new(&psk);

        let mut buf = vec![0xff; 64];
        o_c.wrap_into(&init.bytes, &mut buf);
        assert_eq!(buf.len(), init.bytes.len() + OVERHEAD);
        let unwrapped = o_s.unwrap(&buf).unwrap();
        let (resp, server) = cache
            .accept_init(&psk, &unwrapped, crate::crypto::CAP_STREAM)
            .unwrap();
        let client = init.state.finish(&resp).unwrap();

        let (_, sealed) = client.seal(0, b"inner frame").unwrap();
        let wrapped = o_c.wrap(&sealed);
        let wrong_o = Obfuscator::new(&Psk::from_raw([0x88; 32]));
        let garbled = wrong_o.unwrap(&wrapped).unwrap();
        assert!(server.open(&garbled).is_err());

        let mut tampered = wrapped.clone();
        *tampered.last_mut().unwrap() ^= 0x01;
        let bad_inner = o_s.unwrap(&tampered).unwrap();
        assert!(server.open(&bad_inner).is_err());

        let ok_inner = o_s.unwrap(&wrapped).unwrap();
        assert_eq!(server.open(&ok_inner).unwrap().2, b"inner frame");
    }
}
