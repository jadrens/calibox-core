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

/// Thread-safe AES-256-CTR datagram obfuscator.
pub struct Obfuscator {
    cipher: Aes256,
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
        Self {
            cipher: Aes256::new(&key),
            mode: AtomicU8::new(mode as u8),
        }
    }

    /// Constructs an obfuscator directly from a pre-derived 32-byte obfuscation key.
    pub fn from_bytes(key: &[u8; 32]) -> Self {
        Self {
            cipher: Aes256::new(key),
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

    /// Applies AES-256-CTR starting at counter block `nonce || 0x00000000` (big-endian counter).
    fn xor_ctr(&self, nonce: &[u8; NONCE_LEN], src: &[u8], dst: &mut [u8]) {
        debug_assert_eq!(src.len(), dst.len());
        let mut counter_block = [0u8; 16];
        counter_block[..NONCE_LEN].copy_from_slice(nonce);
        let mut counter = 0u128;
        let base = u128::from_be_bytes(counter_block);

        let mut offset = 0usize;
        while offset < src.len() {
            let block_in = base.wrapping_add(counter).to_be_bytes();
            let ks = self.cipher.encrypt_block(&block_in);
            let n = (src.len() - offset).min(16);
            for i in 0..n {
                dst[offset + i] = src[offset + i] ^ ks[i];
            }
            offset += n;
            counter += 1;
        }
    }
}

// ---------------------------------------------------------------------------
// Minimal pure-Rust FIPS 197 AES-256 block cipher (matches Go crypto/aes).
// Kept self-contained so no extra direct crate dependency is needed.
// ---------------------------------------------------------------------------

const AES_SBOX: [u8; 256] = [
    0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5, 0x30, 0x01, 0x67, 0x2b, 0xfe, 0xd7, 0xab, 0x76,
    0xca, 0x82, 0xc9, 0x7d, 0xfa, 0x59, 0x47, 0xf0, 0xad, 0xd4, 0xa2, 0xaf, 0x9c, 0xa4, 0x72, 0xc0,
    0xb7, 0xfd, 0x93, 0x26, 0x36, 0x3f, 0xf7, 0xcc, 0x34, 0xa5, 0xe5, 0xf1, 0x71, 0xd8, 0x31, 0x15,
    0x04, 0xc7, 0x23, 0xc3, 0x18, 0x96, 0x05, 0x9a, 0x07, 0x12, 0x80, 0xe2, 0xeb, 0x27, 0xb2, 0x75,
    0x09, 0x83, 0x2c, 0x1a, 0x1b, 0x6e, 0x5a, 0xa0, 0x52, 0x3b, 0xd6, 0xb3, 0x29, 0xe3, 0x2f, 0x84,
    0x53, 0xd1, 0x00, 0xed, 0x20, 0xfc, 0xb1, 0x5b, 0x6a, 0xcb, 0xbe, 0x39, 0x4a, 0x4c, 0x58, 0xcf,
    0xd0, 0xef, 0xaa, 0xfb, 0x43, 0x4d, 0x33, 0x85, 0x45, 0xf9, 0x02, 0x7f, 0x50, 0x3c, 0x9f, 0xa8,
    0x51, 0xa3, 0x40, 0x8f, 0x92, 0x9d, 0x38, 0xf5, 0xbc, 0xb6, 0xda, 0x21, 0x10, 0xff, 0xf3, 0xd2,
    0xcd, 0x0c, 0x13, 0xec, 0x5f, 0x97, 0x44, 0x17, 0xc4, 0xa7, 0x7e, 0x3d, 0x64, 0x5d, 0x19, 0x73,
    0x60, 0x81, 0x4f, 0xdc, 0x22, 0x2a, 0x90, 0x88, 0x46, 0xee, 0xb8, 0x14, 0xde, 0x5e, 0x0b, 0xdb,
    0xe0, 0x32, 0x3a, 0x0a, 0x49, 0x06, 0x24, 0x5c, 0xc2, 0xd3, 0xac, 0x62, 0x91, 0x95, 0xe4, 0x79,
    0xe7, 0xc8, 0x37, 0x6d, 0x8d, 0xd5, 0x4e, 0xa9, 0x6c, 0x56, 0xf4, 0xea, 0x65, 0x7a, 0xae, 0x08,
    0xba, 0x78, 0x25, 0x2e, 0x1c, 0xa6, 0xb4, 0xc6, 0xe8, 0xdd, 0x74, 0x1f, 0x4b, 0xbd, 0x8b, 0x8a,
    0x70, 0x3e, 0xb5, 0x66, 0x48, 0x03, 0xf6, 0x0e, 0x61, 0x35, 0x57, 0xb9, 0x86, 0xc1, 0x1d, 0x9e,
    0xe1, 0xf8, 0x98, 0x11, 0x69, 0xd9, 0x8e, 0x94, 0x9b, 0x1e, 0x87, 0xe9, 0xce, 0x55, 0x28, 0xdf,
    0x8c, 0xa1, 0x89, 0x0d, 0xbf, 0xe6, 0x42, 0x68, 0x41, 0x99, 0x2d, 0x0f, 0xb0, 0x54, 0xbb, 0x16,
];

const RCON: [u32; 7] = [
    0x0100_0000,
    0x0200_0000,
    0x0400_0000,
    0x0800_0000,
    0x1000_0000,
    0x2000_0000,
    0x4000_0000,
];

#[inline]
const fn xtime(b: u8) -> u8 {
    (b << 1) ^ (((b >> 7) & 1) * 0x1b)
}

#[inline]
const fn sub_word(w: u32) -> u32 {
    u32::from_be_bytes([
        AES_SBOX[(w >> 24) as u8 as usize],
        AES_SBOX[(w >> 16) as u8 as usize],
        AES_SBOX[(w >> 8) as u8 as usize],
        AES_SBOX[w as u8 as usize],
    ])
}

const TE0: [u32; 256] = {
    let mut t = [0u32; 256];
    let mut i = 0;
    while i < 256 {
        let s = AES_SBOX[i];
        let s2 = xtime(s);
        let s3 = s2 ^ s;
        t[i] = u32::from_be_bytes([s2, s, s, s3]);
        i += 1;
    }
    t
};

const TE1: [u32; 256] = {
    let mut t = [0u32; 256];
    let mut i = 0;
    while i < 256 {
        t[i] = TE0[i].rotate_right(8);
        i += 1;
    }
    t
};

const TE2: [u32; 256] = {
    let mut t = [0u32; 256];
    let mut i = 0;
    while i < 256 {
        t[i] = TE0[i].rotate_right(16);
        i += 1;
    }
    t
};

const TE3: [u32; 256] = {
    let mut t = [0u32; 256];
    let mut i = 0;
    while i < 256 {
        t[i] = TE0[i].rotate_right(24);
        i += 1;
    }
    t
};

struct Aes256 {
    rk: [[u32; 4]; 15],
}

impl Aes256 {
    fn new(key: &[u8; 32]) -> Self {
        let mut w = [0u32; 60];
        for i in 0..8 {
            w[i] = u32::from_be_bytes(key[i * 4..i * 4 + 4].try_into().unwrap());
        }
        for i in 8..60 {
            let mut temp = w[i - 1];
            if i % 8 == 0 {
                temp = sub_word(temp.rotate_left(8)) ^ RCON[i / 8 - 1];
            } else if i % 8 == 4 {
                temp = sub_word(temp);
            }
            w[i] = w[i - 8] ^ temp;
        }
        let mut rk = [[0u32; 4]; 15];
        for r in 0..15 {
            rk[r] = [w[r * 4], w[r * 4 + 1], w[r * 4 + 2], w[r * 4 + 3]];
        }
        Self { rk }
    }

    fn encrypt_block(&self, block: &[u8; 16]) -> [u8; 16] {
        let mut t0 = u32::from_be_bytes(block[0..4].try_into().unwrap()) ^ self.rk[0][0];
        let mut t1 = u32::from_be_bytes(block[4..8].try_into().unwrap()) ^ self.rk[0][1];
        let mut t2 = u32::from_be_bytes(block[8..12].try_into().unwrap()) ^ self.rk[0][2];
        let mut t3 = u32::from_be_bytes(block[12..16].try_into().unwrap()) ^ self.rk[0][3];

        for r in 1..14 {
            let k = &self.rk[r];
            let s0 = TE0[(t0 >> 24) as u8 as usize]
                ^ TE1[(t1 >> 16) as u8 as usize]
                ^ TE2[(t2 >> 8) as u8 as usize]
                ^ TE3[t3 as u8 as usize]
                ^ k[0];
            let s1 = TE0[(t1 >> 24) as u8 as usize]
                ^ TE1[(t2 >> 16) as u8 as usize]
                ^ TE2[(t3 >> 8) as u8 as usize]
                ^ TE3[t0 as u8 as usize]
                ^ k[1];
            let s2 = TE0[(t2 >> 24) as u8 as usize]
                ^ TE1[(t3 >> 16) as u8 as usize]
                ^ TE2[(t0 >> 8) as u8 as usize]
                ^ TE3[t1 as u8 as usize]
                ^ k[2];
            let s3 = TE0[(t3 >> 24) as u8 as usize]
                ^ TE1[(t0 >> 16) as u8 as usize]
                ^ TE2[(t1 >> 8) as u8 as usize]
                ^ TE3[t2 as u8 as usize]
                ^ k[3];
            t0 = s0;
            t1 = s1;
            t2 = s2;
            t3 = s3;
        }

        let k = &self.rk[14];
        let c0 = u32::from_be_bytes([
            AES_SBOX[(t0 >> 24) as u8 as usize],
            AES_SBOX[(t1 >> 16) as u8 as usize],
            AES_SBOX[(t2 >> 8) as u8 as usize],
            AES_SBOX[t3 as u8 as usize],
        ]) ^ k[0];
        let c1 = u32::from_be_bytes([
            AES_SBOX[(t1 >> 24) as u8 as usize],
            AES_SBOX[(t2 >> 16) as u8 as usize],
            AES_SBOX[(t3 >> 8) as u8 as usize],
            AES_SBOX[t0 as u8 as usize],
        ]) ^ k[1];
        let c2 = u32::from_be_bytes([
            AES_SBOX[(t2 >> 24) as u8 as usize],
            AES_SBOX[(t3 >> 16) as u8 as usize],
            AES_SBOX[(t0 >> 8) as u8 as usize],
            AES_SBOX[t1 as u8 as usize],
        ]) ^ k[2];
        let c3 = u32::from_be_bytes([
            AES_SBOX[(t3 >> 24) as u8 as usize],
            AES_SBOX[(t0 >> 16) as u8 as usize],
            AES_SBOX[(t1 >> 8) as u8 as usize],
            AES_SBOX[t2 as u8 as usize],
        ]) ^ k[3];

        let mut out = [0u8; 16];
        out[0..4].copy_from_slice(&c0.to_be_bytes());
        out[4..8].copy_from_slice(&c1.to_be_bytes());
        out[8..12].copy_from_slice(&c2.to_be_bytes());
        out[12..16].copy_from_slice(&c3.to_be_bytes());
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
        assert_eq!(Aes256::new(&key).encrypt_block(&pt), expected);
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
