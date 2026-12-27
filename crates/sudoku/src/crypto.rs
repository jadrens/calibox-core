// SPDX-License-Identifier: GPL-3.0-or-later
// Ported from github.com/SUDOKU-ASCII/tsudoku (GPL-3.0). See ../THIRD-PARTY.md.

use aws_lc_rs::signature::{ED25519_PUBLIC_KEY_LEN, Ed25519KeyPair, KeyPair};
use rand::RngCore;
use rand::rngs::OsRng;
use subtle::ConstantTimeEq;
use x25519_dalek::{PublicKey, StaticSecret};

const SHAKE256_RATE: usize = 136;

const RC: [u64; 24] = [
    0x0000_0000_0000_0001,
    0x0000_0000_0000_8082,
    0x8000_0000_0000_808a,
    0x8000_0000_8000_8000,
    0x0000_0000_0000_808b,
    0x0000_0000_8000_0001,
    0x8000_0000_8000_8081,
    0x8000_0000_0000_8009,
    0x0000_0000_0000_008a,
    0x0000_0000_0000_0088,
    0x0000_0000_8000_8009,
    0x0000_0000_8000_000a,
    0x0000_0000_8000_808b,
    0x8000_0000_0000_008b,
    0x8000_0000_0000_8089,
    0x8000_0000_0000_8003,
    0x8000_0000_0000_8002,
    0x8000_0000_0000_0080,
    0x0000_0000_0000_800a,
    0x8000_0000_8000_000a,
    0x8000_0000_8000_8081,
    0x8000_0000_0000_8080,
    0x0000_0000_8000_0001,
    0x8000_0000_8000_8008,
];

const RHO: [u32; 24] = [
    1, 3, 6, 10, 15, 21, 28, 36, 45, 55, 2, 14, 27, 41, 56, 8, 25, 43, 62, 18, 39, 61, 20, 44,
];

const PI: [usize; 24] = [
    10, 7, 11, 17, 18, 3, 5, 16, 8, 21, 24, 4, 15, 23, 19, 13, 12, 2, 20, 14, 22, 9, 6, 1,
];

fn keccak_f1600(st: &mut [u64; 25]) {
    for &rc in &RC {
        let mut c = [0u64; 5];
        for x in 0..5 {
            c[x] = st[x] ^ st[x + 5] ^ st[x + 10] ^ st[x + 15] ^ st[x + 20];
        }
        for x in 0..5 {
            let d = c[(x + 4) % 5] ^ c[(x + 1) % 5].rotate_left(1);
            for y in (0..25).step_by(5) {
                st[y + x] ^= d;
            }
        }
        let mut cur = st[1];
        for i in 0..24 {
            let j = PI[i];
            let tmp = st[j];
            st[j] = cur.rotate_left(RHO[i]);
            cur = tmp;
        }
        for y in (0..25).step_by(5) {
            let t = [st[y], st[y + 1], st[y + 2], st[y + 3], st[y + 4]];
            for x in 0..5 {
                st[y + x] = t[x] ^ ((!t[(x + 1) % 5]) & t[(x + 2) % 5]);
            }
        }
        st[0] ^= rc;
    }
}

pub struct Shake256 {
    state: [u64; 25],
    buf: [u8; SHAKE256_RATE],
    pos: usize,
    squeezing: bool,
}

impl Default for Shake256 {
    fn default() -> Self {
        Self::new()
    }
}

impl Shake256 {
    pub fn new() -> Self {
        Self {
            state: [0u64; 25],
            buf: [0u8; SHAKE256_RATE],
            pos: 0,
            squeezing: false,
        }
    }

    pub fn absorb(&mut self, mut data: &[u8]) {
        debug_assert!(!self.squeezing);
        while !data.is_empty() {
            let take = (SHAKE256_RATE - self.pos).min(data.len());
            for i in 0..take {
                self.buf[self.pos + i] ^= data[i];
            }
            self.pos += take;
            data = &data[take..];
            if self.pos == SHAKE256_RATE {
                self.xor_buf_into_state();
                keccak_f1600(&mut self.state);
                self.buf = [0u8; SHAKE256_RATE];
                self.pos = 0;
            }
        }
    }

    fn finalize(&mut self) {
        self.buf[self.pos] ^= 0x1f;
        self.buf[SHAKE256_RATE - 1] ^= 0x80;
        self.xor_buf_into_state();
        keccak_f1600(&mut self.state);
        self.export_state_to_buf();
        self.pos = 0;
        self.squeezing = true;
    }

    pub fn squeeze_xor(&mut self, mut dst: &mut [u8]) {
        if !self.squeezing {
            self.finalize();
        }
        while !dst.is_empty() {
            if self.pos == SHAKE256_RATE {
                keccak_f1600(&mut self.state);
                self.export_state_to_buf();
                self.pos = 0;
            }
            let take = (SHAKE256_RATE - self.pos).min(dst.len());
            for i in 0..take {
                dst[i] ^= self.buf[self.pos + i];
            }
            self.pos += take;
            dst = &mut dst[take..];
        }
    }

    fn xor_buf_into_state(&mut self) {
        for (i, chunk) in self.buf.chunks_exact(8).enumerate() {
            self.state[i] ^= u64::from_le_bytes(chunk.try_into().unwrap());
        }
    }

    fn export_state_to_buf(&mut self) {
        for (i, chunk) in self.buf.chunks_exact_mut(8).enumerate() {
            chunk.copy_from_slice(&self.state[i].to_le_bytes());
        }
    }
}

#[derive(Clone)]
pub struct Csprng {
    words: [u64; 4],
    idx: usize,
}

impl Default for Csprng {
    fn default() -> Self {
        Self::new()
    }
}

impl Csprng {
    pub fn new() -> Self {
        let mut r = Self {
            words: [0u64; 4],
            idx: 4,
        };
        r.refill();
        r
    }

    fn refill(&mut self) {
        let mut raw = [0u8; 32];
        OsRng.fill_bytes(&mut raw);
        for (i, chunk) in raw.chunks_exact(8).enumerate() {
            self.words[i] = u64::from_le_bytes(chunk.try_into().unwrap());
        }
        self.idx = 0;
    }

    #[inline]
    pub fn next_u64(&mut self) -> u64 {
        if self.idx >= 4 {
            self.refill();
        }
        let v = self.words[self.idx];
        self.idx += 1;
        v
    }
}

#[inline]
pub fn below(x: u64, n: usize) -> usize {
    (((x & 0xffff_ffff) * (n as u64)) >> 32) as usize
}

pub fn random_bytes<const N: usize>() -> [u8; N] {
    let mut out = [0u8; N];
    OsRng.fill_bytes(&mut out);
    out
}

pub fn x25519_dh(priv_bytes: &[u8; 32], pub_bytes: &[u8; 32]) -> Option<[u8; 32]> {
    let secret = StaticSecret::from(*priv_bytes);
    let public = PublicKey::from(*pub_bytes);
    let shared = secret.diffie_hellman(&public);
    let out = shared.to_bytes();
    if bool::from(out.ct_eq(&[0u8; 32])) {
        return None;
    }
    Some(out)
}

pub fn x25519_public(priv_bytes: &[u8; 32]) -> [u8; 32] {
    let secret = StaticSecret::from(*priv_bytes);
    PublicKey::from(&secret).to_bytes()
}

pub fn ed25519_self_signed_cert(seed: &[u8; 32]) -> anyhow::Result<(Vec<u8>, Vec<u8>, [u8; 32])> {
    let kp = Ed25519KeyPair::from_seed_unchecked(seed)
        .map_err(|_| anyhow::anyhow!("sudoku: invalid ed25519 seed"))?;
    let mut pub_bytes = [0u8; ED25519_PUBLIC_KEY_LEN];
    pub_bytes.copy_from_slice(kp.public_key().as_ref());

    let mut pkcs8 = Vec::with_capacity(48);
    pkcs8.extend_from_slice(&[
        0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04,
        0x20,
    ]);
    pkcs8.extend_from_slice(seed);

    let mut tbs_body = Vec::with_capacity(128);
    tbs_body.extend_from_slice(&[0xa0, 0x03, 0x02, 0x01, 0x02]);
    tbs_body.extend_from_slice(&[0x02, 0x01, 0x01]);
    tbs_body.extend_from_slice(&[0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70]);
    tbs_body.extend_from_slice(&[0x30, 0x00]);
    tbs_body.extend_from_slice(&[0x30, 0x20]);
    tbs_body.extend_from_slice(&[0x17, 0x0d]);
    tbs_body.extend_from_slice(b"700101000000Z");
    tbs_body.extend_from_slice(&[0x18, 0x0f]);
    tbs_body.extend_from_slice(b"20991231235959Z");
    tbs_body.extend_from_slice(&[0x30, 0x00]);
    tbs_body.extend_from_slice(&[
        0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
    ]);
    tbs_body.extend_from_slice(&pub_bytes);

    let tbs = der_seq(&tbs_body);
    let sig = kp.sign(&tbs);

    let mut cert_body = Vec::with_capacity(tbs.len() + 76);
    cert_body.extend_from_slice(&tbs);
    cert_body.extend_from_slice(&[0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70]);
    cert_body.extend_from_slice(&[0x03, 0x41, 0x00]);
    cert_body.extend_from_slice(sig.as_ref());

    let cert_der = der_seq(&cert_body);
    Ok((cert_der, pkcs8, pub_bytes))
}

pub fn ed25519_public_from_seed(seed: &[u8; 32]) -> anyhow::Result<[u8; 32]> {
    let kp = Ed25519KeyPair::from_seed_unchecked(seed)
        .map_err(|_| anyhow::anyhow!("sudoku: invalid ed25519 seed"))?;
    let mut out = [0u8; 32];
    out.copy_from_slice(kp.public_key().as_ref());
    Ok(out)
}

fn der_seq(body: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(4 + body.len());
    out.push(0x30);
    let len = body.len();
    if len < 0x80 {
        out.push(len as u8);
    } else if len <= 0xff {
        out.push(0x81);
        out.push(len as u8);
    } else {
        out.push(0x82);
        out.extend_from_slice(&(len as u16).to_be_bytes());
    }
    out.extend_from_slice(body);
    out
}
