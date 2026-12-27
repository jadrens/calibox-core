//! Hides ADTP packets inside QUIC packets, under keys that come from the ADTP PSK.

use std::ops::Range;

use aes::Aes128;
use aes::cipher::{BlockEncrypt, KeyInit};
use chacha20poly1305::{ChaCha20Poly1305, aead::AeadInPlace};
use rand::RngCore;

use super::tls::HIDDEN;

const TAG: usize = 16;
const NONCE: usize = 12;
pub(super) const SEED: usize = 8;
const COVERED: usize = 6;
const PROTECTED_BITS: u8 = 0x1f;
const SEALED: u8 = 1;
const HIDDEN_NOTE: usize = 2;
pub(super) const MAX_HIDDEN: usize = HIDDEN - SEAL_OVERHEAD - HIDDEN_NOTE;

pub(super) const MIN_DATA: usize = 10 + TAG;
pub(super) const SEAL_OVERHEAD: usize = NONCE + TAG;

struct Lane {
    mask: Aes128,
    check: Aes128,
    aead: ChaCha20Poly1305,
}

impl Lane {
    fn new(psk: &[u8; 32], context: &str) -> Self {
        let mut keys = [0; 64];
        blake3::Hasher::new_derive_key(context)
            .update(psk)
            .finalize_xof()
            .fill(&mut keys);
        Self {
            mask: Aes128::new_from_slice(&keys[..16]).expect("16-byte key"),
            check: Aes128::new_from_slice(&keys[16..32]).expect("16-byte key"),
            aead: ChaCha20Poly1305::new_from_slice(&keys[32..]).expect("32-byte key"),
        }
    }

    fn check(&self, seed: &[u8]) -> [u8; NONCE - SEED] {
        let mut block = aes::Block::default();
        block[..SEED].copy_from_slice(seed);
        self.check.encrypt_block(&mut block);
        [block[0], block[1], block[2], block[3]]
    }

    fn seal(&self, dcid: &[u8], note: &[u8], packet: &[u8], padding: usize) -> Vec<u8> {
        let mut nonce = [0; NONCE];
        rand::thread_rng().fill_bytes(&mut nonce[..SEED]);
        let check = self.check(&nonce[..SEED]);
        nonce[SEED..].copy_from_slice(&check);
        let mut out = Vec::with_capacity(SEAL_OVERHEAD + note.len() + packet.len() + padding);
        out.extend_from_slice(&nonce);
        out.extend_from_slice(note);
        out.extend_from_slice(packet);
        out.resize(out.len() + padding, 0);
        let tag = self
            .aead
            .encrypt_in_place_detached(&nonce.into(), dcid, &mut out[NONCE..])
            .expect("a datagram is far below the ChaCha20 limit");
        out.extend_from_slice(&tag);
        out
    }

    fn open(&self, dcid: &[u8], buf: &mut [u8]) -> Option<Range<usize>> {
        if buf.len() < SEAL_OVERHEAD || buf[SEED..NONCE] != self.check(&buf[..SEED]) {
            return None;
        }
        let nonce: [u8; NONCE] = buf[..NONCE].try_into().ok()?;
        let end = buf.len() - TAG;
        let tag: [u8; TAG] = buf[end..].try_into().ok()?;
        self.aead
            .decrypt_in_place_detached(&nonce.into(), dcid, &mut buf[NONCE..end], &tag.into())
            .ok()?;
        Some(NONCE..end)
    }

    #[inline]
    fn mask(&self, packet: &[u8]) -> aes::Block {
        let mut block = aes::Block::clone_from_slice(&packet[packet.len() - TAG..]);
        self.mask.encrypt_block(&mut block);
        block
    }
}

#[derive(Debug, PartialEq, Eq)]
pub(super) enum Short {
    Data(Range<usize>),
    Sealed(Range<usize>),
}

pub(super) struct Veil {
    tx: Lane,
    rx: Lane,
}

impl Veil {
    pub(super) fn new(psk: &[u8; 32], is_server: bool) -> Self {
        let up = Lane::new(psk, "calibox adtp-udp-quic client to server");
        let down = Lane::new(psk, "calibox adtp-udp-quic server to client");
        if is_server {
            Self { tx: down, rx: up }
        } else {
            Self { tx: up, rx: down }
        }
    }

    pub(super) fn seal(&self, dcid: &[u8], packet: &[u8]) -> Vec<u8> {
        self.tx.seal(dcid, &[], packet, 0)
    }

    pub(super) fn hide(&self, dcid: &[u8], packet: &[u8]) -> Vec<u8> {
        let note = (packet.len() as u16).to_be_bytes();
        self.tx.seal(dcid, &note, packet, MAX_HIDDEN - packet.len())
    }

    pub(super) fn unhide(&self, dcid: &[u8], hidden: &mut [u8]) -> Option<Range<usize>> {
        let plain = self.rx.open(dcid, hidden)?;
        let (note, packet) = hidden[plain.clone()].split_first_chunk::<HIDDEN_NOTE>()?;
        let len = usize::from(u16::from_be_bytes(*note));
        let start = plain.start + HIDDEN_NOTE;
        (len <= packet.len()).then_some(start..start + len)
    }

    pub(super) fn open(&self, dcid: &[u8], buf: &mut [u8]) -> Option<Range<usize>> {
        self.rx.open(dcid, buf)
    }

    #[inline]
    pub(super) fn put_data(&self, out: &mut Vec<u8>, dcid: &[u8], packet: &[u8]) {
        let mask = self.tx.mask(packet);
        out.push(0x40 | mask[0] & PROTECTED_BITS);
        out.extend_from_slice(dcid);
        let head = out.len();
        out.extend_from_slice(packet);
        for (byte, m) in out[head..head + COVERED].iter_mut().zip(&mask[1..]) {
            *byte ^= m;
        }
    }

    pub(super) fn put_sealed(
        &self,
        out: &mut Vec<u8>,
        dcid: &[u8],
        note: &[u8],
        packet: &[u8],
        padding: usize,
    ) {
        let sealed = self.tx.seal(&[], note, packet, padding);
        let mask = self.tx.mask(&sealed);
        out.push(0x40 | (mask[0] ^ SEALED) & PROTECTED_BITS);
        out.extend_from_slice(dcid);
        out.extend_from_slice(&sealed);
    }

    #[inline]
    pub(super) fn peek_short(&self, buf: &[u8], dcid_len: usize) -> bool {
        let start = 1 + dcid_len;
        if buf.len() < start + MIN_DATA || buf[0] & 0xc0 != 0x40 {
            return false;
        }
        let mask = self.rx.mask(buf);
        match (buf[0] ^ mask[0]) & PROTECTED_BITS {
            0 => true,
            SEALED => {
                let body = &buf[start..];
                body.len() >= SEAL_OVERHEAD && body[SEED..NONCE] == self.rx.check(&body[..SEED])
            }
            _ => false,
        }
    }

    #[inline]
    pub(super) fn open_short(&self, buf: &mut [u8], dcid_len: usize) -> Option<Short> {
        let start = 1 + dcid_len;
        if buf.len() < start + MIN_DATA || buf[0] & 0xc0 != 0x40 {
            return None;
        }
        let mask = self.rx.mask(buf);
        match (buf[0] ^ mask[0]) & PROTECTED_BITS {
            0 => {
                for (byte, m) in buf[start..start + COVERED].iter_mut().zip(&mask[1..]) {
                    *byte ^= m;
                }
                Some(Short::Data(start..buf.len()))
            }
            SEALED => {
                let plain = self.rx.open(&[], &mut buf[start..])?;
                Some(Short::Sealed(start + plain.start..start + plain.end))
            }
            _ => None,
        }
    }
}
