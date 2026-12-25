//! QUIC v1 long-header packets: Initial protection (RFC 9001 §5) and the plain framing around
//! packets whose contents an observer cannot open.

use std::ops::Range;

use aes::Aes128;
use aes::cipher::{BlockEncrypt, KeyInit};
use aes_gcm::{Aes128Gcm, aead::AeadInPlace};
use hkdf::Hkdf;
use rand::Rng;
use sha2::Sha256;

use crate::wire::{decode_varint, encode_varint};

const VERSION: [u8; 4] = [0, 0, 0, 1];
const INITIAL_SALT: [u8; 20] = [
    0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17, 0x9a, 0xe6, 0xa4, 0xc8, 0x0c, 0xad,
    0xcc, 0xbb, 0x7f, 0x0a,
];
const TAG: usize = 16;
const MAX_CID: usize = 20;

pub(super) const INITIAL: u8 = 0;
pub(super) const ZERO_RTT: u8 = 1;
pub(super) const HANDSHAKE: u8 = 2;
const RETRY: u8 = 3;

/// One direction of Initial packet protection.
pub(super) struct InitialKeys {
    aead: Aes128Gcm,
    iv: [u8; 12],
    hp: Aes128,
}

impl InitialKeys {
    /// Keys for what the client sends; `dcid` is its first destination connection ID.
    pub(super) fn client(dcid: &[u8]) -> Self {
        Self::derive(dcid, b"client in")
    }

    pub(super) fn server(dcid: &[u8]) -> Self {
        Self::derive(dcid, b"server in")
    }

    fn derive(dcid: &[u8], side: &[u8]) -> Self {
        let (_, initial) = Hkdf::<Sha256>::extract(Some(&INITIAL_SALT), dcid);
        let secret: [u8; 32] = expand(&initial, side);
        let secret = Hkdf::<Sha256>::from_prk(&secret).expect("32-byte secret");
        Self {
            aead: Aes128Gcm::new(&expand::<16>(&secret, b"quic key").into()),
            iv: expand(&secret, b"quic iv"),
            hp: Aes128::new(&expand::<16>(&secret, b"quic hp").into()),
        }
    }

    /// Append one protected Initial with an empty token.
    pub(super) fn seal(
        &self,
        out: &mut Vec<u8>,
        dcid: &[u8],
        scid: &[u8],
        pn: u32,
        pn_len: usize,
        frames: &[u8],
    ) {
        let start = out.len();
        out.push(0xc0 | (pn_len - 1) as u8);
        connection_ids(out, dcid, scid);
        out.push(0);
        length(out, pn_len + frames.len() + TAG);
        let pn_at = out.len();
        out.extend_from_slice(&pn.to_be_bytes()[4 - pn_len..]);
        let body = out.len();
        out.extend_from_slice(frames);

        let mut nonce = self.iv;
        for (n, p) in nonce[8..].iter_mut().zip(pn.to_be_bytes()) {
            *n ^= p;
        }
        let (head, payload) = out.split_at_mut(body);
        let tag = self
            .aead
            .encrypt_in_place_detached(&nonce.into(), &head[start..], payload)
            .expect("an Initial is far below the AES-GCM limit");
        out.extend_from_slice(&tag);

        let mut mask = aes::Block::clone_from_slice(&out[pn_at + 4..pn_at + 4 + 16]);
        self.hp.encrypt_block(&mut mask);
        out[start] ^= mask[0] & 0x0f;
        for i in 0..pn_len {
            out[pn_at + i] ^= mask[1 + i];
        }
    }

    /// Remove the protection of an Initial whose packet number and payload are at `body`. Returns
    /// the packet number and the frames.
    pub(super) fn open(&self, packet: &[u8], body: Range<usize>) -> Option<(u32, Vec<u8>)> {
        let sample = packet.get(body.start + 4..body.start + 20)?;
        let mut mask = aes::Block::clone_from_slice(sample);
        self.hp.encrypt_block(&mut mask);
        let mut head = packet[..body.start].to_vec();
        head[0] ^= mask[0] & 0x0f;
        let pn_len = usize::from(head[0] & 3) + 1;
        let payload = body.start + pn_len;
        let mut pn = 0;
        for (byte, m) in packet[body.start..payload].iter().zip(&mask[1..]) {
            head.push(byte ^ m);
            pn = pn << 8 | u32::from(byte ^ m);
        }
        let end = body.end.checked_sub(TAG).filter(|&end| end >= payload)?;
        let mut frames = packet[payload..end].to_vec();
        let mut nonce = self.iv;
        for (n, p) in nonce[8..].iter_mut().zip(pn.to_be_bytes()) {
            *n ^= p;
        }
        let tag: [u8; TAG] = packet[end..body.end].try_into().ok()?;
        self.aead
            .decrypt_in_place_detached(&nonce.into(), &head, &mut frames, &tag.into())
            .ok()?;
        Some((pn, frames))
    }
}

/// `HKDF-Expand-Label` of TLS 1.3 with an empty context.
fn expand<const N: usize>(secret: &Hkdf<Sha256>, label: &[u8]) -> [u8; N] {
    let mut info = vec![0, N as u8, 6 + label.len() as u8];
    info.extend_from_slice(b"tls13 ");
    info.extend_from_slice(label);
    info.push(0);
    let mut out = [0; N];
    secret
        .expand(&info, &mut out)
        .expect("short HKDF-Expand output");
    out
}

/// Bytes an Initial with a one-byte packet number adds to its frames.
pub(super) const fn initial_overhead(dcid: usize, scid: usize) -> usize {
    1 + 4 + 1 + dcid + 1 + scid + 1 + 2 + 1 + TAG
}

/// Bytes [`opaque`] adds to its body.
pub(super) const fn opaque_overhead(dcid: usize, scid: usize) -> usize {
    1 + 4 + 1 + dcid + 1 + scid + 2
}

/// Append a 0-RTT or Handshake packet. `body` has to look random: it stands for the packet number,
/// the ciphertext and the tag, whose keys no observer has.
pub(super) fn opaque(out: &mut Vec<u8>, ty: u8, dcid: &[u8], scid: &[u8], body: &[u8]) {
    out.push(0xc0 | ty << 4 | rand::thread_rng().gen_range(0..16));
    connection_ids(out, dcid, scid);
    length(out, body.len());
    out.extend_from_slice(body);
}

fn connection_ids(out: &mut Vec<u8>, dcid: &[u8], scid: &[u8]) {
    out.extend_from_slice(&VERSION);
    out.push(dcid.len() as u8);
    out.extend_from_slice(dcid);
    out.push(scid.len() as u8);
    out.extend_from_slice(scid);
}

/// The Length field, always two bytes wide as in common implementations.
fn length(out: &mut Vec<u8>, len: usize) {
    debug_assert!(len < 1 << 14);
    out.extend_from_slice(&(len as u16 | 0x4000).to_be_bytes());
}

/// Where the parts of a long-header packet are.
#[derive(Debug, PartialEq, Eq)]
pub(super) struct Long {
    pub(super) ty: u8,
    pub(super) dcid: Range<usize>,
    /// Packet number and protected payload.
    pub(super) body: Range<usize>,
}

/// Parse the long-header packet at the start of `buf`; the next coalesced one starts at `body.end`.
pub(super) fn parse_long(buf: &[u8]) -> Option<Long> {
    let first = *buf.first()?;
    if first & 0xc0 != 0xc0 || buf.get(1..5)? != VERSION {
        return None;
    }
    let ty = first >> 4 & 3;
    if ty == RETRY {
        return None;
    }
    let dcid = connection_id(buf, 5)?;
    let scid = connection_id(buf, dcid.end)?;
    let mut at = scid.end;
    if ty == INITIAL {
        let (token, n) = decode_varint(buf.get(at..)?).ok()?;
        at = (at + n).checked_add(usize::try_from(token).ok()?)?;
    }
    let (len, n) = decode_varint(buf.get(at..)?).ok()?;
    let start = at + n;
    let end = start.checked_add(usize::try_from(len).ok()?)?;
    (end <= buf.len()).then_some(Long {
        ty,
        dcid,
        body: start..end,
    })
}

pub(super) fn is_long(buf: &[u8]) -> bool {
    buf.first().is_some_and(|b| b & 0x80 != 0)
}

/// Destination and source connection ID of a long-header packet of any QUIC version (RFC 8999).
pub(super) fn connection_ids_of(buf: &[u8]) -> Option<(&[u8], &[u8])> {
    if !is_long(buf) {
        return None;
    }
    let dcid = connection_id(buf, 5)?;
    let scid = connection_id(buf, dcid.end)?;
    Some((&buf[dcid], &buf[scid]))
}

fn connection_id(buf: &[u8], at: usize) -> Option<Range<usize>> {
    let len = usize::from(*buf.get(at)?);
    let end = at + 1 + len;
    (len <= MAX_CID && end <= buf.len()).then_some(at + 1..end)
}

#[derive(Debug, PartialEq, Eq)]
pub(super) enum Frame<'a> {
    Padding(usize),
    Ping,
    Ack,
    Crypto(usize, &'a [u8]),
}

/// The frames of an Initial packet. Ends with a `None` inside when it meets another kind.
pub(super) fn frames(mut rest: &[u8]) -> impl Iterator<Item = Option<Frame<'_>>> {
    std::iter::from_fn(move || {
        if rest.is_empty() {
            return None;
        }
        let frame = next_frame(&mut rest);
        if frame.is_none() {
            rest = &[];
        }
        Some(frame)
    })
}

fn next_frame<'a>(rest: &mut &'a [u8]) -> Option<Frame<'a>> {
    let (&ty, tail) = rest.split_first()?;
    *rest = tail;
    let field = |rest: &mut &[u8]| {
        let (value, len) = decode_varint(rest).ok()?;
        *rest = &rest[len..];
        usize::try_from(value).ok()
    };
    Some(match ty {
        0 => {
            let more = rest.iter().take_while(|&&b| b == 0).count();
            *rest = &rest[more..];
            Frame::Padding(1 + more)
        }
        1 => Frame::Ping,
        2 | 3 => {
            let (_largest, _delay) = (field(rest)?, field(rest)?);
            let ranges = field(rest)?.min(rest.len());
            let ecn = if ty == 3 { 3 } else { 0 };
            for _ in 0..1 + 2 * ranges + ecn {
                field(rest)?;
            }
            Frame::Ack
        }
        6 => {
            let (offset, len) = (field(rest)?, field(rest)?);
            let data = rest.get(..len)?;
            *rest = &rest[len..];
            Frame::Crypto(offset, data)
        }
        _ => return None,
    })
}

pub(super) fn crypto_frame(out: &mut Vec<u8>, offset: usize, data: &[u8]) {
    out.push(0x06);
    encode_varint(offset as u64, out);
    encode_varint(data.len() as u64, out);
    out.extend_from_slice(data);
}

/// Acknowledge consecutive packets of a packet number space.
pub(super) fn ack_frame(out: &mut Vec<u8>, packets: Range<u8>) {
    let Some(largest) = packets.clone().next_back().map(u64::from) else {
        return;
    };
    out.push(0x02);
    encode_varint(largest, out);
    encode_varint(rand::thread_rng().gen_range(8..60), out);
    out.push(0);
    encode_varint(largest - u64::from(packets.start), out);
}
