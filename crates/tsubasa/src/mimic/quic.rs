// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

//! RFC 9001 QUIC v1 Initial/Handshake packet protection, frames, CRYPTO stream
//! reassembly, and short-header data-packet shaping matching `PROTOCOL.md` §8.

use aes::Aes128;
use aes::cipher::{BlockEncrypt, KeyInit, generic_array::GenericArray};
use aes_gcm::aead::{Aead, Payload};
use aes_gcm::{Aes128Gcm, Nonce};
use anyhow::{Result, bail, ensure};
use hkdf::Hkdf;
use rand::RngCore;
use rand::rngs::OsRng;
use sha2::Sha256;
use subtle::ConstantTimeEq;

use crate::crypto::Psk;

/// QUIC version 1 Initial salt (RFC 9001 §5.2).
pub const INITIAL_SALT_V1: [u8; 20] = [
    0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17, 0x9a, 0xe6, 0xa4, 0xc8, 0x0c, 0xad,
    0xcc, 0xbb, 0x7f, 0x0a,
];

/// QUIC frame types permitted in Initial and Handshake packets (RFC 9000 §12.4).
pub const FRAME_PADDING: u64 = 0x00;
pub const FRAME_PING: u64 = 0x01;
pub const FRAME_ACK: u64 = 0x02;
pub const FRAME_ACK_ECN: u64 = 0x03;
pub const FRAME_CRYPTO: u64 = 0x06;
pub const FRAME_CONNECTION_CLOSE: u64 = 0x1c;

/// Upper bound on buffered CRYPTO stream bytes per flight.
pub const MAX_CRYPTO_STREAM: usize = 64 * 1024;

/// AES-128-GCM tag size in bytes.
pub const AEAD_TAG_LEN: usize = 16;

/// Length of a short-header connection ID (bytes).
pub const SHORT_CONN_ID_LEN: usize = 8;
/// Wire overhead added by [`ShortHeader`] on client-to-server packets.
pub const DATA_OVERHEAD_CLIENT: usize = 1 + SHORT_CONN_ID_LEN;
/// Wire overhead added by [`ShortHeader`] on server-to-client packets.
pub const DATA_OVERHEAD_SERVER: usize = 1;

const SHORT_HDR_INNER: usize = 12; // session id (4) + counter (8)
const SHORT_SAMPLE_LEN: usize = 16;
const EARLY_HEADER_LEN: usize = 1 + 4 + 1 + SHORT_CONN_ID_LEN + 1 + 2;

/// Reports whether `b` is a QUIC v1 0-RTT early-data packet (`shortheader.go:IsEarly`).
pub fn is_early_packet(b: &[u8]) -> bool {
    b.len() > EARLY_HEADER_LEN
        && b.len() - EARLY_HEADER_LEN <= 0x3fff
        && (b[0] & 0xf0) == 0xd0
        && b[1..5] == [0, 0, 0, 1]
        && usize::from(b[5]) == SHORT_CONN_ID_LEN
        && b[6 + SHORT_CONN_ID_LEN] == 0
        && usize::from(u16::from_be_bytes([
            b[EARLY_HEADER_LEN - 2],
            b[EARLY_HEADER_LEN - 1],
        ])) == (0x4000 | (b.len() - EARLY_HEADER_LEN))
}

/// Reads a QUIC variable-length integer (RFC 9000 §16), returning `(value, bytes_read)`.
pub fn read_varint(b: &[u8]) -> Option<(u64, usize)> {
    let first = *b.first()?;
    let n = 1usize << (first >> 6);
    if b.len() < n {
        return None;
    }
    let mut v = u64::from(first & 0x3f);
    for &byte in &b[1..n] {
        v = (v << 8) | u64::from(byte);
    }
    Some((v, n))
}

/// Returns the byte length of the shortest QUIC varint encoding for `v`.
pub fn varint_len(v: u64) -> usize {
    if v < (1 << 6) {
        1
    } else if v < (1 << 14) {
        2
    } else if v < (1 << 30) {
        4
    } else {
        8
    }
}

/// Appends a QUIC varint `v` using `size` bytes (1, 2, 4, or 8), or the shortest encoding if `size == 0`.
pub fn append_varint(out: &mut Vec<u8>, v: u64, size: usize) {
    let width = if size == 0 { varint_len(v) } else { size };
    match width {
        1 => out.push(v as u8),
        2 => {
            out.push(0x40 | ((v >> 8) as u8));
            out.push(v as u8);
        }
        4 => {
            out.push(0x80 | ((v >> 24) as u8));
            out.push((v >> 16) as u8);
            out.push((v >> 8) as u8);
            out.push(v as u8);
        }
        _ => {
            out.push(0xc0 | ((v >> 56) as u8));
            out.push((v >> 48) as u8);
            out.push((v >> 40) as u8);
            out.push((v >> 32) as u8);
            out.push((v >> 24) as u8);
            out.push((v >> 16) as u8);
            out.push((v >> 8) as u8);
            out.push(v as u8);
        }
    }
}

/// TLS 1.3 `HKDF-Expand-Label` with `"tls13 "` prefix and empty context (RFC 8446 §7.1 / RFC 9001 §5.2).
fn expand_label(secret: &[u8], label: &str, out: &mut [u8]) -> Result<()> {
    let full_len = 6 + label.len();
    ensure!(
        full_len <= 255 && out.len() <= u16::MAX as usize,
        "mimic: HKDF label or length out of range"
    );
    let mut info = Vec::with_capacity(2 + 1 + full_len + 1);
    info.extend_from_slice(&(out.len() as u16).to_be_bytes());
    info.push(full_len as u8);
    info.extend_from_slice(b"tls13 ");
    info.extend_from_slice(label.as_bytes());
    info.push(0);
    let hk = Hkdf::<Sha256>::from_prk(secret)
        .map_err(|_| anyhow::anyhow!("mimic: invalid HKDF PRK length"))?;
    hk.expand(&info, out)
        .map_err(|_| anyhow::anyhow!("mimic: HKDF expand failed"))?;
    Ok(())
}

/// Computes the 5-byte AES-ECB header protection mask from a 16-byte sample (RFC 9001 §5.4.2).
pub fn header_mask(hp: &Aes128, sample: &[u8]) -> [u8; 5] {
    let mut block = GenericArray::clone_from_slice(&sample[..16]);
    hp.encrypt_block(&mut block);
    let mut mask = [0u8; 5];
    mask.copy_from_slice(&block[..5]);
    mask
}

/// Derives the Handshake packet header-protection cipher from PSK and ephemeral X25519 keys.
///
/// Matches `PROTOCOL.md` §8.2: `HKDF-Expand(psk, "tsubasa handshake hp|" || ephC || ephS, 16)`.
pub fn handshake_hp(psk: &Psk, eph_c: &[u8], eph_s: &[u8]) -> Result<Aes128> {
    let mut info = Vec::with_capacity(21 + eph_c.len() + eph_s.len());
    info.extend_from_slice(b"tsubasa handshake hp|");
    info.extend_from_slice(eph_c);
    info.extend_from_slice(eph_s);
    let hk = Hkdf::<Sha256>::from_prk(psk.as_bytes())
        .map_err(|_| anyhow::anyhow!("mimic: invalid PSK length"))?;
    let mut key = [0u8; 16];
    hk.expand(&info, &mut key)
        .map_err(|_| anyhow::anyhow!("mimic: handshake hp expand failed"))?;
    Ok(Aes128::new(GenericArray::from_slice(&key)))
}

/// One direction's RFC 9001 Initial packet protection keys.
#[derive(Clone)]
pub struct InitialKeys {
    aead: Aes128Gcm,
    iv: [u8; 12],
    hp: Aes128,
}

/// Both directions' RFC 9001 Initial keys derived from a client's DCID.
#[derive(Clone)]
pub struct InitialSecrets {
    pub client: InitialKeys,
    pub server: InitialKeys,
}

/// Derives client and server Initial keys for QUIC v1 from `dcid`.
pub fn derive_initial_secrets(dcid: &[u8]) -> Result<InitialSecrets> {
    let (initial_secret, _) = Hkdf::<Sha256>::extract(Some(&INITIAL_SALT_V1), dcid);
    let client = derive_direction_keys(initial_secret.as_slice(), "client in")?;
    let server = derive_direction_keys(initial_secret.as_slice(), "server in")?;
    Ok(InitialSecrets { client, server })
}

fn derive_direction_keys(initial_secret: &[u8], label: &str) -> Result<InitialKeys> {
    let mut secret = [0u8; 32];
    expand_label(initial_secret, label, &mut secret)?;
    let mut key = [0u8; 16];
    let mut iv = [0u8; 12];
    let mut hp_key = [0u8; 16];
    expand_label(&secret, "quic key", &mut key)?;
    expand_label(&secret, "quic iv", &mut iv)?;
    expand_label(&secret, "quic hp", &mut hp_key)?;
    Ok(InitialKeys {
        aead: Aes128Gcm::new(GenericArray::from_slice(&key)),
        iv,
        hp: Aes128::new(GenericArray::from_slice(&hp_key)),
    })
}

impl InitialKeys {
    fn nonce(&self, pn: u64) -> [u8; 12] {
        let mut n = self.iv;
        let pb = pn.to_be_bytes();
        for (dst, src) in n[4..].iter_mut().zip(pb.iter()) {
            *dst ^= *src;
        }
        n
    }

    /// Seals and header-protects a single QUIC packet.
    ///
    /// `hdr` is the unprotected header through the `pn_len`-byte packet number (1..=4).
    /// Its `Length` field must already account for `pn_len + payload.len() + 16`.
    pub fn seal(&self, hdr: &[u8], pn_len: usize, pn: u64, payload: &[u8]) -> Result<Vec<u8>> {
        ensure!(
            (1..=4).contains(&pn_len) && hdr.len() > pn_len,
            "mimic: bad packet number length"
        );
        ensure!(
            pn_len + payload.len() + AEAD_TAG_LEN >= 20,
            "mimic: packet too short for header protection sample"
        );
        let nonce = self.nonce(pn);
        let ct = self
            .aead
            .encrypt(
                Nonce::from_slice(&nonce),
                Payload {
                    msg: payload,
                    aad: hdr,
                },
            )
            .map_err(|_| anyhow::anyhow!("mimic: Initial AEAD seal failed"))?;
        let mut out = Vec::with_capacity(hdr.len() + ct.len());
        out.extend_from_slice(hdr);
        out.extend_from_slice(&ct);
        let pn_off = hdr.len() - pn_len;
        let mask = header_mask(&self.hp, &out[pn_off + 4..pn_off + 20]);
        if (out[0] & 0x80) != 0 {
            out[0] ^= mask[0] & 0x0f;
        } else {
            out[0] ^= mask[0] & 0x1f;
        }
        for (dst, m) in out[pn_off..pn_off + pn_len]
            .iter_mut()
            .zip(mask[1..].iter())
        {
            *dst ^= *m;
        }
        Ok(out)
    }

    /// Unprotects and decrypts a single QUIC packet, returning `(header, packet_number, payload)`.
    pub fn open(&self, pkt: &[u8], pn_off: usize, largest: i64) -> Result<(Vec<u8>, u64, Vec<u8>)> {
        ensure!(
            pn_off >= 1 && pkt.len().saturating_sub(20) >= pn_off,
            "mimic: packet too short"
        );
        let mask = header_mask(&self.hp, &pkt[pn_off + 4..pn_off + 20]);
        let mut first = pkt[0];
        if (first & 0x80) != 0 {
            first ^= mask[0] & 0x0f;
        } else {
            first ^= mask[0] & 0x1f;
        }
        let pn_len = usize::from(first & 0x03) + 1;
        ensure!(
            pkt.len() >= pn_off + pn_len + AEAD_TAG_LEN,
            "mimic: packet too short"
        );
        let mut hdr = pkt[..pn_off + pn_len].to_vec();
        hdr[0] = first;
        let mut truncated = 0u64;
        for (dst, m) in hdr[pn_off..pn_off + pn_len]
            .iter_mut()
            .zip(mask[1..].iter())
        {
            *dst ^= *m;
            truncated = (truncated << 8) | u64::from(*dst);
        }
        let pn = decode_packet_number(largest, truncated, (pn_len * 8) as u32);
        let nonce = self.nonce(pn);
        let payload = self
            .aead
            .decrypt(
                Nonce::from_slice(&nonce),
                Payload {
                    msg: &pkt[pn_off + pn_len..],
                    aad: &hdr,
                },
            )
            .map_err(|_| anyhow::anyhow!("mimic: packet protection does not verify"))?;
        Ok((hdr, pn, payload))
    }
}

/// Completes a truncated QUIC packet number (RFC 9000 Appendix A.3).
fn decode_packet_number(largest: i64, truncated: u64, bits: u32) -> u64 {
    let expected = if largest < 0 {
        0u64
    } else {
        (largest as u64).min((1u64 << 62) - 1).saturating_add(1)
    };
    let win = 1u64 << bits;
    let hwin = win / 2;
    let mask = win - 1;
    let candidate = (expected & !mask) | (truncated & mask);
    if candidate.saturating_add(hwin) <= expected && candidate < (1u64 << 62) - win {
        candidate + win
    } else if candidate > expected.saturating_add(hwin) && candidate >= win {
        candidate - win
    } else {
        candidate
    }
}

/// Parsed cleartext fields of a QUIC v1 Initial long header.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InitialHeader<'a> {
    pub dcid: &'a [u8],
    pub scid: &'a [u8],
    pub token: &'a [u8],
    pub pn_offset: usize,
    pub end: usize,
}

/// Parses the QUIC v1 Initial long header at the start of `b`.
pub fn parse_initial_header(b: &[u8]) -> Result<InitialHeader<'_>> {
    ensure!(b.len() >= 7, "mimic: packet too short");
    ensure!(
        (b[0] & 0xf0) == 0xc0 && b[1..5] == [0, 0, 0, 1],
        "mimic: not a QUIC version 1 Initial packet"
    );
    let mut p = 5usize;
    let dcid_len = usize::from(b[p]);
    p += 1;
    ensure!(dcid_len <= 20, "mimic: DCID too long");
    ensure!(p + dcid_len < b.len(), "mimic: packet too short");
    let dcid = &b[p..p + dcid_len];
    p += dcid_len;

    let scid_len = usize::from(b[p]);
    p += 1;
    ensure!(scid_len <= 20, "mimic: SCID too long");
    ensure!(p + scid_len <= b.len(), "mimic: packet too short");
    let scid = &b[p..p + scid_len];
    p += scid_len;

    let (tok_len, n) =
        read_varint(&b[p..]).ok_or_else(|| anyhow::anyhow!("mimic: bad token len"))?;
    p += n;
    ensure!(tok_len <= (b.len() - p) as u64, "mimic: packet too short");
    let token = &b[p..p + tok_len as usize];
    p += tok_len as usize;

    let (length, n) = read_varint(&b[p..]).ok_or_else(|| anyhow::anyhow!("mimic: bad length"))?;
    p += n;
    ensure!(
        length >= 20 && length <= (b.len() - p) as u64,
        "mimic: packet too short"
    );
    let pn_offset = p;
    let end = p + length as usize;
    Ok(InitialHeader {
        dcid,
        scid,
        token,
        pn_offset,
        end,
    })
}

/// Reads `(dcid, scid)` from any QUIC long-header packet (`b[0] & 0x80 != 0`).
pub fn long_header_cids(b: &[u8]) -> Option<(&[u8], &[u8])> {
    if b.len() < 7 || (b[0] & 0x80) == 0 {
        return None;
    }
    let dl = usize::from(b[5]);
    if b.len() < 6 + dl + 1 {
        return None;
    }
    let dcid = &b[6..6 + dl];
    let sl = usize::from(b[6 + dl]);
    if b.len() < 7 + dl + sl {
        return None;
    }
    Some((dcid, &b[7 + dl..7 + dl + sl]))
}

/// Cleartext byte overhead of an Initial long header with 0-byte token, 2-byte length, and 1-byte PN.
pub fn initial_header_overhead(dcid: &[u8], scid: &[u8]) -> usize {
    initial_header_overhead_with_token(dcid, scid, &[])
}

/// Cleartext byte overhead of an Initial long header with `token`, 2-byte length, and 1-byte PN.
pub fn initial_header_overhead_with_token(dcid: &[u8], scid: &[u8], token: &[u8]) -> usize {
    1 + 4 + 1 + dcid.len() + 1 + scid.len() + varint_len(token.len() as u64) + token.len() + 2 + 1
}

/// Builds an unprotected Initial long header through a 1-byte packet number.
pub fn build_initial_header(dcid: &[u8], scid: &[u8], payload_len: usize, pn: u64) -> Vec<u8> {
    build_initial_header_pn(dcid, scid, &[], payload_len, pn, 1)
}

/// Builds an unprotected Initial long header with `token` through a `pn_len`-byte packet number (1..=4).
pub fn build_initial_header_pn(
    dcid: &[u8],
    scid: &[u8],
    token: &[u8],
    payload_len: usize,
    pn: u64,
    pn_len: usize,
) -> Vec<u8> {
    assert!((1..=4).contains(&pn_len));
    let mut h = Vec::with_capacity(initial_header_overhead_with_token(dcid, scid, token) + pn_len);
    h.push(0xc0 | ((pn_len - 1) as u8));
    h.extend_from_slice(&[0, 0, 0, 1]);
    h.push(dcid.len() as u8);
    h.extend_from_slice(dcid);
    h.push(scid.len() as u8);
    h.extend_from_slice(scid);
    append_varint(&mut h, token.len() as u64, 0);
    h.extend_from_slice(token);
    append_varint(&mut h, payload_len as u64, 2);
    let pnb = (pn as u32).to_be_bytes();
    h.extend_from_slice(&pnb[4 - pn_len..]);
    h
}

/// Seals a single QUIC Initial packet padded with PADDING frames to exactly `size` bytes.
pub fn initial_packet(
    keys: &InitialKeys,
    dcid: &[u8],
    scid: &[u8],
    pn: u64,
    frames: &[u8],
    size: usize,
) -> Result<Vec<u8>> {
    initial_packet_with_token(keys, dcid, scid, &[], pn, frames, size)
}

/// Seals a single QUIC Initial packet carrying `token` and padded with PADDING frames to `size` bytes.
pub fn initial_packet_with_token(
    keys: &InitialKeys,
    dcid: &[u8],
    scid: &[u8],
    token: &[u8],
    pn: u64,
    frames: &[u8],
    size: usize,
) -> Result<Vec<u8>> {
    let overhead = initial_header_overhead_with_token(dcid, scid, token);
    ensure!(
        size > overhead + AEAD_TAG_LEN,
        "mimic: Initial size too small"
    );
    let room = size - overhead - AEAD_TAG_LEN;
    ensure!(
        room >= frames.len() && room >= 4,
        "mimic: Initial packet too small for frames"
    );
    let mut padded = Vec::with_capacity(room);
    padded.extend_from_slice(frames);
    padded.resize(room, FRAME_PADDING as u8);
    let hdr = build_initial_header_pn(dcid, scid, token, 1 + padded.len() + AEAD_TAG_LEN, pn, 1);
    let pkt = keys.seal(&hdr, 1, pn, &padded)?;
    ensure!(pkt.len() == size, "mimic: Initial packet length mismatch");
    Ok(pkt)
}

fn crypto_header_len(off: usize, len: usize) -> usize {
    1 + varint_len(off as u64) + varint_len(len as u64)
}

/// Draws how many leading bytes of the ClientHello go in the first Initial packet (`55..=86`),
/// matching Chrome 159 (`internal/mimic/chaff.go:front`).
pub fn draw_front() -> usize {
    55 + (OsRng.next_u32() as usize % 32)
}

/// Client Initial packet number byte width: Chrome encodes packet number `2` in 2 bytes and others in 1.
pub fn client_pn_len(pn: u64) -> usize {
    if pn == 2 { 2 } else { 1 }
}

/// Splits a ClientHello of `n` bytes across Initial packets matching Chrome 159 (`chaff.go:share`):
/// packet 1 carries `[0..front]` and `[end..n]`, packet 2 carries `[front..end]`.
pub fn share_runs(n: usize, room: usize, front: usize) -> Vec<Vec<(usize, usize)>> {
    let mut out = Vec::new();
    let mut at = 0usize;
    let mut end = n;
    if n > 0 {
        let most = crypto_header_len(n - 1, n);
        if front > 0 && front < n && room > 2 * most && n > room - 2 * most {
            let denom = room - most;
            let packets = (n + room - 1) / denom;
            let each = (n + most).div_ceil(packets);
            at = front;
            end = n
                .saturating_sub(each.saturating_sub(most + front))
                .max(front);
            out.push(vec![(0, front), (end, n)]);
        }
    }
    while out.is_empty() || at < end {
        let pn_len = client_pn_len((out.len() + 1) as u64);
        let hdr = crypto_header_len(at, end - at);
        let step = (room + 1).saturating_sub(pn_len + hdr).max(1);
        let to = end.min(at + step);
        out.push(vec![(at, to)]);
        at = to;
    }
    out
}

/// Scatters `runs` of `stream` across `CRYPTO` frames (with minimal varints), `2..=10` `PING` frames,
/// and random `PADDING` runs totaling `room` bytes (`internal/mimic/chaff.go:scatter`).
pub fn scatter_payload(stream: &[u8], runs: &[(usize, usize)], room: usize) -> Vec<u8> {
    let run_size = |(from, to): (usize, usize)| -> usize {
        if to == from {
            0
        } else {
            crypto_header_len(from, to - from) + (to - from)
        }
    };
    let used: usize = runs.iter().copied().map(run_size).sum();
    assert!(room >= used, "mimic: runs exceed packet room");
    let mut left = room - used;

    let mut rng_buf = [0u8; 8];
    OsRng.fill_bytes(&mut rng_buf);
    let mut s = u64::from_le_bytes(rng_buf) | 1;
    let mut rand_n = |bound: usize| -> usize {
        if bound <= 1 {
            return 0;
        }
        s ^= s << 13;
        s ^= s >> 7;
        s ^= s << 17;
        (s as usize) % bound
    };

    let non_empty: Vec<(usize, usize)> = runs
        .iter()
        .copied()
        .filter(|&(from, to)| to > from)
        .collect();
    if non_empty.is_empty() {
        return vec![FRAME_PADDING as u8; room];
    }

    let drawn = left > 0;
    let mut pieces = non_empty;
    if drawn {
        let max_end = pieces.iter().map(|&(_, to)| to).max().unwrap_or(0);
        let min_from = pieces.iter().map(|&(from, _)| from).min().unwrap_or(0);
        let most = crypto_header_len(max_end, max_end.saturating_sub(min_from));
        let splits = 2 + rand_n(9);
        for _ in 0..splits {
            let i = rand_n(pieces.len());
            let (from, to) = pieces[i];
            if left < most || to - from < 2 {
                continue;
            }
            let cut = from + 1 + rand_n(to - from - 1);
            let a = (from, cut);
            let b = (cut, to);
            let extra = (run_size(a) + run_size(b)).saturating_sub(run_size((from, to)));
            if extra > left {
                continue;
            }
            left -= extra;
            pieces[i] = a;
            pieces.push(b);
        }
    }

    let mut frames: Vec<Vec<u8>> = Vec::with_capacity(pieces.len() * 2 + 12);
    for (from, to) in pieces {
        let mut f = Vec::with_capacity(crypto_header_len(from, to - from) + (to - from));
        append_crypto_frame(&mut f, from as u64, &stream[from..to], 0, 0);
        frames.push(f);
    }
    if drawn {
        let pings = (2 + rand_n(9)).min(left);
        for _ in 0..pings {
            frames.push(vec![FRAME_PING as u8]);
        }
        left -= pings;
        let frame_count = frames.len();
        for _ in 0..frame_count {
            let n = rand_n(left + 1);
            frames.push(vec![FRAME_PADDING as u8; n]);
            left -= n;
        }
    }
    frames.push(vec![FRAME_PADDING as u8; left]);
    if drawn {
        for i in (1..frames.len()).rev() {
            let j = rand_n(i + 1);
            frames.swap(i, j);
        }
    }

    let mut out = Vec::with_capacity(room);
    for f in frames {
        out.extend_from_slice(&f);
    }
    debug_assert_eq!(out.len(), room);
    out
}

/// Convenience single-piece chaff wrapper around [`scatter_payload`].
pub fn chaff_payload(piece: &[u8], off: usize, room: usize) -> Vec<u8> {
    if piece.is_empty() {
        return vec![FRAME_PADDING as u8; room];
    }
    let _ = off;
    assert!(
        room >= crypto_header_len(off, piece.len()) + piece.len(),
        "mimic: chaff piece exceeds datagram room"
    );
    let mut padded_stream = vec![0u8; off + piece.len()];
    padded_stream[off..].copy_from_slice(piece);
    scatter_payload(&padded_stream, &[(off, off + piece.len())], room)
}

pub fn assemble_client_initial(
    keys: &InitialKeys,
    dcid: &[u8],
    scid: &[u8],
    hello: &[u8],
    datagram_size: usize,
    first_pn: u64,
) -> Result<Vec<Vec<u8>>> {
    assemble_client_initial_with_front(
        keys,
        dcid,
        scid,
        &[],
        hello,
        datagram_size,
        first_pn,
        draw_front(),
    )
}

#[allow(clippy::too_many_arguments)]
pub fn assemble_client_initial_with_front(
    keys: &InitialKeys,
    dcid: &[u8],
    scid: &[u8],
    token: &[u8],
    hello: &[u8],
    datagram_size: usize,
    first_pn: u64,
    front: usize,
) -> Result<Vec<Vec<u8>>> {
    ensure!(
        datagram_size >= 1200,
        "mimic: datagram size below QUIC minimum of 1200"
    );
    ensure!(
        dcid.len() <= 20 && scid.len() <= 20,
        "mimic: connection ID longer than QUIC allows"
    );
    ensure!(
        hello.len() <= MAX_CRYPTO_STREAM,
        "mimic: handshake bytes exceed CRYPTO stream bound"
    );
    let overhead = initial_header_overhead_with_token(dcid, scid, token);
    ensure!(
        datagram_size > overhead + AEAD_TAG_LEN,
        "mimic: datagram size too small"
    );
    let room = datagram_size - overhead - AEAD_TAG_LEN;
    ensure!(room >= 256, "mimic: datagram size too small for headers");

    let plan = share_runs(hello.len(), room, front);
    let mut out = Vec::with_capacity(plan.len());
    for (i, runs) in plan.into_iter().enumerate() {
        let pn = first_pn + i as u64;
        let pn_len = client_pn_len(pn);
        let hdr = build_initial_header_pn(dcid, scid, token, 1 + room + AEAD_TAG_LEN, pn, pn_len);
        let frames = scatter_payload(hello, &runs, room + 1 - pn_len);
        let pkt = keys.seal(&hdr, pn_len, pn, &frames)?;
        ensure!(
            pkt.len() == datagram_size,
            "mimic: assembled datagram size mismatch"
        );
        out.push(pkt);
    }
    Ok(out)
}

/// Cleartext byte overhead of a Handshake long header with 2-byte length and 4-byte PN.
pub fn handshake_header_len(dcid: &[u8], scid: &[u8]) -> usize {
    1 + 4 + 1 + dcid.len() + 1 + scid.len() + 2 + 4
}

/// Parses a QUIC v1 Handshake long header, returning `(dcid, scid, pn_offset, end)`.
pub fn parse_handshake_header(b: &[u8]) -> Result<(&[u8], &[u8], usize, usize)> {
    ensure!(b.len() >= 7, "mimic: packet too short");
    ensure!(
        (b[0] & 0xf0) == 0xe0 && b[1..5] == [0, 0, 0, 1],
        "mimic: not a QUIC version 1 Handshake packet"
    );
    let mut p = 5usize;
    let dl = usize::from(b[p]);
    p += 1;
    ensure!(dl <= 20 && dl < b.len() - p, "mimic: packet too short");
    let dcid = &b[p..p + dl];
    p += dl;
    let sl = usize::from(b[p]);
    p += 1;
    ensure!(sl <= 20 && sl <= b.len() - p, "mimic: packet too short");
    let scid = &b[p..p + sl];
    p += sl;
    let (length, n) = read_varint(&b[p..]).ok_or_else(|| anyhow::anyhow!("mimic: bad length"))?;
    p += n;
    ensure!(
        length >= 20 && length <= (b.len() - p) as u64,
        "mimic: packet too short"
    );
    Ok((dcid, scid, p, p + length as usize))
}

/// Builds and header-protects a Handshake packet filling a datagram of `size` bytes.
pub fn seal_handshake_packet(
    hp: &Aes128,
    dcid: &[u8],
    scid: &[u8],
    pn: u32,
    payload: &[u8],
    size: usize,
) -> Result<Vec<u8>> {
    let hdr_len = handshake_header_len(dcid, scid);
    ensure!(
        size >= hdr_len && payload.len() == size - hdr_len && payload.len() >= 16,
        "mimic: Handshake packet payload must fill datagram and hold a 16-byte sample"
    );
    let mut pkt = Vec::with_capacity(size);
    pkt.push(0xe3); // long header, fixed bit, Handshake (10), 4-byte PN
    pkt.extend_from_slice(&[0, 0, 0, 1]);
    pkt.push(dcid.len() as u8);
    pkt.extend_from_slice(dcid);
    pkt.push(scid.len() as u8);
    pkt.extend_from_slice(scid);
    append_varint(&mut pkt, (4 + payload.len()) as u64, 2);
    pkt.extend_from_slice(&pn.to_be_bytes());
    pkt.extend_from_slice(payload);

    let pn_off = hdr_len - 4;
    let mask = header_mask(hp, &pkt[pn_off + 4..pn_off + 20]);
    pkt[0] ^= mask[0] & 0x0f;
    for (dst, m) in pkt[pn_off..pn_off + 4].iter_mut().zip(mask[1..].iter()) {
        *dst ^= *m;
    }
    Ok(pkt)
}

/// Unprotects a Handshake packet's header under `hp`, returning `(packet_number, payload)`.
pub fn open_handshake_packet<'a>(hp: &Aes128, d: &'a [u8]) -> Result<(u32, &'a [u8])> {
    let (_, _, pn_off, end) = parse_handshake_header(d)?;
    ensure!(
        end == d.len() && pn_off + 20 <= d.len(),
        "mimic: packet too short"
    );
    let mask = header_mask(hp, &d[pn_off + 4..pn_off + 20]);
    ensure!(
        ((d[0] ^ (mask[0] & 0x0f)) & 0x03) == 3,
        "mimic: Handshake packet without a 4-byte packet number"
    );
    let pnb = [
        d[pn_off] ^ mask[1],
        d[pn_off + 1] ^ mask[2],
        d[pn_off + 2] ^ mask[3],
        d[pn_off + 3] ^ mask[4],
    ];
    Ok((u32::from_be_bytes(pnb), &d[pn_off + 4..end]))
}

/// A parsed QUIC frame from an Initial or Handshake packet payload.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum QuicFrame<'a> {
    Padding(usize),
    Ping,
    Ack {
        largest: u64,
        delay: u64,
        first_range: u64,
        ranges: Vec<(u64, u64)>,
    },
    Crypto {
        offset: u64,
        data: &'a [u8],
    },
    ConnectionClose {
        error_code: u64,
        reason: &'a [u8],
    },
}

/// Parses all QUIC frames in an Initial or Handshake packet payload.
pub fn parse_frames(p: &[u8]) -> Result<Vec<QuicFrame<'_>>> {
    let mut out = Vec::new();
    let mut i = 0usize;
    let take_varint = |idx: &mut usize| -> Result<u64> {
        let (v, n) = read_varint(&p[*idx..])
            .ok_or_else(|| anyhow::anyhow!("mimic: truncated QUIC frame varint"))?;
        *idx += n;
        Ok(v)
    };
    while i < p.len() {
        let frame_type = take_varint(&mut i)?;
        match frame_type {
            FRAME_PADDING => {
                let start = i - 1;
                while i < p.len() && p[i] == 0 {
                    i += 1;
                }
                out.push(QuicFrame::Padding(i - start));
            }
            FRAME_PING => out.push(QuicFrame::Ping),
            FRAME_ACK | FRAME_ACK_ECN => {
                let largest = take_varint(&mut i)?;
                let delay = take_varint(&mut i)?;
                let count = take_varint(&mut i)?;
                ensure!(
                    count <= p.len() as u64,
                    "mimic: ACK range count out of bounds"
                );
                let first_range = take_varint(&mut i)?;
                let mut ranges = Vec::with_capacity(count as usize);
                for _ in 0..count {
                    let gap = take_varint(&mut i)?;
                    let len = take_varint(&mut i)?;
                    ranges.push((gap, len));
                }
                if frame_type == FRAME_ACK_ECN {
                    for _ in 0..3 {
                        let _ = take_varint(&mut i)?;
                    }
                }
                out.push(QuicFrame::Ack {
                    largest,
                    delay,
                    first_range,
                    ranges,
                });
            }
            FRAME_CRYPTO => {
                let offset = take_varint(&mut i)?;
                let length = take_varint(&mut i)?;
                ensure!(
                    length <= (p.len() - i) as u64,
                    "mimic: CRYPTO frame exceeds payload"
                );
                let data = &p[i..i + length as usize];
                i += length as usize;
                out.push(QuicFrame::Crypto { offset, data });
            }
            FRAME_CONNECTION_CLOSE => {
                let error_code = take_varint(&mut i)?;
                let _frame_type = take_varint(&mut i)?;
                let length = take_varint(&mut i)?;
                ensure!(
                    length <= (p.len() - i) as u64,
                    "mimic: CONNECTION_CLOSE exceeds payload"
                );
                let reason = &p[i..i + length as usize];
                i += length as usize;
                out.push(QuicFrame::ConnectionClose { error_code, reason });
            }
            other => bail!("mimic: unexpected QUIC frame type {other:#x}"),
        }
    }
    Ok(out)
}

/// Appends a CRYPTO frame header and payload.
pub fn append_crypto_frame(
    out: &mut Vec<u8>,
    off: u64,
    data: &[u8],
    off_size: usize,
    len_size: usize,
) {
    out.push(FRAME_CRYPTO as u8);
    append_varint(out, off, off_size);
    append_varint(out, data.len() as u64, len_size);
    out.extend_from_slice(data);
}

/// Appends a minimal ACK frame acknowledging `largest`.
pub fn append_ack_frame(out: &mut Vec<u8>, largest: u64) {
    append_ack_ranges(out, &[largest]);
}

/// Appends an RFC 9000 §19.3 ACK frame acknowledging all packet numbers in `numbers`
/// (in any order and with duplicates), matching `quicassemble.go:ackFrame`.
pub fn append_ack_ranges(out: &mut Vec<u8>, numbers: &[u64]) {
    if numbers.is_empty() {
        out.push(FRAME_ACK as u8);
        out.extend_from_slice(&[0, 0, 0, 0]);
        return;
    }
    let mut sorted = numbers.to_vec();
    sorted.sort_unstable();
    sorted.dedup();

    let mut runs: Vec<(u64, u64)> = Vec::new();
    for &pn in sorted.iter().rev() {
        if let Some(last_run) = runs.last_mut()
            && last_run.0 == pn + 1
        {
            last_run.0 = pn;
        } else {
            runs.push((pn, pn));
        }
    }

    out.push(FRAME_ACK as u8);
    append_varint(out, runs[0].1, 0);
    out.push(0); // ack_delay = 0
    append_varint(out, (runs.len() - 1) as u64, 0);
    append_varint(out, runs[0].1 - runs[0].0, 0);
    for pair in runs.windows(2) {
        let prev = pair[0];
        let cur = pair[1];
        append_varint(out, prev.0 - cur.1 - 2, 0);
        append_varint(out, cur.1 - cur.0, 0);
    }
}

/// Builds a standalone ACK frame acknowledging all packet numbers in `numbers`.
pub fn ack_frame(numbers: &[u64]) -> Vec<u8> {
    let mut out = Vec::with_capacity(16);
    append_ack_ranges(&mut out, numbers);
    out
}

/// Reassembles out-of-order, duplicated, or overlapping CRYPTO frames within `MAX_CRYPTO_STREAM`.
#[derive(Default, Debug)]
pub struct CryptoAssembler {
    segments: Vec<(usize, Vec<u8>)>,
}

impl CryptoAssembler {
    pub fn new() -> Self {
        Self::default()
    }

    /// Inserts a CRYPTO frame chunk, merging overlapping intervals so memory stays bounded.
    /// Returns `false` if the chunk extends past `MAX_CRYPTO_STREAM`.
    pub fn add(&mut self, off: u64, data: &[u8]) -> bool {
        if off > MAX_CRYPTO_STREAM as u64 || data.len() > MAX_CRYPTO_STREAM - off as usize {
            return false;
        }
        if data.is_empty() {
            return true;
        }
        let start = off as usize;
        self.segments.push((start, data.to_vec()));
        self.segments.sort_by_key(|(s, _)| *s);

        let mut merged: Vec<(usize, Vec<u8>)> = Vec::with_capacity(self.segments.len());
        for (s, d) in self.segments.drain(..) {
            if let Some((last_s, last_d)) = merged.last_mut() {
                let last_end = *last_s + last_d.len();
                if s <= last_end {
                    let seg_end = s + d.len();
                    if seg_end > last_end {
                        last_d.extend_from_slice(&d[last_end - s..]);
                    }
                    continue;
                }
            }
            merged.push((s, d));
        }
        self.segments = merged;
        true
    }

    /// Returns contiguous stream bytes starting at offset 0 up to the first gap.
    pub fn contiguous(&self) -> Vec<u8> {
        match self.segments.first() {
            Some((0, data)) => data.clone(),
            _ => Vec::new(),
        }
    }
}

/// Derives a 16-byte AES-128 block cipher from `psk` and a domain-separation `label`.
fn derive_short_aes128(psk: &Psk, label: &[u8]) -> Aes128 {
    let hk = Hkdf::<Sha256>::from_prk(psk.as_bytes()).expect("PSK length is valid PRK");
    let mut key = [0u8; 16];
    hk.expand(label, &mut key)
        .expect("16 bytes is below HKDF-SHA256 output limit");
    Aes128::new(GenericArray::from_slice(&key))
}

/// Computes the deterministic 8-byte QUIC short-header connection ID for `(sid, path)`.
pub fn conn_id_for(psk: &Psk, sid: u32, path: u8) -> [u8; SHORT_CONN_ID_LEN] {
    let cid = derive_short_aes128(psk, b"tsubasa quic data cid v1");
    let mut block = [0u8; 16];
    block[..4].copy_from_slice(&sid.to_be_bytes());
    block[4] = path & 0x7f;
    let mut ga = GenericArray::from(block);
    cid.encrypt_block(&mut ga);
    let mut out = [0u8; SHORT_CONN_ID_LEN];
    out.copy_from_slice(&ga[..SHORT_CONN_ID_LEN]);
    out
}

/// QUIC short-header data-packet shaper matching `internal/mimic/shortheader.go` & `PROTOCOL.md` §8.4.
///
/// Wire layout:
/// - Client to server: `first[1] | conn_id[8] | masked[12] | sealed` (+9 bytes)
/// - Server to client: `first[1] |              masked[12] | sealed` (+1 byte)
#[derive(Clone)]
pub struct ShortHeader {
    hp: Aes128,
    cid: Aes128,
    client: bool,
}

impl ShortHeader {
    /// Creates a short-header shaper for `psk`. Set `client = true` on the initiator.
    pub fn new(psk: &Psk, client: bool) -> Self {
        Self {
            hp: derive_short_aes128(psk, b"tsubasa quic data hp v1"),
            cid: derive_short_aes128(psk, b"tsubasa quic data cid v1"),
            client,
        }
    }

    /// Overhead added by [`Self::wrap`] / [`Self::wrap_into`] in bytes.
    pub fn overhead(&self) -> usize {
        if self.client {
            DATA_OVERHEAD_CLIENT
        } else {
            DATA_OVERHEAD_SERVER
        }
    }

    /// Reports whether `wire` begins with a QUIC short-header first byte (`0b01xxxxxx`)
    /// or a QUIC v1 0-RTT early-data header.
    pub fn is_short_header(wire: &[u8]) -> bool {
        wire.first().is_some_and(|b| (b & 0xc0) == 0x40) || is_early_packet(wire)
    }

    /// Returns the 8-byte DCID slice of a client-to-server short-header packet, if present.
    pub fn peek_dcid(wire: &[u8]) -> Option<&[u8]> {
        if wire.first().is_some_and(|b| (b & 0xc0) == 0x40) && wire.len() > SHORT_CONN_ID_LEN {
            Some(&wire[1..1 + SHORT_CONN_ID_LEN])
        } else if is_early_packet(wire) {
            Some(&wire[6..6 + SHORT_CONN_ID_LEN])
        } else {
            None
        }
    }

    fn id_block(&self, hdr: &[u8], flow: Option<&[u8]>) -> [u8; 16] {
        let mut block = [0u8; 16];
        block[..4].copy_from_slice(&hdr[..4]);
        block[4] = hdr[4] & 0x7f;
        if let Some(f) = flow {
            block[5] = 1;
            let n = f.len().min(4);
            block[6..6 + n].copy_from_slice(&f[..n]);
        }
        let mut ga = GenericArray::from(block);
        self.cid.encrypt_block(&mut ga);
        let mut out = [0u8; 16];
        out.copy_from_slice(&ga);
        out
    }

    fn conn_id(&self, hdr: &[u8]) -> [u8; SHORT_CONN_ID_LEN] {
        let b = self.id_block(hdr, None);
        let mut out = [0u8; SHORT_CONN_ID_LEN];
        out.copy_from_slice(&b[..SHORT_CONN_ID_LEN]);
        out
    }

    fn flow_conn_id(&self, flow: &[u8], hdr: &[u8]) -> [u8; SHORT_CONN_ID_LEN] {
        let b = self.id_block(hdr, Some(flow));
        let mut out = [0u8; SHORT_CONN_ID_LEN];
        out[..4].copy_from_slice(&flow[..4]);
        out[4..].copy_from_slice(&b[..4]);
        out
    }

    fn known(&self, id: &[u8], hdr: &[u8]) -> bool {
        let a = self.conn_id(hdr);
        let b = self.flow_conn_id(&id[..4], hdr);
        (a.ct_eq(id) | b.ct_eq(id)).unwrap_u8() == 1
    }

    fn mask(&self, sample: &[u8]) -> [u8; 16] {
        let mut ga = GenericArray::clone_from_slice(&sample[..SHORT_SAMPLE_LEN]);
        self.hp.encrypt_block(&mut ga);
        let mut out = [0u8; 16];
        out.copy_from_slice(&ga);
        out
    }

    fn header_at(&self, wire: &[u8]) -> Option<usize> {
        let at = if !self.client && is_early_packet(wire) {
            EARLY_HEADER_LEN
        } else if wire.first().is_some_and(|b| (b & 0xc0) == 0x40) {
            if self.client { 1 } else { DATA_OVERHEAD_CLIENT }
        } else {
            return None;
        };
        (wire.len() >= at + SHORT_HDR_INNER + SHORT_SAMPLE_LEN).then_some(at)
    }

    /// Wraps an inner data packet (`sid[4] | counter[8] | sealed`) into a QUIC short-header datagram.
    pub fn wrap(&self, pkt: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(self.overhead() + pkt.len());
        self.wrap_into(pkt, &mut out);
        out
    }

    /// Clears `out` and writes the QUIC short-header form of `pkt` into it.
    ///
    /// Bit 5 (`0x20`, the QUIC spin bit) is always left clear (`0x40 | (m[12] & 0x1f)`),
    /// matching real browsers and `PROTOCOL.md` §8.4.
    pub fn wrap_into(&self, pkt: &[u8], out: &mut Vec<u8>) {
        assert!(
            pkt.len() >= SHORT_HDR_INNER + SHORT_SAMPLE_LEN,
            "mimic: data packet shorter than header and AEAD tag"
        );
        out.clear();
        out.reserve(self.overhead() + pkt.len());
        out.push(0x40);
        if self.client {
            let id = self.conn_id(pkt);
            out.extend_from_slice(&id);
        }
        let at = out.len();
        out.extend_from_slice(pkt);
        let m = self.mask(&out[at + SHORT_HDR_INNER..]);
        for (dst, mb) in out[at..at + SHORT_HDR_INNER].iter_mut().zip(m.iter()) {
            *dst ^= *mb;
        }
        out[0] = 0x40 | (m[SHORT_HDR_INNER] & 0x1f);
    }

    /// Unwraps a QUIC short-header datagram back to `sid[4] | counter[8] | sealed`.
    pub fn unwrap(&self, wire: &[u8]) -> Option<Vec<u8>> {
        let mut out = wire.to_vec();
        let len = self.unwrap_in_place(&mut out)?.len();
        out.drain(..wire.len() - len);
        Some(out)
    }

    /// Like [`Self::unwrap`], in the memory of the datagram.
    pub fn unwrap_in_place<'a>(&self, wire: &'a mut [u8]) -> Option<&'a mut [u8]> {
        let at = self.header_at(wire)?;
        let (outer, inner) = wire.split_at_mut(at);
        let m = self.mask(&inner[SHORT_HDR_INNER..]);
        for (dst, mb) in inner[..SHORT_HDR_INNER].iter_mut().zip(m.iter()) {
            *dst ^= *mb;
        }
        if at == DATA_OVERHEAD_CLIENT && !self.known(&outer[1..], &inner[..5]) {
            return None;
        }
        Some(inner)
    }

    /// Unmasks only the session ID (and checks the DCID on the server side).
    pub fn peek_sid(&self, wire: &[u8]) -> Option<u32> {
        let at = self.header_at(wire)?;
        let m = self.mask(&wire[at + SHORT_HDR_INNER..]);
        let mut hdr = [0u8; 5];
        for (dst, (wb, mb)) in hdr.iter_mut().zip(wire[at..at + 5].iter().zip(m.iter())) {
            *dst = wb ^ mb;
        }
        if at == DATA_OVERHEAD_CLIENT && !self.known(&wire[1..at], &hdr) {
            return None;
        }
        Some(u32::from_be_bytes([hdr[0], hdr[1], hdr[2], hdr[3]]))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex_bytes(s: &str) -> Vec<u8> {
        let clean: String = s.chars().filter(|c| !c.is_ascii_whitespace()).collect();
        assert!(clean.len().is_multiple_of(2));
        (0..clean.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&clean[i..i + 2], 16).unwrap())
            .collect()
    }

    #[test]
    fn rfc9001_appendix_a_vectors() {
        let dcid = hex_bytes("8394c8f03e515708");
        let (initial_secret, _) = Hkdf::<Sha256>::extract(Some(&INITIAL_SALT_V1), &dcid);
        assert_eq!(
            initial_secret.as_slice(),
            hex_bytes("7db5df06e7a69e432496adedb00851923595221596ae2ae9fb8115c1e9ed0a44")
                .as_slice()
        );

        let secrets = derive_initial_secrets(&dcid).unwrap();

        let client_pkt_expected = hex_bytes(concat!(
            "c000000001088394c8f03e5157080000449e7b9aec34d1b1c98dd7689fb8ec11",
            "d242b123dc9bd8bab936b47d92ec356c0bab7df5976d27cd449f63300099f399",
            "1c260ec4c60d17b31f8429157bb35a1282a643a8d2262cad67500cadb8e7378c",
            "8eb7539ec4d4905fed1bee1fc8aafba17c750e2c7ace01e6005f80fcb7df6212",
            "30c83711b39343fa028cea7f7fb5ff89eac2308249a02252155e2347b63d58c5",
            "457afd84d05dfffdb20392844ae812154682e9cf012f9021a6f0be17ddd0c208",
            "4dce25ff9b06cde535d0f920a2db1bf362c23e596d11a4f5a6cf3948838a3aec",
            "4e15daf8500a6ef69ec4e3feb6b1d98e610ac8b7ec3faf6ad760b7bad1db4ba3",
            "485e8a94dc250ae3fdb41ed15fb6a8e5eba0fc3dd60bc8e30c5c4287e53805db",
            "059ae0648db2f64264ed5e39be2e20d82df566da8dd5998ccabdae053060ae6c",
            "7b4378e846d29f37ed7b4ea9ec5d82e7961b7f25a9323851f681d582363aa5f8",
            "9937f5a67258bf63ad6f1a0b1d96dbd4faddfcefc5266ba6611722395c906556",
            "be52afe3f565636ad1b17d508b73d8743eeb524be22b3dcbc2c7468d54119c74",
            "68449a13d8e3b95811a198f3491de3e7fe942b330407abf82a4ed7c1b311663a",
            "c69890f4157015853d91e923037c227a33cdd5ec281ca3f79c44546b9d90ca00",
            "f064c99e3dd97911d39fe9c5d0b23a229a234cb36186c4819e8b9c5927726632",
            "291d6a418211cc2962e20fe47feb3edf330f2c603a9d48c0fcb5699dbfe58964",
            "25c5bac4aee82e57a85aaf4e2513e4f05796b07ba2ee47d80506f8d2c25e50fd",
            "14de71e6c418559302f939b0e1abd576f279c4b2e0feb85c1f28ff18f58891ff",
            "ef132eef2fa09346aee33c28eb130ff28f5b766953334113211996d20011a198",
            "e3fc433f9f2541010ae17c1bf202580f6047472fb36857fe843b19f5984009dd",
            "c324044e847a4f4a0ab34f719595de37252d6235365e9b84392b061085349d73",
            "203a4a13e96f5432ec0fd4a1ee65accdd5e3904df54c1da510b0ff20dcc0c77f",
            "cb2c0e0eb605cb0504db87632cf3d8b4dae6e705769d1de354270123cb11450e",
            "fc60ac47683d7b8d0f811365565fd98c4c8eb936bcab8d069fc33bd801b03ade",
            "a2e1fbc5aa463d08ca19896d2bf59a071b851e6c239052172f296bfb5e724047",
            "90a2181014f3b94a4e97d117b438130368cc39dbb2d198065ae3986547926cd2",
            "162f40a29f0c3c8745c0f50fba3852e566d44575c29d39a03f0cda721984b6f4",
            "40591f355e12d439ff150aab7613499dbd49adabc8676eef023b15b65bfc5ca0",
            "6948109f23f350db82123535eb8a7433bdabcb909271a6ecbcb58b936a88cd4e",
            "8f2e6ff5800175f113253d8fa9ca8885c2f552e657dc603f252e1a8e308f76f0",
            "be79e2fb8f5d5fbbe2e30ecadd220723c8c0aea8078cdfcb3868263ff8f09400",
            "54da48781893a7e49ad5aff4af300cd804a6b6279ab3ff3afb64491c85194aab",
            "760d58a606654f9f4400e8b38591356fbf6425aca26dc85244259ff2b19c41b9",
            "f96f3ca9ec1dde434da7d2d392b905ddf3d1f9af93d1af5950bd493f5aa731b4",
            "056df31bd267b6b90a079831aaf579be0a39013137aac6d404f518cfd4684064",
            "7e78bfe706ca4cf5e9c5453e9f7cfd2b8b4c8d169a44e55c88d4a9a7f9474241",
            "e221af44860018ab0856972e194cd934",
        ));
        let client_frames = hex_bytes(concat!(
            "060040f1010000ed0303ebf8fa56f12939b9584a3896472ec40bb863cfd3e868",
            "04fe3a47f06a2b69484c00000413011302010000c000000010000e00000b6578",
            "616d706c652e636f6dff01000100000a00080006001d00170018001000070005",
            "04616c706e000500050100000000003300260024001d00209370b2c9caa47fba",
            "baf4559fedba753de171fa71f50f1ce15d43e994ec74d748002b000302030400",
            "0d0010000e0403050306030203080408050806002d00020101001c0002400100",
            "3900320408ffffffffffffffff05048000ffff07048000ffff08011001048000",
            "75300901100f088394c8f03e51570806048000ffff",
        ));
        let client_hdr = hex_bytes("c300000001088394c8f03e5157080000449e00000002");
        let client_sample = hex_bytes("d1b1c98dd7689fb8ec11d242b123dc9b");
        assert_eq!(
            header_mask(&secrets.client.hp, &client_sample),
            hex_bytes("437b9aec36").as_slice()
        );

        let mut client_payload = client_frames.clone();
        client_payload.resize(1162, 0);
        let sealed_c = secrets
            .client
            .seal(&client_hdr, 4, 2, &client_payload)
            .unwrap();
        assert_eq!(sealed_c, client_pkt_expected);

        let hdr = parse_initial_header(&client_pkt_expected).unwrap();
        assert_eq!(hdr.dcid, dcid.as_slice());
        assert!(hdr.scid.is_empty());
        assert_eq!(hdr.end, client_pkt_expected.len());
        let (opened_hdr, pn, opened_payload) = secrets
            .client
            .open(&client_pkt_expected, hdr.pn_offset, -1)
            .unwrap();
        assert_eq!(opened_hdr, client_hdr);
        assert_eq!(pn, 2);
        assert_eq!(
            &opened_payload[..client_frames.len()],
            client_frames.as_slice()
        );

        // Server Initial (Appendix A.3)
        let server_hdr = hex_bytes("c1000000010008f067a5502a4262b50040750001");
        let server_frames = hex_bytes(concat!(
            "02000000000600405a020000560303eefce7f7b37ba1d1632e96677825ddf739",
            "88cfc79825df566dc5430b9a045a1200130100002e00330024001d00209d3c94",
            "0d89690b84d08a60993c144eca684d1081287c834d5311bcf32bb9da1a002b00",
            "020304",
        ));
        let server_sample = hex_bytes("2cd0991cd25b0aac406a5816b6394100");
        assert_eq!(
            header_mask(&secrets.server.hp, &server_sample),
            hex_bytes("2ec0d8356a").as_slice()
        );
        let server_pkt_expected = hex_bytes(concat!(
            "cf000000010008f067a5502a4262b5004075c0d95a482cd0991cd25b0aac406a",
            "5816b6394100f37a1c69797554780bb38cc5a99f5ede4cf73c3ec2493a1839b3",
            "dbcba3f6ea46c5b7684df3548e7ddeb9c3bf9c73cc3f3bded74b562bfb19fb84",
            "022f8ef4cdd93795d77d06edbb7aaf2f58891850abbdca3d20398c276456cbc4",
            "2158407dd074ee",
        ));
        let sealed_s = secrets
            .server
            .seal(&server_hdr, 2, 1, &server_frames)
            .unwrap();
        assert_eq!(sealed_s, server_pkt_expected);
        let sh = parse_initial_header(&server_pkt_expected).unwrap();
        let (oh, spn, sp) = secrets
            .server
            .open(&server_pkt_expected, sh.pn_offset, 0)
            .unwrap();
        assert_eq!(oh, server_hdr);
        assert_eq!(spn, 1);
        assert_eq!(sp, server_frames);
    }

    #[test]
    fn crypto_assembler_reordered_overlapping_and_duplicate() {
        let mut a = CryptoAssembler::new();
        assert!(a.add(6, b"world!"));
        assert_eq!(a.contiguous(), b"");
        assert!(a.add(3, b"lo wo"));
        assert_eq!(a.contiguous(), b"");
        assert!(a.add(0, b"hello"));
        assert_eq!(a.contiguous(), b"hello world!");
        // Duplicate chunk does not corrupt state.
        assert!(a.add(2, b"llo wo"));
        assert_eq!(a.contiguous(), b"hello world!");
    }

    #[test]
    fn short_header_round_trip_and_tamper() {
        let psk = Psk::from_raw([0x55; 32]);
        let wrong_psk = Psk::from_raw([0x66; 32]);
        let c = ShortHeader::new(&psk, true);
        let s = ShortHeader::new(&psk, false);
        let wrong_s = ShortHeader::new(&wrong_psk, false);

        assert_eq!(c.overhead(), DATA_OVERHEAD_CLIENT);
        assert_eq!(s.overhead(), DATA_OVERHEAD_SERVER);

        let mut c2s = vec![0x11, 0x22, 0x33, 0x44];
        c2s.extend_from_slice(&((1u64 << 63) | (3u64 << 56) | 7).to_be_bytes());
        c2s.extend_from_slice(&[0xaa; 32]);

        let wire_c2s = c.wrap(&c2s);
        assert_eq!(wire_c2s.len(), c2s.len() + DATA_OVERHEAD_CLIENT);
        assert!(ShortHeader::is_short_header(&wire_c2s));
        assert_eq!(
            ShortHeader::peek_dcid(&wire_c2s),
            Some(conn_id_for(&psk, 0x1122_3344, 3).as_slice())
        );
        assert_eq!(s.peek_sid(&wire_c2s), Some(0x1122_3344));
        assert_eq!(s.unwrap(&wire_c2s).as_deref(), Some(c2s.as_slice()));
        assert_eq!(wrong_s.unwrap(&wire_c2s), None);

        // Tampered DCID is rejected by server.
        let mut bad = wire_c2s.clone();
        bad[1] ^= 0x01;
        assert_eq!(s.unwrap(&bad), None);

        // Server-to-client packet has 1-byte overhead.
        let wire_s2c = s.wrap(&c2s);
        assert_eq!(wire_s2c.len(), c2s.len() + DATA_OVERHEAD_SERVER);
        assert_eq!(c.peek_sid(&wire_s2c), Some(0x1122_3344));
        assert_eq!(c.unwrap(&wire_s2c).as_deref(), Some(c2s.as_slice()));

        // Spin bit (0x20) must remain clear on every short-header packet in both directions.
        for i in 0..256u64 {
            let mut pkt = vec![0x11, 0x22, 0x33, 0x44];
            pkt.extend_from_slice(&i.to_be_bytes());
            let mut tag = [0u8; 32];
            OsRng.fill_bytes(&mut tag);
            pkt.extend_from_slice(&tag);
            assert_eq!(c.wrap(&pkt)[0] & 0x20, 0);
            assert_eq!(s.wrap(&pkt)[0] & 0x20, 0);
        }
    }

    #[test]
    fn mimic_chaff_payload_reassembles_and_exact_size() {
        let piece: Vec<u8> = (0..1000u32)
            .map(|i| (i.wrapping_mul(73) & 0xff) as u8)
            .collect();
        let room = 1200usize;
        let payload = chaff_payload(&piece, 17, room);
        assert_eq!(payload.len(), room);
        let frames = parse_frames(&payload).unwrap();
        let mut crypto_count = 0usize;
        let mut ping_count = 0usize;
        let mut asm = CryptoAssembler::new();
        for f in frames {
            match f {
                QuicFrame::Crypto { offset, data } => {
                    crypto_count += 1;
                    assert!(asm.add(offset - 17, data));
                }
                QuicFrame::Ping => ping_count += 1,
                QuicFrame::Padding(_) => {}
                other => panic!("unexpected frame in chaff payload: {other:?}"),
            }
        }
        assert!((3..=11).contains(&crypto_count));
        assert!((2..=10).contains(&ping_count));
        assert_eq!(asm.contiguous(), piece);
    }

    #[test]
    fn chrome159_first_flight_layout_and_multi_range_ack() {
        let dcid = [0x9a; SHORT_CONN_ID_LEN];
        let secrets = derive_initial_secrets(&dcid).unwrap();
        let hello: Vec<u8> = (0..1913usize).map(|i| (i % 251) as u8).collect();
        let front = 70usize;
        let flight = assemble_client_initial_with_front(
            &secrets.client,
            &dcid,
            &[],
            &[],
            &hello,
            1250,
            1,
            front,
        )
        .unwrap();
        assert_eq!(flight.len(), 2);
        assert_eq!(flight[0].len(), 1250);
        assert_eq!(flight[1].len(), 1250);

        let h0 = parse_initial_header(&flight[0]).unwrap();
        let (hdr0, pn0, pay0) = secrets.client.open(&flight[0], h0.pn_offset, -1).unwrap();
        assert_eq!(pn0, 1);
        assert_eq!(hdr0[0] & 0x03, 0); // 1-byte PN on packet 1

        let h1 = parse_initial_header(&flight[1]).unwrap();
        let (hdr1, pn1, pay1) = secrets.client.open(&flight[1], h1.pn_offset, 1).unwrap();
        assert_eq!(pn1, 2);
        assert_eq!(hdr1[0] & 0x03, 1); // 2-byte PN on packet 2

        // Packet 1 alone has front + tail (not contiguous past `front`).
        let mut asm0 = CryptoAssembler::new();
        for f in parse_frames(&pay0).unwrap() {
            if let QuicFrame::Crypto { offset, data } = f {
                assert!(asm0.add(offset, data));
            }
        }
        assert_eq!(asm0.contiguous(), &hello[..front]);

        // Adding packet 2 completes the full ClientHello.
        for f in parse_frames(&pay1).unwrap() {
            if let QuicFrame::Crypto { offset, data } = f {
                assert!(asm0.add(offset, data));
            }
        }
        assert_eq!(asm0.contiguous(), hello);

        // Multi-range ACK frame encodes out-of-order / non-contiguous packet numbers accurately.
        let ack = ack_frame(&[8, 1, 2, 0, 5, 7, 2]);
        let parsed = parse_frames(&ack).unwrap();
        assert_eq!(
            parsed,
            vec![QuicFrame::Ack {
                largest: 8,
                delay: 0,
                first_range: 1, // 7..=8
                ranges: vec![
                    (0, 0), // gap=0 -> 5..=5
                    (1, 2), // gap=1 -> 0..=2
                ],
            }]
        );
    }

    #[test]
    fn early_packet_length_bounds() {
        let mut ok = vec![0u8; EARLY_HEADER_LEN + 40];
        ok[0] = 0xd0;
        ok[4] = 1;
        ok[5] = SHORT_CONN_ID_LEN as u8;
        let len_hdr = (0x4000u16 | 40u16).to_be_bytes();
        ok[EARLY_HEADER_LEN - 2..EARLY_HEADER_LEN].copy_from_slice(&len_hdr);
        assert!(is_early_packet(&ok));

        let rem = 0x4005usize;
        let mut oversized = vec![0u8; EARLY_HEADER_LEN + rem];
        oversized[0] = 0xd0;
        oversized[4] = 1;
        oversized[5] = SHORT_CONN_ID_LEN as u8;
        let fake_hdr = ((0x4000 | rem) as u16).to_be_bytes();
        oversized[EARLY_HEADER_LEN - 2..EARLY_HEADER_LEN].copy_from_slice(&fake_hdr);
        assert!(!is_early_packet(&oversized));
    }

    #[test]
    fn initial_open_offset_and_packet_number_bounds() {
        let dcid = [0x42; SHORT_CONN_ID_LEN];
        let secrets = derive_initial_secrets(&dcid).unwrap();
        let pkt =
            initial_packet(&secrets.client, &dcid, &[], 1, &[FRAME_PING as u8], 1200).unwrap();
        assert!(secrets.client.open(&pkt, usize::MAX - 8, 0).is_err());

        let hdr = parse_initial_header(&pkt).unwrap();
        for largest in [i64::MIN, -2, -1, (1i64 << 62) - 1, i64::MAX] {
            let _ = secrets.client.open(&pkt, hdr.pn_offset, largest);
        }
    }
}
