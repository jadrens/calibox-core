use crate::tls::{TlsParse, parse_client_hello_handshake};
use aes::Aes128;
use aes::cipher::{BlockEncrypt, KeyInit, generic_array::GenericArray};
use aes_gcm::{AeadInPlace, Aes128Gcm, Nonce, Tag};
use hkdf::Hkdf;
use sha2::Sha256;

const QUIC_V1: u32 = 0x0000_0001;
const QUIC_V2: u32 = 0x6b33_43cf;

const V1_SALT: [u8; 20] = [
    0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17, 0x9a, 0xe6, 0xa4, 0xc8, 0x0c, 0xad,
    0xcc, 0xbb, 0x7f, 0x0a,
];
const V2_SALT: [u8; 20] = [
    0x0d, 0xed, 0xe3, 0xde, 0xf7, 0x00, 0xa6, 0xdb, 0x81, 0x93, 0x81, 0xbe, 0x6e, 0x26, 0x9d, 0xcb,
    0xf9, 0xbd, 0x2e, 0xd9,
];

const AEAD_TAG_LEN: usize = 16;
const MAX_CRYPTO_BUF: usize = 16384;
const MAX_REASSEMBLE_PACKETS: usize = 4;
const MAX_REASSEMBLE_BYTES: usize = 8192;

/// Reassembles out-of-order and multi-packet QUIC Initial `CRYPTO` frames across up to 4
/// Initial packets / 8192 bytes of `CRYPTO` offset space.
pub(crate) struct QuicReassembler {
    packets: usize,
    segments: Vec<(usize, Vec<u8>)>,
    done: bool,
}

impl QuicReassembler {
    pub(crate) fn new() -> Self {
        Self {
            packets: 0,
            segments: Vec::new(),
            done: false,
        }
    }

    pub(crate) fn feed(&mut self, datagram: &[u8]) -> TlsParse {
        if self.done || self.packets >= MAX_REASSEMBLE_PACKETS {
            return TlsParse::NotMatched;
        }
        let Some(frames) = decrypt_initial_frames(datagram) else {
            if self.packets == 0 {
                self.done = true;
                return TlsParse::NotMatched;
            }
            self.packets += 1;
            if self.packets >= MAX_REASSEMBLE_PACKETS {
                self.done = true;
                return TlsParse::NotMatched;
            }
            return TlsParse::NeedMore;
        };

        self.packets += 1;
        for (offset, data) in frames {
            if offset < MAX_REASSEMBLE_BYTES && !data.is_empty() {
                let keep = (MAX_REASSEMBLE_BYTES - offset).min(data.len());
                self.segments.push((offset, data[..keep].to_vec()));
            }
        }

        let stream = assemble_crypto_prefix(&self.segments);
        if stream.is_empty() {
            if self.packets >= MAX_REASSEMBLE_PACKETS {
                self.done = true;
                return TlsParse::NotMatched;
            }
            return TlsParse::NeedMore;
        }

        match parse_client_hello_handshake(&stream) {
            TlsParse::Domain(domain) => {
                self.done = true;
                TlsParse::Domain(domain)
            }
            TlsParse::NotMatched => {
                self.done = true;
                TlsParse::NotMatched
            }
            TlsParse::NeedMore => {
                if self.packets >= MAX_REASSEMBLE_PACKETS {
                    self.done = true;
                    TlsParse::NotMatched
                } else {
                    TlsParse::NeedMore
                }
            }
        }
    }
}

/// Parse a QUIC v1/v2 Initial packet, decrypt its CRYPTO frames, and extract the TLS ClientHello SNI.
pub fn parse_quic_initial(packet: &[u8]) -> Option<String> {
    let mut reassembler = QuicReassembler::new();
    match reassembler.feed(packet) {
        TlsParse::Domain(domain) => Some(domain),
        _ => None,
    }
}

enum LongPacket {
    Initial {
        plaintext: Vec<u8>,
        packet_end: usize,
    },
    Other {
        packet_end: usize,
    },
}

fn decrypt_initial_frames(datagram: &[u8]) -> Option<Vec<(usize, Vec<u8>)>> {
    let mut offset = 0;
    let mut saw_initial = false;
    let mut frames = Vec::new();
    while offset < datagram.len() {
        let slice = &datagram[offset..];
        if slice.len() < 7 || (slice[0] & 0xc0) != 0xc0 {
            break;
        }
        match parse_long_header_packet(slice) {
            Some(LongPacket::Initial {
                plaintext,
                packet_end,
            }) => {
                saw_initial = true;
                if let Some(segs) = extract_crypto_segments(&plaintext) {
                    frames.extend(segs);
                }
                offset += packet_end;
            }
            Some(LongPacket::Other { packet_end }) => {
                offset += packet_end;
            }
            None => break,
        }
    }
    saw_initial.then_some(frames)
}

fn parse_long_header_packet(packet: &[u8]) -> Option<LongPacket> {
    if packet.len() < 7 {
        return None;
    }

    let first = packet[0];
    // Long header (0x80) and Fixed Bit (0x40) must both be set.
    if (first & 0xc0) != 0xc0 {
        return None;
    }

    let version = u32::from_be_bytes([packet[1], packet[2], packet[3], packet[4]]);
    let pkt_type = (first & 0x30) >> 4;
    let initial_params = match version {
        QUIC_V1 if pkt_type == 0x00 => Some((
            &V1_SALT,
            b"quic key" as &[u8],
            b"quic iv" as &[u8],
            b"quic hp" as &[u8],
        )),
        QUIC_V2 if pkt_type == 0x01 => Some((
            &V2_SALT,
            b"quicv2 key" as &[u8],
            b"quicv2 iv" as &[u8],
            b"quicv2 hp" as &[u8],
        )),
        QUIC_V1 | QUIC_V2 => None,
        _ => return None,
    };

    let mut pos = 5;
    let dcid_len = *packet.get(pos)? as usize;
    pos += 1;
    if dcid_len > 20 || pos + dcid_len > packet.len() {
        return None;
    }
    let dcid = &packet[pos..pos + dcid_len];
    pos += dcid_len;

    let scid_len = *packet.get(pos)? as usize;
    pos += 1;
    if scid_len > 20 || pos + scid_len > packet.len() {
        return None;
    }
    pos += scid_len;

    let Some((salt, key_label, iv_label, hp_label)) = initial_params else {
        // Non-Initial QUIC v1/v2 long-header packet (0-RTT or Handshake): skip past payload_len
        // so any coalesced Initial packet after it can still be parsed.
        let is_retry = (version == QUIC_V1 && pkt_type == 0x03)
            || (version == QUIC_V2 && pkt_type == 0x00);
        if is_retry {
            return None;
        }
        let (payload_len, n) = read_varint(&packet[pos..])?;
        pos += n;
        let payload_len = usize::try_from(payload_len).ok()?;
        let packet_end = pos.checked_add(payload_len)?;
        if packet_end > packet.len() || packet_end == 0 {
            return None;
        }
        return Some(LongPacket::Other { packet_end });
    };

    // Token length + token
    let (token_len, n) = read_varint(&packet[pos..])?;
    pos += n;
    let token_len = usize::try_from(token_len).ok()?;
    pos = pos.checked_add(token_len)?;
    if pos > packet.len() {
        return None;
    }

    // Payload length (includes packet number + ciphertext + 16-byte AEAD tag)
    let (payload_len, n) = read_varint(&packet[pos..])?;
    pos += n;
    let payload_len = usize::try_from(payload_len).ok()?;
    let pn_offset = pos;
    let packet_end = pn_offset.checked_add(payload_len)?;
    if packet_end > packet.len() || payload_len < 4 + AEAD_TAG_LEN {
        return None;
    }

    // Sample for header protection starts at pn_offset + 4, length 16.
    let sample_start = pn_offset.checked_add(4)?;
    let sample_end = sample_start.checked_add(16)?;
    if sample_end > packet_end {
        return None;
    }
    let sample = &packet[sample_start..sample_end];

    // Derive client Initial keys (RFC 9001 Section 5.2 / RFC 9369 Section 3.3.1).
    let initial_hkdf = Hkdf::<Sha256>::new(Some(salt), dcid);
    let mut client_secret = [0u8; 32];
    hkdf_expand_label(&initial_hkdf, b"client in", &mut client_secret)?;

    let client_hkdf = Hkdf::<Sha256>::from_prk(&client_secret).ok()?;
    let mut key = [0u8; 16];
    let mut iv = [0u8; 12];
    let mut hp_key = [0u8; 16];
    hkdf_expand_label(&client_hkdf, key_label, &mut key)?;
    hkdf_expand_label(&client_hkdf, iv_label, &mut iv)?;
    hkdf_expand_label(&client_hkdf, hp_label, &mut hp_key)?;

    // Remove header protection.
    let hp_cipher = Aes128::new_from_slice(&hp_key).ok()?;
    let mut mask = GenericArray::clone_from_slice(sample);
    hp_cipher.encrypt_block(&mut mask);

    let unmasked_first = first ^ (mask[0] & 0x0f);
    let pn_len = ((unmasked_first & 0x03) as usize) + 1;
    if pn_offset + pn_len + AEAD_TAG_LEN > packet_end {
        return None;
    }

    // Build unmasked header as AAD.
    let mut header = packet[..pn_offset + pn_len].to_vec();
    header[0] = unmasked_first;
    let mut pn: u64 = 0;
    for i in 0..pn_len {
        let b = packet[pn_offset + i] ^ mask[1 + i];
        header[pn_offset + i] = b;
        pn = (pn << 8) | (b as u64);
    }

    // Construct AEAD nonce = iv XOR pn (right-aligned in 12 bytes).
    let pn_bytes = pn.to_be_bytes();
    for i in 0..8 {
        iv[4 + i] ^= pn_bytes[i];
    }

    let ciphertext_start = pn_offset + pn_len;
    let tag_start = packet_end - AEAD_TAG_LEN;
    let mut plaintext = packet[ciphertext_start..tag_start].to_vec();
    let tag = Tag::from_slice(&packet[tag_start..packet_end]);

    let aead = Aes128Gcm::new_from_slice(&key).ok()?;
    aead.decrypt_in_place_detached(Nonce::from_slice(&iv), &header, &mut plaintext, tag)
        .ok()?;

    Some(LongPacket::Initial {
        plaintext,
        packet_end,
    })
}

fn hkdf_expand_label(hkdf: &Hkdf<Sha256>, label: &[u8], out: &mut [u8]) -> Option<()> {
    let len = u16::try_from(out.len()).ok()?;
    let full_label_len = 6 + label.len();
    if full_label_len > 255 {
        return None;
    }
    let mut info = Vec::with_capacity(2 + 1 + full_label_len + 1);
    info.extend_from_slice(&len.to_be_bytes());
    info.push(full_label_len as u8);
    info.extend_from_slice(b"tls13 ");
    info.extend_from_slice(label);
    info.push(0); // empty context
    hkdf.expand(&info, out).ok()
}

fn read_varint(buf: &[u8]) -> Option<(u64, usize)> {
    let first = *buf.first()?;
    let len = 1usize << (first >> 6);
    if buf.len() < len {
        return None;
    }
    let mut val = (first & 0x3f) as u64;
    for &b in &buf[1..len] {
        val = (val << 8) | (b as u64);
    }
    Some((val, len))
}

fn extract_crypto_segments(payload: &[u8]) -> Option<Vec<(usize, Vec<u8>)>> {
    let mut segments: Vec<(usize, Vec<u8>)> = Vec::new();
    let mut pos = 0;
    while pos < payload.len() {
        let frame_type = payload[pos];
        pos += 1;
        match frame_type {
            0x00 => {
                // PADDING: skip contiguous zero bytes.
                while pos < payload.len() && payload[pos] == 0x00 {
                    pos += 1;
                }
            }
            0x01 => {
                // PING
            }
            0x02 | 0x03 => {
                // ACK / ACK_ECN
                let (_, n) = read_varint(&payload[pos..])?;
                pos += n;
                let (_, n) = read_varint(&payload[pos..])?;
                pos += n;
                let (range_count, n) = read_varint(&payload[pos..])?;
                pos += n;
                let (_, n) = read_varint(&payload[pos..])?;
                pos += n;
                for _ in 0..range_count {
                    let (_, n) = read_varint(&payload[pos..])?;
                    pos += n;
                    let (_, n) = read_varint(&payload[pos..])?;
                    pos += n;
                }
                if frame_type == 0x03 {
                    for _ in 0..3 {
                        let (_, n) = read_varint(&payload[pos..])?;
                        pos += n;
                    }
                }
            }
            0x06 => {
                // CRYPTO frame
                let (offset, n) = read_varint(&payload[pos..])?;
                pos += n;
                let (length, n) = read_varint(&payload[pos..])?;
                pos += n;
                let offset = usize::try_from(offset).ok()?;
                let length = usize::try_from(length).ok()?;
                let end = pos.checked_add(length)?;
                if end > payload.len() || offset.saturating_add(length) > MAX_CRYPTO_BUF {
                    return None;
                }
                segments.push((offset, payload[pos..end].to_vec()));
                pos = end;
            }
            _ => {
                // Unknown or unsupported frame in Initial packet; stop scanning further frames
                // and try whatever CRYPTO segments we already collected.
                break;
            }
        }
    }

    (!segments.is_empty()).then_some(segments)
}

fn assemble_crypto_prefix(segments: &[(usize, Vec<u8>)]) -> Vec<u8> {
    if segments.is_empty() {
        return Vec::new();
    }
    let mut ordered: Vec<(usize, &[u8])> = segments
        .iter()
        .map(|(offset, data)| (*offset, data.as_slice()))
        .collect();
    ordered.sort_by_key(|(offset, _)| *offset);
    let mut stream = Vec::new();
    for (offset, data) in ordered {
        if offset > stream.len() {
            // Gap before this segment; cannot parse past the gap yet.
            break;
        }
        let end = offset + data.len();
        if end > stream.len() {
            let skip = stream.len() - offset;
            stream.extend_from_slice(&data[skip..]);
        }
    }
    stream
}
