use crate::{
    config::{QuicReservedBits, QuicTransformConfig},
    tls_split::{
        ClientHelloLayout, build_sni_only_client_hello, encode_punycode_hex_sni,
        remove_sni_from_handshake, resolve_cut_points, rewrite_sni_hostname_in_handshake,
    },
};
use aes::Aes128;
use aes::cipher::{BlockEncrypt, KeyInit, generic_array::GenericArray};
use aes_gcm::{AeadInPlace, Aes128Gcm, Nonce, Tag};
use anyhow::Result;
use calibox_transport::udp::{Association, Datagram, DatagramRecv, DatagramSend};
use hkdf::Hkdf;
use sha2::Sha256;
use std::net::SocketAddr;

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

struct InitialKeys {
    key: [u8; 16],
    iv: [u8; 12],
    hp_key: [u8; 16],
}

struct InitialParams {
    salt: &'static [u8; 20],
    key_label: &'static [u8],
    iv_label: &'static [u8],
    hp_label: &'static [u8],
}

fn initial_params(version: u32, pkt_type: u8) -> Option<InitialParams> {
    match version {
        QUIC_V1 if pkt_type == 0x00 => Some(InitialParams {
            salt: &V1_SALT,
            key_label: b"quic key",
            iv_label: b"quic iv",
            hp_label: b"quic hp",
        }),
        QUIC_V2 if pkt_type == 0x01 => Some(InitialParams {
            salt: &V2_SALT,
            key_label: b"quicv2 key",
            iv_label: b"quicv2 iv",
            hp_label: b"quicv2 hp",
        }),
        _ => None,
    }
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
    info.push(0);
    hkdf.expand(&info, out).ok()
}

fn derive_client_initial_keys(
    salt: &[u8; 20],
    dcid: &[u8],
    key_label: &[u8],
    iv_label: &[u8],
    hp_label: &[u8],
) -> Option<InitialKeys> {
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
    Some(InitialKeys { key, iv, hp_key })
}

fn read_varint(buf: &[u8]) -> Option<(u64, usize)> {
    let first = *buf.first()?;
    let len = 1usize << (first >> 6);
    if buf.len() < len {
        return None;
    }
    let mut val = (first & 0x3f) as u64;
    for &b in &buf[1..len] {
        val = (val << 8) | u64::from(b);
    }
    Some((val, len))
}

fn varint_len(val: u64) -> usize {
    if val < (1 << 6) {
        1
    } else if val < (1 << 14) {
        2
    } else if val < (1 << 30) {
        4
    } else {
        8
    }
}

fn encode_varint(val: u64, out: &mut Vec<u8>) {
    if val < (1 << 6) {
        out.push(val as u8);
    } else if val < (1 << 14) {
        let be = (val as u16 | 0x4000).to_be_bytes();
        out.extend_from_slice(&be);
    } else if val < (1 << 30) {
        let be = (val as u32 | 0x8000_0000).to_be_bytes();
        out.extend_from_slice(&be);
    } else {
        let be = (val | 0xc000_0000_0000_0000).to_be_bytes();
        out.extend_from_slice(&be);
    }
}

fn encode_crypto_frame(offset: u64, data: &[u8], out: &mut Vec<u8>) {
    out.push(0x06);
    encode_varint(offset, out);
    encode_varint(data.len() as u64, out);
    out.extend_from_slice(data);
}

fn encode_ack_frame(largest_acked: u64, out: &mut Vec<u8>) {
    out.push(0x02);
    encode_varint(largest_acked, out);
    encode_varint(0, out); // ack_delay
    if largest_acked >= 2 {
        // Two single-packet ranges matching CCS26 kazakhstan strategy (RFC 9000 §19.3.1).
        encode_varint(1, out); // ack_range_count
        encode_varint(0, out); // first_ack_range
        encode_varint(0, out); // gap
        encode_varint(0, out); // ack_range_len
    } else {
        encode_varint(0, out); // ack_range_count
        encode_varint(0, out); // first_ack_range
    }
}

fn hp_mask(hp_key: &[u8; 16], sample: &[u8]) -> Option<[u8; 16]> {
    if sample.len() != 16 {
        return None;
    }
    let cipher = Aes128::new_from_slice(hp_key).ok()?;
    let mut block = GenericArray::clone_from_slice(sample);
    cipher.encrypt_block(&mut block);
    let mut out = [0u8; 16];
    out.copy_from_slice(&block);
    Some(out)
}

fn build_nonce(iv: &[u8; 12], pn: u64) -> [u8; 12] {
    let mut nonce = *iv;
    let pn_bytes = pn.to_be_bytes();
    for i in 0..8 {
        nonce[4 + i] ^= pn_bytes[i];
    }
    nonce
}

enum ParsedLong {
    Initial {
        packet_end: usize,
        len_varint_offset: usize,
        pn_offset: usize,
        keys: InitialKeys,
    },
    Other {
        packet_end: usize,
    },
}

fn parse_long_header(slice: &[u8]) -> Option<ParsedLong> {
    if slice.len() < 7 {
        return None;
    }
    let first = slice[0];
    if (first & 0xc0) != 0xc0 {
        return None;
    }
    let version = u32::from_be_bytes([slice[1], slice[2], slice[3], slice[4]]);
    if version != QUIC_V1 && version != QUIC_V2 {
        return None;
    }
    let pkt_type = (first & 0x30) >> 4;
    let mut pos = 5;

    let dcid_len = *slice.get(pos)? as usize;
    pos += 1;
    if dcid_len > 20 || pos + dcid_len > slice.len() {
        return None;
    }
    let dcid = &slice[pos..pos + dcid_len];
    pos += dcid_len;

    let scid_len = *slice.get(pos)? as usize;
    pos += 1;
    if scid_len > 20 || pos + scid_len > slice.len() {
        return None;
    }
    pos += scid_len;

    let Some(params) = initial_params(version, pkt_type) else {
        let is_retry = (version == QUIC_V1 && pkt_type == 0x03)
            || (version == QUIC_V2 && pkt_type == 0x00);
        if is_retry {
            return None;
        }
        let (payload_len, n) = read_varint(&slice[pos..])?;
        pos += n;
        let payload_len = usize::try_from(payload_len).ok()?;
        let packet_end = pos.checked_add(payload_len)?;
        if packet_end > slice.len() || packet_end == 0 {
            return None;
        }
        return Some(ParsedLong::Other { packet_end });
    };

    // Token length + token
    let (token_len, n) = read_varint(&slice[pos..])?;
    pos += n;
    let token_len = usize::try_from(token_len).ok()?;
    pos = pos.checked_add(token_len)?;
    if pos > slice.len() {
        return None;
    }

    // Payload length (PN + ciphertext + AEAD tag)
    let len_varint_offset = pos;
    let (payload_len, n) = read_varint(&slice[pos..])?;
    pos += n;
    let payload_len = usize::try_from(payload_len).ok()?;
    let pn_offset = pos;
    let packet_end = pn_offset.checked_add(payload_len)?;
    if packet_end > slice.len() || payload_len < 4 + AEAD_TAG_LEN {
        return None;
    }

    let keys = derive_client_initial_keys(
        params.salt,
        dcid,
        params.key_label,
        params.iv_label,
        params.hp_label,
    )?;
    Some(ParsedLong::Initial {
        packet_end,
        len_varint_offset,
        pn_offset,
        keys,
    })
}

fn split_initial_frames(plaintext: &[u8]) -> Option<(Vec<u8>, Vec<u8>)> {
    let mut segments: Vec<(usize, &[u8])> = Vec::new();
    let mut other_frames = Vec::new();
    let mut pos = 0;

    while pos < plaintext.len() {
        let start = pos;
        let frame_type = plaintext[pos];
        pos += 1;
        match frame_type {
            0x00 => {
                // PADDING: drop; re-added to preserve original packet length if needed.
                while pos < plaintext.len() && plaintext[pos] == 0x00 {
                    pos += 1;
                }
            }
            0x01 => {
                // PING
                other_frames.push(0x01);
            }
            0x02 | 0x03 => {
                // ACK / ACK_ECN
                let (_, n) = read_varint(&plaintext[pos..])?;
                pos += n;
                let (_, n) = read_varint(&plaintext[pos..])?;
                pos += n;
                let (range_count, n) = read_varint(&plaintext[pos..])?;
                pos += n;
                let (_, n) = read_varint(&plaintext[pos..])?;
                pos += n;
                for _ in 0..range_count {
                    let (_, n) = read_varint(&plaintext[pos..])?;
                    pos += n;
                    let (_, n) = read_varint(&plaintext[pos..])?;
                    pos += n;
                }
                if frame_type == 0x03 {
                    for _ in 0..3 {
                        let (_, n) = read_varint(&plaintext[pos..])?;
                        pos += n;
                    }
                }
                other_frames.extend_from_slice(&plaintext[start..pos]);
            }
            0x06 => {
                // CRYPTO frame
                let (offset, n) = read_varint(&plaintext[pos..])?;
                pos += n;
                let (length, n) = read_varint(&plaintext[pos..])?;
                pos += n;
                let offset = usize::try_from(offset).ok()?;
                let length = usize::try_from(length).ok()?;
                let end = pos.checked_add(length)?;
                if end > plaintext.len() || offset.saturating_add(length) > MAX_CRYPTO_BUF {
                    return None;
                }
                segments.push((offset, &plaintext[pos..end]));
                pos = end;
            }
            0x1c => {
                // CONNECTION_CLOSE (transport)
                let (_, n) = read_varint(&plaintext[pos..])?;
                pos += n;
                let (_, n) = read_varint(&plaintext[pos..])?;
                pos += n;
                let (reason_len, n) = read_varint(&plaintext[pos..])?;
                pos += n;
                let reason_len = usize::try_from(reason_len).ok()?;
                pos = pos.checked_add(reason_len)?;
                if pos > plaintext.len() {
                    return None;
                }
                other_frames.extend_from_slice(&plaintext[start..pos]);
            }
            _ => return None,
        }
    }

    if segments.is_empty() {
        return None;
    }
    segments.sort_by_key(|(offset, _)| *offset);
    let mut crypto_stream = Vec::new();
    for (offset, data) in segments {
        if offset > crypto_stream.len() {
            break;
        }
        let end = offset + data.len();
        if end > crypto_stream.len() {
            let skip = crypto_stream.len() - offset;
            crypto_stream.extend_from_slice(&data[skip..]);
        }
    }
    if crypto_stream.is_empty() || crypto_stream[0] != 0x01 {
        return None;
    }
    Some((crypto_stream, other_frames))
}

fn emit_crypto_with_optional_split(
    base_offset: u64,
    data: &[u8],
    cfg: &QuicTransformConfig,
    out: &mut Vec<u8>,
) {
    if cfg.crypto_split.enable {
        let layout = ClientHelloLayout::parse(data);
        let cuts = resolve_cut_points(data, layout.as_ref(), &cfg.crypto_split.position);
        if !cuts.is_empty() {
            let mut start = 0usize;
            for end in cuts.into_iter().chain(std::iter::once(data.len())) {
                encode_crypto_frame(base_offset + start as u64, &data[start..end], out);
                start = end;
            }
            return;
        }
    }
    encode_crypto_frame(base_offset, data, out);
}

fn rebuild_initial_payload(plaintext: &[u8], cfg: &QuicTransformConfig) -> Option<Vec<u8>> {
    if !cfg.has_frame_transforms() {
        return None;
    }
    let (crypto_stream, other_frames) = split_initial_frames(plaintext)?;

    let mut out = Vec::with_capacity(plaintext.len() + 128);

    // 1. Optional ACK prefix frame
    if cfg.ack_prefix.enable {
        encode_ack_frame(cfg.ack_prefix.largest_acked, &mut out);
    }

    // 2. Preserved non-CRYPTO / non-PADDING frames
    out.extend_from_slice(&other_frames);

    // 3. Optional leading PADDING
    let leading_pad = if cfg.dualsni.enable {
        cfg.dualsni.leading_padding.max(cfg.crypto_split.leading_padding)
    } else if cfg.crypto_split.enable {
        cfg.crypto_split.leading_padding
    } else {
        0
    };
    if leading_pad > 0 {
        out.resize(out.len() + leading_pad, 0x00);
    }

    // 4. Optional bogus high-offset CRYPTO frame (mutually exclusive with crypto-split)
    if cfg.bogus_frame.enable {
        let zeros = vec![0u8; cfg.bogus_frame.length];
        encode_crypto_frame(cfg.bogus_frame.offset, &zeros, &mut out);
        if cfg.bogus_frame.padding > 0 {
            out.resize(out.len() + cfg.bogus_frame.padding, 0x00);
        }
    }

    // 5. Primary CRYPTO frame(s)
    if cfg.dualsni.enable {
        if let Some((ch_no_sni, orig_sni)) = remove_sni_from_handshake(&crypto_stream) {
            encode_crypto_frame(0, &ch_no_sni, &mut out);
            if cfg.dualsni.gap > 0 {
                out.resize(out.len() + cfg.dualsni.gap, 0x00);
            }
            // When both dualsni and punycode-hex are enabled, rewrite the SECOND ClientHello's SNI.
            let second_sni = if cfg.sni_punycode_hex.enable {
                encode_punycode_hex_sni(&orig_sni)
            } else {
                orig_sni
            };
            let ch_second = build_sni_only_client_hello(&second_sni);
            let base_offset = (ch_no_sni.len() + cfg.dualsni.gap) as u64;
            emit_crypto_with_optional_split(base_offset, &ch_second, cfg, &mut out);
        } else {
            // Fallback if original ClientHello has no SNI extension.
            emit_crypto_with_optional_split(0, &crypto_stream, cfg, &mut out);
        }
    } else {
        let ch = if cfg.sni_punycode_hex.enable {
            ClientHelloLayout::parse(&crypto_stream)
                .and_then(|l| l.sni_range)
                .and_then(|r| std::str::from_utf8(crypto_stream.get(r)?).ok().map(str::to_owned))
                .and_then(|orig| {
                    let encoded = encode_punycode_hex_sni(&orig);
                    rewrite_sni_hostname_in_handshake(&crypto_stream, &encoded)
                })
                .unwrap_or(crypto_stream)
        } else {
            crypto_stream
        };
        emit_crypto_with_optional_split(0, &ch, cfg, &mut out);
    }

    Some(out)
}

fn transform_single_initial(
    packet: &[u8],
    len_varint_offset: usize,
    pn_offset: usize,
    keys: &InitialKeys,
    cfg: &QuicTransformConfig,
) -> Option<Vec<u8>> {
    let sample_start = pn_offset.checked_add(4)?;
    let sample_end = sample_start.checked_add(16)?;
    let mask = hp_mask(&keys.hp_key, packet.get(sample_start..sample_end)?)?;

    let unmasked_first = packet[0] ^ (mask[0] & 0x0f);
    let pn_len = ((unmasked_first & 0x03) as usize) + 1;
    if pn_offset + pn_len + AEAD_TAG_LEN > packet.len() {
        return None;
    }

    let desired_first = match cfg.reserved_bits {
        Some(bits) => (unmasked_first & !0x0c) | bits.header_mask(),
        None => unmasked_first,
    };
    let reserved_changed = desired_first != unmasked_first;
    if !reserved_changed && !cfg.has_frame_transforms() {
        return None;
    }

    let mut orig_header = packet[..pn_offset + pn_len].to_vec();
    orig_header[0] = unmasked_first;
    let mut pn_bytes = [0u8; 4];
    let mut pn: u64 = 0;
    for i in 0..pn_len {
        let b = packet[pn_offset + i] ^ mask[1 + i];
        orig_header[pn_offset + i] = b;
        pn_bytes[i] = b;
        pn = (pn << 8) | u64::from(b);
    }

    let nonce = build_nonce(&keys.iv, pn);
    let ciphertext_start = pn_offset + pn_len;
    let tag_start = packet.len() - AEAD_TAG_LEN;
    let mut orig_plaintext = packet[ciphertext_start..tag_start].to_vec();
    let tag = Tag::from_slice(&packet[tag_start..]);

    let aead = Aes128Gcm::new_from_slice(&keys.key).ok()?;
    aead.decrypt_in_place_detached(
        Nonce::from_slice(&nonce),
        &orig_header,
        &mut orig_plaintext,
        tag,
    )
    .ok()?;

    let rebuilt = rebuild_initial_payload(&orig_plaintext, cfg);
    if !reserved_changed && rebuilt.is_none() {
        return None;
    }

    let (mut new_payload, new_header, new_pn_offset) = match rebuilt {
        None => {
            // Only reserved bits changed: keep the exact original Length varint and payload bytes.
            let mut header = orig_header;
            header[0] = desired_first;
            (orig_plaintext, header, pn_offset)
        }
        Some(mut new_payload) => {
            // Pad trailing zeroes when shorter than the original packet (e.g. preserving 1200B minimum).
            let field_len = (pn_len + new_payload.len() + AEAD_TAG_LEN) as u64;
            let total = len_varint_offset + varint_len(field_len) + field_len as usize;
            if total < packet.len() {
                let needed = packet.len() - total;
                new_payload.resize(new_payload.len() + needed, 0x00);
                // Re-check once in case varint length grew (e.g. 1 -> 2 bytes).
                let new_field_len = (pn_len + new_payload.len() + AEAD_TAG_LEN) as u64;
                let new_total =
                    len_varint_offset + varint_len(new_field_len) + new_field_len as usize;
                if new_total > packet.len() {
                    let trim = new_total - packet.len();
                    let keep = new_payload.len().saturating_sub(trim);
                    new_payload.truncate(keep);
                }
            }

            let new_field_len = (pn_len + new_payload.len() + AEAD_TAG_LEN) as u64;
            let mut header =
                Vec::with_capacity(len_varint_offset + varint_len(new_field_len) + pn_len);
            header.extend_from_slice(&packet[..len_varint_offset]);
            header[0] = desired_first;
            encode_varint(new_field_len, &mut header);
            let pn_off = header.len();
            header.extend_from_slice(&pn_bytes[..pn_len]);
            (new_payload, header, pn_off)
        }
    };

    let new_tag = aead
        .encrypt_in_place_detached(Nonce::from_slice(&nonce), &new_header, &mut new_payload)
        .ok()?;

    let mut out = Vec::with_capacity(new_header.len() + new_payload.len() + AEAD_TAG_LEN);
    out.extend_from_slice(&new_header);
    out.extend_from_slice(&new_payload);
    out.extend_from_slice(&new_tag);

    let new_sample_start = new_pn_offset.checked_add(4)?;
    let new_sample_end = new_sample_start.checked_add(16)?;
    let new_mask = hp_mask(&keys.hp_key, out.get(new_sample_start..new_sample_end)?)?;
    out[0] ^= new_mask[0] & 0x0f;
    for i in 0..pn_len {
        out[new_pn_offset + i] = pn_bytes[i] ^ new_mask[1 + i];
    }
    Some(out)
}

/// Applies all enabled QUIC Initial transformations (frame layout + reserved bits) to every valid
/// client QUIC v1/v2 Initial packet in `datagram` (including coalesced datagrams).
pub fn transform_quic_initial_datagram(datagram: &[u8], cfg: &QuicTransformConfig) -> Vec<u8> {
    if !cfg.is_active() {
        return datagram.to_vec();
    }

    let mut offset = 0usize;
    let mut modified = false;
    let mut out: Option<Vec<u8>> = None;

    while offset < datagram.len() {
        let slice = &datagram[offset..];
        if slice.len() < 7 || (slice[0] & 0xc0) != 0xc0 {
            if let Some(buf) = out.as_mut() {
                buf.extend_from_slice(slice);
            }
            break;
        }
        match parse_long_header(slice) {
            Some(ParsedLong::Initial {
                packet_end,
                len_varint_offset,
                pn_offset,
                keys,
            }) => {
                let pkt = &slice[..packet_end];
                if let Some(rewritten) =
                    transform_single_initial(pkt, len_varint_offset, pn_offset, &keys, cfg)
                {
                    if out.is_none() {
                        let mut buf = Vec::with_capacity(datagram.len());
                        buf.extend_from_slice(&datagram[..offset]);
                        out = Some(buf);
                    }
                    out.as_mut().unwrap().extend_from_slice(&rewritten);
                    modified = true;
                } else if let Some(buf) = out.as_mut() {
                    buf.extend_from_slice(pkt);
                }
                offset += packet_end;
            }
            Some(ParsedLong::Other { packet_end }) => {
                if let Some(buf) = out.as_mut() {
                    buf.extend_from_slice(&slice[..packet_end]);
                }
                offset += packet_end;
            }
            None => {
                if let Some(buf) = out.as_mut() {
                    buf.extend_from_slice(slice);
                }
                break;
            }
        }
    }

    if modified {
        out.unwrap_or_else(|| datagram.to_vec())
    } else {
        datagram.to_vec()
    }
}

/// Convenience helper that only rewrites the 2 reserved bits (`0x0c`) in client QUIC v1/v2 Initial packets.
pub fn rewrite_quic_initial_reserved_bits(datagram: &[u8], bits: QuicReservedBits) -> Vec<u8> {
    let cfg = QuicTransformConfig {
        reserved_bits: Some(bits),
        ..Default::default()
    };
    transform_quic_initial_datagram(datagram, &cfg)
}

/// Removes header protection and verifies the AEAD tag of a client QUIC v1/v2 Initial packet,
/// returning its 2-bit reserved field (`0..=3`) and decrypted payload.
pub fn inspect_quic_initial_header(packet: &[u8]) -> Option<(u8, Vec<u8>)> {
    let ParsedLong::Initial {
        packet_end,
        pn_offset,
        keys,
        ..
    } = parse_long_header(packet)?
    else {
        return None;
    };
    let pkt = &packet[..packet_end];
    let sample_start = pn_offset.checked_add(4)?;
    let sample_end = sample_start.checked_add(16)?;
    let mask = hp_mask(&keys.hp_key, pkt.get(sample_start..sample_end)?)?;

    let unmasked_first = pkt[0] ^ (mask[0] & 0x0f);
    let pn_len = ((unmasked_first & 0x03) as usize) + 1;
    if pn_offset + pn_len + AEAD_TAG_LEN > pkt.len() {
        return None;
    }

    let mut header = pkt[..pn_offset + pn_len].to_vec();
    header[0] = unmasked_first;
    let mut pn: u64 = 0;
    for i in 0..pn_len {
        let b = pkt[pn_offset + i] ^ mask[1 + i];
        header[pn_offset + i] = b;
        pn = (pn << 8) | u64::from(b);
    }

    let nonce = build_nonce(&keys.iv, pn);
    let ciphertext_start = pn_offset + pn_len;
    let tag_start = pkt.len() - AEAD_TAG_LEN;
    let mut plaintext = pkt[ciphertext_start..tag_start].to_vec();
    let tag = Tag::from_slice(&pkt[tag_start..]);

    let aead = Aes128Gcm::new_from_slice(&keys.key).ok()?;
    aead.decrypt_in_place_detached(Nonce::from_slice(&nonce), &header, &mut plaintext, tag)
        .ok()?;

    let reserved_bits = (unmasked_first & 0x0c) >> 2;
    Some((reserved_bits, plaintext))
}

struct QuicTransformSend {
    inner: Box<dyn DatagramSend>,
    cfg: QuicTransformConfig,
}

#[async_trait::async_trait]
impl DatagramSend for QuicTransformSend {
    async fn send(&mut self, packet: Vec<u8>) -> Result<()> {
        let rewritten = transform_quic_initial_datagram(&packet, &self.cfg);
        self.inner.send(rewritten).await
    }
}

/// UDP association wrapper that applies enabled QUIC Initial transformations on outgoing datagrams.
pub struct QuicTransformAssociation {
    inner: Association,
    cfg: QuicTransformConfig,
}

impl QuicTransformAssociation {
    pub fn new(inner: Association, reserved_bits: QuicReservedBits) -> Self {
        Self::with_config(
            inner,
            QuicTransformConfig {
                reserved_bits: Some(reserved_bits),
                ..Default::default()
            },
        )
    }

    pub fn with_config(inner: Association, cfg: QuicTransformConfig) -> Self {
        Self { inner, cfg }
    }
}

#[async_trait::async_trait]
impl Datagram for QuicTransformAssociation {
    async fn send(&mut self, packet: Vec<u8>) -> Result<()> {
        let rewritten = transform_quic_initial_datagram(&packet, &self.cfg);
        self.inner.send(rewritten).await
    }

    async fn recv(&mut self) -> Result<Vec<u8>> {
        self.inner.recv().await
    }

    fn reply_peer(&self) -> Option<SocketAddr> {
        self.inner.reply_peer()
    }

    fn try_split(&mut self) -> Option<(Box<dyn DatagramSend>, Box<dyn DatagramRecv>)> {
        let (tx, rx) = self.inner.try_split()?;
        Some((
            Box::new(QuicTransformSend {
                inner: tx,
                cfg: self.cfg.clone(),
            }),
            rx,
        ))
    }
}
