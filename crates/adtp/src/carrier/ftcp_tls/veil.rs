//! TLS 1.3 record framing and ADTP Base Header masking for `adtp-ftcp-tls`.
//!
//! Each steady-state ADTP packet (`ext == 0`, already AEAD-encrypted by ADTP) becomes
//! a single TLS 1.3 `ApplicationData` (`0x17 0x03 0x03 || u16 len`) record without a
//! second AEAD pass. The leading 6 bytes of the ADTP Base Header (`ver/type/ext`,
//! `flags/chk2`, `cid`) are XOR-masked with `AES-128-ECB(mask_key, tag)[0..6]` sampled
//! from the packet's trailing 16-byte ADTP AEAD tag (`pn` in `hdr[6..10]` is already
//! HP-masked by ADTP). Rare post-handshake `ext == 1` control packets (`RETRY`,
//! retried `CLIENT_HELLO`, `VERSION_NEGOTIATION`) are AEAD-sealed under a marker bit
//! (`bit 0 == 1`) so cleartext TLVs never appear on the wire.

use std::ops::Range;

use aes::Aes128;
use aes::cipher::{BlockEncrypt, KeyInit};
use chacha20poly1305::{ChaCha20Poly1305, aead::AeadInPlace};
use rand::RngCore;
use subtle::ConstantTimeEq;

use crate::crypto::{ADTP_SHORT_VER, AEAD_TAG_LEN, BASE_HDR_LEN};
use crate::error::{AdtpError, Result};
use crate::wire::{PacketType, compute_chk2};

pub(crate) const CONTENT_CHANGE_CIPHER_SPEC: u8 = 0x14;
pub(crate) const CONTENT_ALERT: u8 = 0x15;
pub(crate) const CONTENT_HANDSHAKE: u8 = 0x16;
pub(crate) const CONTENT_APPLICATION_DATA: u8 = 0x17;

pub(crate) const TLS_RECORD_HDR_LEN: usize = 5;
/// Extra framing bytes over `adtp-ftcp`'s 2-byte length prefix (`5 - 2 = 3`).
pub(crate) const TLS_EXTRA_OVERHEAD: usize = TLS_RECORD_HDR_LEN - 2;
/// RFC 8446 §5.2 `TLSCiphertext` length ceiling (`2^14 + 256`).
pub(crate) const TLS_MAX_CIPHERTEXT_LEN: usize = 16_384 + 256;
/// TLS 1.3 encrypted `close_notify` alert body (`2B alert + 1B content_type + 16B tag`).
pub(crate) const TLS_CLOSE_NOTIFY_BODY_LEN: usize = 19;
pub(crate) const TLS_CLOSE_NOTIFY_RECORD_LEN: usize =
    TLS_RECORD_HDR_LEN + TLS_CLOSE_NOTIFY_BODY_LEN;
/// TLS 1.3 encrypted `Finished` body (`4B handshake hdr + 32B verify_data + 1B type + 16B tag`).
pub(crate) const TLS_CLIENT_FINISHED_BODY_LEN: usize = 53;
pub(crate) const TLS_CCS_RECORD: [u8; 6] =
    [CONTENT_CHANGE_CIPHER_SPEC, 0x03, 0x03, 0x00, 0x01, 0x01];

const NONCE_LEN: usize = 12;
const SEED_LEN: usize = 8;
const COVERED_HDR_LEN: usize = 6;
const MIN_FAST_DATA_LEN: usize = BASE_HDR_LEN + AEAD_TAG_LEN;
const SEALED_OVERHEAD: usize = 1 + NONCE_LEN + AEAD_TAG_LEN;
/// Unmasked marker byte for sealed `ext == 1` control packets (`bit 0 == 1`).
const SEALED_MARKER: u8 = 0x01;
const MAX_DEFRAMER_BUF: usize = 64 * 1024;

#[derive(Clone)]
struct Lane {
    mask: Aes128,
    check: Aes128,
    close: Aes128,
    aead: ChaCha20Poly1305,
}

impl Lane {
    fn new(psk: &[u8; 32], context: &str) -> Self {
        let mut keys = [0u8; 80];
        blake3::Hasher::new_derive_key(context)
            .update(psk)
            .finalize_xof()
            .fill(&mut keys);
        Self {
            mask: Aes128::new_from_slice(&keys[..16]).expect("16-byte key"),
            check: Aes128::new_from_slice(&keys[16..32]).expect("16-byte key"),
            close: Aes128::new_from_slice(&keys[32..48]).expect("16-byte key"),
            aead: ChaCha20Poly1305::new_from_slice(&keys[48..80]).expect("32-byte key"),
        }
    }

    #[inline]
    fn mask_block(&self, tag_tail: &[u8]) -> aes::Block {
        let mut block = aes::Block::clone_from_slice(&tag_tail[tag_tail.len() - AEAD_TAG_LEN..]);
        self.mask.encrypt_block(&mut block);
        block
    }

    fn check_tag(&self, seed: &[u8]) -> [u8; NONCE_LEN - SEED_LEN] {
        let mut block = aes::Block::default();
        block[..SEED_LEN].copy_from_slice(seed);
        self.check.encrypt_block(&mut block);
        [block[0], block[1], block[2], block[3]]
    }

    fn close_mac(&self, seed: &[u8; SEED_LEN]) -> [u8; TLS_CLOSE_NOTIFY_BODY_LEN - SEED_LEN] {
        let mut block = aes::Block::default();
        block[..SEED_LEN].copy_from_slice(seed);
        block[SEED_LEN..].copy_from_slice(b"cls_ntfy");
        self.close.encrypt_block(&mut block);
        let mut out = [0u8; TLS_CLOSE_NOTIFY_BODY_LEN - SEED_LEN];
        out.copy_from_slice(&block[..TLS_CLOSE_NOTIFY_BODY_LEN - SEED_LEN]);
        out
    }

    fn seal_control(&self, packet: &[u8], out: &mut Vec<u8>) {
        let mut nonce = [0u8; NONCE_LEN];
        rand::rngs::OsRng.fill_bytes(&mut nonce[..SEED_LEN]);
        let check = self.check_tag(&nonce[..SEED_LEN]);
        nonce[SEED_LEN..].copy_from_slice(&check);

        let body_len = SEALED_OVERHEAD + packet.len();
        out.extend_from_slice(&[
            CONTENT_APPLICATION_DATA,
            0x03,
            0x03,
            (body_len >> 8) as u8,
            body_len as u8,
        ]);
        let marker_idx = out.len();
        out.push(0);
        out.extend_from_slice(&nonce);
        let cipher_start = out.len();
        out.extend_from_slice(packet);
        let tag = self
            .aead
            .encrypt_in_place_detached(
                &nonce.into(),
                b"adtp-ftcp-tls-ctrl",
                &mut out[cipher_start..],
            )
            .expect("control packet is well within ChaCha20 limit");
        out.extend_from_slice(&tag);
        let mask = self.mask_block(&out[out.len() - AEAD_TAG_LEN..]);
        out[marker_idx] = SEALED_MARKER ^ mask[0];
    }

    fn open_control(&self, body: &mut [u8]) -> Option<Range<usize>> {
        if body.len() < SEALED_OVERHEAD {
            return None;
        }
        let inner = &mut body[1..];
        if inner[SEED_LEN..NONCE_LEN] != self.check_tag(&inner[..SEED_LEN]) {
            return None;
        }
        let nonce: [u8; NONCE_LEN] = inner[..NONCE_LEN].try_into().ok()?;
        let end = inner.len() - AEAD_TAG_LEN;
        let tag: [u8; AEAD_TAG_LEN] = inner[end..].try_into().ok()?;
        self.aead
            .decrypt_in_place_detached(
                &nonce.into(),
                b"adtp-ftcp-tls-ctrl",
                &mut inner[NONCE_LEN..end],
                &tag.into(),
            )
            .ok()?;
        Some(1 + NONCE_LEN..1 + end)
    }
}

#[derive(Clone)]
pub(crate) struct Veil {
    tx: Lane,
    rx: Lane,
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum DecodedApp<'a> {
    Packet(&'a [u8]),
    ClientFinished,
    CloseNotify,
}

#[inline]
fn is_fast_adtp_data_prefix(b0: u8, b1: u8) -> bool {
    let ver = b0 >> 4;
    let pkt_type = (b0 >> 1) & 0x07;
    let ext = (b0 & 0x01) != 0;
    !ext && ver == ADTP_SHORT_VER
        && matches!(
            PacketType::from_u8(pkt_type),
            Some(PacketType::Short | PacketType::EarlyData)
        )
        && compute_chk2(b0, b1 >> 2) == (b1 & 0x03)
}

impl Veil {
    pub(crate) fn new(psk: &[u8; 32], is_server: bool) -> Self {
        let up = Lane::new(psk, "calibox adtp-ftcp-tls client to server");
        let down = Lane::new(psk, "calibox adtp-ftcp-tls server to client");
        if is_server {
            Self { tx: down, rx: up }
        } else {
            Self { tx: up, rx: down }
        }
    }

    /// Wraps one ADTP packet into a TLS 1.3 `ApplicationData` (`0x17 0x03 0x03`) record.
    #[inline]
    pub(crate) fn encode_record_into(&self, packet: &[u8], out: &mut Vec<u8>) -> Result<()> {
        if packet.is_empty() {
            return Err(AdtpError::Wire("empty ADTP packet cannot be framed".into()));
        }
        let is_fast_data =
            packet.len() >= MIN_FAST_DATA_LEN && is_fast_adtp_data_prefix(packet[0], packet[1]);
        let wire_body_len = if is_fast_data {
            packet.len()
        } else {
            SEALED_OVERHEAD + packet.len()
        };
        if wire_body_len > TLS_MAX_CIPHERTEXT_LEN {
            return Err(AdtpError::Wire(format!(
                "TLS record body length {wire_body_len} exceeds {TLS_MAX_CIPHERTEXT_LEN}"
            )));
        }

        out.reserve(TLS_RECORD_HDR_LEN + wire_body_len);
        if is_fast_data {
            let len_bytes = (packet.len() as u16).to_be_bytes();
            out.extend_from_slice(&[
                CONTENT_APPLICATION_DATA,
                0x03,
                0x03,
                len_bytes[0],
                len_bytes[1],
            ]);
            let head = out.len();
            out.extend_from_slice(packet);
            let mask = self.tx.mask_block(packet);
            for (b, m) in out[head..head + COVERED_HDR_LEN]
                .iter_mut()
                .zip(&mask[..COVERED_HDR_LEN])
            {
                *b ^= *m;
            }
        } else {
            self.tx.seal_control(packet, out);
        }
        Ok(())
    }

    pub(crate) fn encode_record(&self, packet: &[u8]) -> Result<Vec<u8>> {
        let mut out = Vec::with_capacity(TLS_RECORD_HDR_LEN + packet.len() + SEALED_OVERHEAD);
        self.encode_record_into(packet, &mut out)?;
        Ok(out)
    }

    /// Generates an authenticated 24-byte TLS 1.3 `0x17` record matching the exact wire size
    /// of an encrypted `close_notify` alert (`5B` header + `19B` pseudorandom ciphertext).
    pub(crate) fn encode_close_notify(&self) -> [u8; TLS_CLOSE_NOTIFY_RECORD_LEN] {
        let mut seed = [0u8; SEED_LEN];
        rand::rngs::OsRng.fill_bytes(&mut seed);
        let mac = self.tx.close_mac(&seed);
        let mut rec = [0u8; TLS_CLOSE_NOTIFY_RECORD_LEN];
        rec[..TLS_RECORD_HDR_LEN].copy_from_slice(&[
            CONTENT_APPLICATION_DATA,
            0x03,
            0x03,
            0x00,
            TLS_CLOSE_NOTIFY_BODY_LEN as u8,
        ]);
        rec[TLS_RECORD_HDR_LEN..TLS_RECORD_HDR_LEN + SEED_LEN].copy_from_slice(&seed);
        rec[TLS_RECORD_HDR_LEN + SEED_LEN..].copy_from_slice(&mac);
        rec
    }

    pub(crate) fn is_close_notify(&self, body: &[u8]) -> bool {
        if body.len() != TLS_CLOSE_NOTIFY_BODY_LEN {
            return false;
        }
        let Ok(seed) = <&[u8; SEED_LEN]>::try_from(&body[..SEED_LEN]) else {
            return false;
        };
        let expected = self.rx.close_mac(seed);
        body[SEED_LEN..].ct_eq(&expected).into()
    }

    /// Deterministic 53-byte client `Finished` body derived from `(psk, client_random, server_random)`.
    /// Retransmissions reuse the exact same bytes without ever reusing an AEAD nonce.
    pub(crate) fn client_finished_body(
        psk: &[u8; 32],
        client_random: &[u8; 32],
        server_random: &[u8; 32],
    ) -> [u8; TLS_CLIENT_FINISHED_BODY_LEN] {
        let mut out = [0u8; TLS_CLIENT_FINISHED_BODY_LEN];
        blake3::Hasher::new_keyed(psk)
            .update(b"calibox adtp-ftcp-tls client finished")
            .update(client_random)
            .update(server_random)
            .finalize_xof()
            .fill(&mut out);
        out
    }

    /// Encodes `ChangeCipherSpec` (`6B`) + `ClientFinished` (`58B`) sent by the client upon
    /// completing `ServerHello` verification.
    pub(crate) fn encode_client_finished_flight(
        psk: &[u8; 32],
        client_random: &[u8; 32],
        server_random: &[u8; 32],
    ) -> Vec<u8> {
        let fin = Self::client_finished_body(psk, client_random, server_random);
        let mut out = Vec::with_capacity(
            TLS_CCS_RECORD.len() + TLS_RECORD_HDR_LEN + TLS_CLIENT_FINISHED_BODY_LEN,
        );
        out.extend_from_slice(&TLS_CCS_RECORD);
        out.extend_from_slice(&[
            CONTENT_APPLICATION_DATA,
            0x03,
            0x03,
            0x00,
            TLS_CLIENT_FINISHED_BODY_LEN as u8,
        ]);
        out.extend_from_slice(&fin);
        out
    }

    /// Decodes the body of a TLS `0x17` record in place.
    #[inline]
    pub(crate) fn decode_app_body<'a>(
        &self,
        body: &'a mut [u8],
        expected_finished: Option<&[u8; TLS_CLIENT_FINISHED_BODY_LEN]>,
    ) -> Option<DecodedApp<'a>> {
        if let Some(fin) = expected_finished
            && body.len() == TLS_CLIENT_FINISHED_BODY_LEN
            && bool::from(body.ct_eq(fin))
        {
            return Some(DecodedApp::ClientFinished);
        }
        if self.is_close_notify(body) {
            return Some(DecodedApp::CloseNotify);
        }
        if body.len() < MIN_FAST_DATA_LEN {
            return None;
        }
        let mask = self.rx.mask_block(body);
        let b0 = body[0] ^ mask[0];
        let b1 = body[1] ^ mask[1];
        if is_fast_adtp_data_prefix(b0, b1) {
            for (b, m) in body[..COVERED_HDR_LEN]
                .iter_mut()
                .zip(&mask[..COVERED_HDR_LEN])
            {
                *b ^= *m;
            }
            Some(DecodedApp::Packet(body))
        } else if b0 == SEALED_MARKER {
            let range = self.rx.open_control(body)?;
            Some(DecodedApp::Packet(&body[range]))
        } else {
            None
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum RecordSlice<'a> {
    Complete {
        content_type: u8,
        legacy_version: u16,
        body: &'a [u8],
        consumed: usize,
    },
    Incomplete,
    Invalid,
}

/// Parses one TLS record from the front of `buf` without panicking on any input.
#[inline]
pub(crate) fn next_tls_record(buf: &[u8]) -> RecordSlice<'_> {
    let Some(&content_type) = buf.first() else {
        return RecordSlice::Incomplete;
    };
    if !matches!(
        content_type,
        CONTENT_CHANGE_CIPHER_SPEC | CONTENT_ALERT | CONTENT_HANDSHAKE | CONTENT_APPLICATION_DATA
    ) {
        return RecordSlice::Invalid;
    }
    if let Some(&major) = buf.get(1)
        && major != 0x03
    {
        return RecordSlice::Invalid;
    }
    if let Some(&minor) = buf.get(2)
        && !matches!(minor, 0x01..=0x04)
    {
        return RecordSlice::Invalid;
    }
    if buf.len() < TLS_RECORD_HDR_LEN {
        return RecordSlice::Incomplete;
    }
    let legacy_version = u16::from_be_bytes([buf[1], buf[2]]);
    let len = usize::from(u16::from_be_bytes([buf[3], buf[4]]));
    if len == 0 || len > TLS_MAX_CIPHERTEXT_LEN {
        return RecordSlice::Invalid;
    }
    let total = TLS_RECORD_HDR_LEN + len;
    let Some(body) = buf.get(TLS_RECORD_HDR_LEN..total) else {
        return RecordSlice::Incomplete;
    };
    RecordSlice::Complete {
        content_type,
        legacy_version,
        body,
        consumed: total,
    }
}

/// Bounded streaming TLS record deframer handling GRO coalescing and TCP segment splits.
#[derive(Default)]
pub(crate) struct RecordDeframer {
    buf: Vec<u8>,
    read_off: usize,
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum PoppedRecord {
    Record {
        content_type: u8,
        legacy_version: u16,
        body: Vec<u8>,
    },
    NeedMore,
    Invalid,
}

impl RecordDeframer {
    pub(crate) fn new() -> Self {
        Self::default()
    }

    pub(crate) fn buffered_len(&self) -> usize {
        self.buf.len().saturating_sub(self.read_off)
    }

    pub(crate) fn push(&mut self, data: &[u8]) -> Result<()> {
        if data.is_empty() {
            return Ok(());
        }
        self.compact_if_needed();
        let active = self.buffered_len();
        if active.saturating_add(data.len()) > MAX_DEFRAMER_BUF {
            self.clear();
            return Err(AdtpError::Wire(
                "TLS record deframer buffer exceeded 64 KiB cap".into(),
            ));
        }
        self.buf.extend_from_slice(data);
        Ok(())
    }

    pub(crate) fn pop_record(&mut self) -> PoppedRecord {
        let slice = &self.buf[self.read_off..];
        match next_tls_record(slice) {
            RecordSlice::Complete {
                content_type,
                legacy_version,
                body,
                consumed,
            } => {
                let out = body.to_vec();
                self.read_off += consumed;
                if self.read_off == self.buf.len() {
                    self.buf.clear();
                    self.read_off = 0;
                } else if self.read_off >= 4096 && self.read_off * 2 >= self.buf.len() {
                    self.buf.drain(..self.read_off);
                    self.read_off = 0;
                }
                PoppedRecord::Record {
                    content_type,
                    legacy_version,
                    body: out,
                }
            }
            RecordSlice::Incomplete => PoppedRecord::NeedMore,
            RecordSlice::Invalid => {
                self.clear();
                PoppedRecord::Invalid
            }
        }
    }

    pub(crate) fn clear(&mut self) {
        self.buf.clear();
        self.read_off = 0;
    }

    fn compact_if_needed(&mut self) {
        if self.read_off > 0 && (self.read_off == self.buf.len() || self.read_off >= 8192) {
            self.buf.drain(..self.read_off);
            self.read_off = 0;
        }
    }
}

pub(crate) fn fuzz_entry(data: &[u8]) {
    let _ = TLS_EXTRA_OVERHEAD;
    let mut rest = data;
    while let RecordSlice::Complete {
        legacy_version,
        consumed,
        ..
    } = next_tls_record(rest)
    {
        let _ = legacy_version;
        rest = &rest[consumed..];
    }
    let veil_s = Veil::new(&[0x42; 32], true);
    let fin = Veil::client_finished_body(&[0x42; 32], &[0x11; 32], &[0x22; 32]);
    let mut deframer = RecordDeframer::new();
    if deframer.push(data).is_ok() {
        while let PoppedRecord::Record {
            content_type,
            legacy_version,
            mut body,
        } = deframer.pop_record()
        {
            let _ = legacy_version;
            if content_type == CONTENT_APPLICATION_DATA {
                let _ = veil_s.decode_app_body(&mut body, Some(&fin));
            }
        }
    }
    if !data.is_empty() && data.len() <= 2048 {
        let _ = veil_s.encode_record(data);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::CipherSuite;
    use crate::crypto::DirectionKeys;
    use crate::wire::{
        PacketType, RetryPacket, open_retry_packet, open_short_packet, seal_data_packet_into,
        seal_retry_packet, seal_short_packet,
    };

    fn sample_keys() -> DirectionKeys {
        DirectionKeys::from_secret(CipherSuite::ChaCha20Poly1305, &[9u8; 32], "veil-test")
    }

    #[test]
    fn fast_data_and_control_records_round_trip_with_single_layer_header_mask() {
        let psk = [0x3a; 32];
        let client_veil = Veil::new(&psk, false);
        let server_veil = Veil::new(&psk, true);
        let wrong_veil = Veil::new(&[0x99; 32], true);
        let keys = sample_keys();

        // 1. Steady-state Short packet: exact +5B TLS record header, zero double encryption.
        let adtp_short =
            seal_short_packet(&keys, 0x1234_5678, 42, 0x01, b"hello adtp-ftcp-tls").unwrap();
        let rec = client_veil.encode_record(&adtp_short).unwrap();
        assert_eq!(rec.len(), TLS_RECORD_HDR_LEN + adtp_short.len());
        assert_eq!(&rec[..3], &[CONTENT_APPLICATION_DATA, 0x03, 0x03]);
        assert_eq!(
            usize::from(u16::from_be_bytes([rec[3], rec[4]])),
            adtp_short.len()
        );
        // Header prefix is masked while ciphertext + trailing AEAD tag are untouched (single AEAD pass).
        assert_ne!(&rec[5..11], &adtp_short[..6]);
        assert_eq!(&rec[11..], &adtp_short[6..]);

        // Wrong PSK unmasks to a corrupted ADTP header that fails ADTP chk2/AEAD verification.
        let mut wrong_body = rec[5..].to_vec();
        if let Some(DecodedApp::Packet(unmasked_wrong)) =
            wrong_veil.decode_app_body(&mut wrong_body, None)
        {
            assert!(open_short_packet(&keys, 41, unmasked_wrong).is_err());
        }

        // Right PSK recovers the exact ADTP packet byte-for-byte.
        let mut body = rec[5..].to_vec();
        let decoded = server_veil.decode_app_body(&mut body, None).unwrap();
        assert_eq!(decoded, DecodedApp::Packet(adtp_short.as_slice()));
        let (_, _, plain) = open_short_packet(&keys, 41, &body).unwrap();
        assert_eq!(&plain, b"hello adtp-ftcp-tls");

        // 2. 0-RTT EarlyData packet (`ext == 0`) also takes the zero-overhead fast path.
        let mut early_pkt = Vec::new();
        seal_data_packet_into(
            PacketType::EarlyData,
            &keys,
            0xabcd_0000,
            0,
            0x01,
            b"0rtt-payload",
            &mut early_pkt,
        )
        .unwrap();
        let early_rec = client_veil.encode_record(&early_pkt).unwrap();
        assert_eq!(early_rec.len(), TLS_RECORD_HDR_LEN + early_pkt.len());
        let mut early_body = early_rec[5..].to_vec();
        assert_eq!(
            server_veil.decode_app_body(&mut early_body, None).unwrap(),
            DecodedApp::Packet(early_pkt.as_slice())
        );

        // 3. Control packet (`ext == 1`, e.g. RETRY) is AEAD-sealed so cleartext TLVs never leak.
        let retry = seal_retry_packet(
            0x5566_7788,
            &RetryPacket {
                server_timestamp_ms: 1_790_000_000_000,
                retry_token: b"secret-retry-token-bytes".to_vec(),
            },
        )
        .unwrap();
        let ctrl_rec = server_veil.encode_record(&retry).unwrap();
        assert!(
            !ctrl_rec
                .windows(b"secret-retry-token".len())
                .any(|w| w == b"secret-retry-token")
        );
        let mut ctrl_wrong = ctrl_rec[5..].to_vec();
        if let Some(DecodedApp::Packet(unmasked_wrong)) =
            wrong_veil.decode_app_body(&mut ctrl_wrong, None)
        {
            assert!(open_retry_packet(unmasked_wrong).is_err());
            assert!(open_short_packet(&keys, 0, unmasked_wrong).is_err());
        }
        let mut ctrl_tampered = ctrl_rec[5..].to_vec();
        let mid = ctrl_tampered.len() / 2;
        ctrl_tampered[mid] ^= 0xff;
        assert!(
            client_veil
                .decode_app_body(&mut ctrl_tampered, None)
                .is_none()
        );

        let mut ctrl_body = ctrl_rec[5..].to_vec();
        let DecodedApp::Packet(recovered_ctrl) =
            client_veil.decode_app_body(&mut ctrl_body, None).unwrap()
        else {
            panic!("expected control packet");
        };
        assert_eq!(recovered_ctrl, retry.as_slice());
        let (_, parsed_retry) = open_retry_packet(recovered_ctrl).unwrap();
        assert_eq!(parsed_retry.retry_token, b"secret-retry-token-bytes");
    }

    #[test]
    fn coalesced_records_streaming_splits_and_close_notify() {
        let psk = [0x7c; 32];
        let client_veil = Veil::new(&psk, false);
        let server_veil = Veil::new(&psk, true);
        let keys = sample_keys();
        let c_rand = [0x12; 32];
        let s_rand = [0x34; 32];
        let expected_fin = Veil::client_finished_body(&psk, &c_rand, &s_rand);

        let p1 = seal_short_packet(&keys, 10, 1, 0, b"first-record").unwrap();
        let p2 = seal_short_packet(&keys, 10, 2, 0, b"second-record-longer").unwrap();
        let p3 = seal_short_packet(&keys, 10, 3, 0, b"third").unwrap();

        let mut coalesced = Veil::encode_client_finished_flight(&psk, &c_rand, &s_rand);
        coalesced.extend_from_slice(&client_veil.encode_record(&p1).unwrap());
        coalesced.extend_from_slice(&client_veil.encode_record(&p2).unwrap());
        coalesced.extend_from_slice(&client_veil.encode_record(&p3).unwrap());
        let close_rec = client_veil.encode_close_notify();
        assert_eq!(close_rec.len(), 24);
        coalesced.extend_from_slice(&close_rec);

        // Feed in tiny 7-byte streaming chunks to test arbitrary TCP segmentation + GRO glue.
        let mut deframer = RecordDeframer::new();
        let mut seen_ccs = 0usize;
        let mut seen_fin = 0usize;
        let mut seen_close = 0usize;
        let mut packets = Vec::new();

        for chunk in coalesced.chunks(7) {
            deframer.push(chunk).unwrap();
            loop {
                match deframer.pop_record() {
                    PoppedRecord::Record {
                        content_type: CONTENT_CHANGE_CIPHER_SPEC,
                        body,
                        ..
                    } => {
                        assert_eq!(body, [0x01]);
                        seen_ccs += 1;
                    }
                    PoppedRecord::Record {
                        content_type: CONTENT_APPLICATION_DATA,
                        mut body,
                        ..
                    } => match server_veil.decode_app_body(&mut body, Some(&expected_fin)) {
                        Some(DecodedApp::ClientFinished) => seen_fin += 1,
                        Some(DecodedApp::CloseNotify) => seen_close += 1,
                        Some(DecodedApp::Packet(pkt)) => packets.push(pkt.to_vec()),
                        None => panic!("unexpected undecodable record"),
                    },
                    PoppedRecord::Record { .. } => panic!("unexpected content type"),
                    PoppedRecord::NeedMore => break,
                    PoppedRecord::Invalid => panic!("unexpected invalid record"),
                }
            }
        }
        assert_eq!(seen_ccs, 1);
        assert_eq!(seen_fin, 1);
        assert_eq!(seen_close, 1);
        assert_eq!(packets, vec![p1, p2, p3]);
        assert_eq!(deframer.buffered_len(), 0);
    }

    #[test]
    fn truncated_and_corrupted_records_are_rejected_without_panic() {
        let psk = [0x51; 32];
        let client_veil = Veil::new(&psk, false);
        let server_veil = Veil::new(&psk, true);
        let keys = sample_keys();

        // Empty packet rejected.
        assert!(client_veil.encode_record(&[]).is_err());
        // Oversized packet rejected.
        assert!(
            client_veil
                .encode_record(&vec![0u8; TLS_MAX_CIPHERTEXT_LEN + 1])
                .is_err()
        );

        let pkt = seal_short_packet(&keys, 99, 1, 0, b"integrity-check").unwrap();
        let rec = client_veil.encode_record(&pkt).unwrap();

        // Every strict prefix is Incomplete, never Invalid or panic.
        for prefix_len in 0..rec.len() {
            assert_eq!(next_tls_record(&rec[..prefix_len]), RecordSlice::Incomplete);
        }

        // Non-TLS first byte (e.g. HTTP 'G'), bad major/minor version, zero length, and >16640 length.
        for bad in [
            &b"GET / HTTP/1.1\r\n"[..],
            &[0x17, 0x02, 0x03, 0x00, 0x20],
            &[0x17, 0x03, 0x09, 0x00, 0x20],
            &[0x17, 0x03, 0x03, 0x00, 0x00],
            &[0x17, 0x03, 0x03, 0x41, 0x01], // 16641 > 16640
        ] {
            assert_eq!(next_tls_record(bad), RecordSlice::Invalid);
        }

        // Corrupted trailing tag changes header mask AND breaks ADTP AEAD tag verification.
        let mut tampered = rec[5..].to_vec();
        let last = tampered.len() - 1;
        tampered[last] ^= 0x80;
        if let Some(DecodedApp::Packet(unmasked)) = server_veil.decode_app_body(&mut tampered, None)
        {
            assert!(open_short_packet(&keys, 0, unmasked).is_err());
        }

        // Tampered sealed control packet fails AEAD and returns None.
        let retry = seal_retry_packet(
            1,
            &RetryPacket {
                server_timestamp_ms: 100,
                retry_token: vec![1, 2, 3, 4],
            },
        )
        .unwrap();
        let mut ctrl = client_veil.encode_record(&retry).unwrap();
        let mid = ctrl.len() / 2;
        ctrl[mid] ^= 0x01;
        assert!(server_veil.decode_app_body(&mut ctrl[5..], None).is_none());

        // Deframer buffer cap prevents unbounded memory allocation.
        let mut deframer = RecordDeframer::new();
        assert!(deframer.push(&vec![0x17; MAX_DEFRAMER_BUF + 1]).is_err());
    }
}
