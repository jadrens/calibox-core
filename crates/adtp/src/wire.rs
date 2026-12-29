//! ADTP v1 Wire Format:
//! - Unified 10-byte Base Header (`ver:u4 | pkt_type:u3 | ext:u1`, `flags:u6 | chk2:u2`, `cid:u32`, `pn:u32`)
//! - Optional Extension Area (`ext_len:u16`, followed by `len:u16 | type:u16 | data[len]` TLVs)
//! - `cid & 1` dual dedicated mode dispatch (`0 = FEC`, `1 = Retransmit`)
//! - Slim frame set: 9 common base frames + `RETX_ACK` (Retransmit) + `FEC_ACK` / `FEC_REPAIR` / `DIAL_UPDATE` (FEC)

use bytes::Bytes;

use crate::config::{AdtpMode, CcAlgo, CipherSuite, FecPolicy};
use crate::crypto::{
    ADTP_SHORT_VER, AEAD_TAG_LEN, BASE_HDR_LEN, DirectionKeys, HANDSHAKE_MAC_LEN, blake3_mac16,
    decode_pn_u32,
};
use crate::error::{AdtpError, Result};
use crate::fec::{FecRepair, MAX_FEC_WINDOW};
use crate::stripe::{StripeRepair, StripeReport};

// ---------------------------------------------------------------------------
// QUIC-style VarInt (RFC 9000 §16): 1 / 2 / 4 / 8 bytes
// ---------------------------------------------------------------------------

pub const MAX_VARINT: u64 = (1u64 << 62) - 1;

pub fn encode_varint(val: u64, out: &mut Vec<u8>) {
    debug_assert!(val <= MAX_VARINT, "varint overflow");
    if val < (1 << 6) {
        out.push(val as u8);
    } else if val < (1 << 14) {
        let v = (val as u16) | 0x4000;
        out.extend_from_slice(&v.to_be_bytes());
    } else if val < (1 << 30) {
        let v = (val as u32) | 0x8000_0000;
        out.extend_from_slice(&v.to_be_bytes());
    } else {
        let v = val | 0xC000_0000_0000_0000;
        out.extend_from_slice(&v.to_be_bytes());
    }
}

pub fn decode_varint(buf: &[u8]) -> Result<(u64, usize)> {
    let first = *buf
        .first()
        .ok_or_else(|| AdtpError::Wire("unexpected EOF reading varint".into()))?;
    let prefix = first >> 6;
    let len = 1usize << prefix;
    if buf.len() < len {
        return Err(AdtpError::Wire("truncated varint".into()));
    }
    let val = match len {
        1 => u64::from(first & 0x3F),
        2 => u64::from(u16::from_be_bytes([first & 0x3F, buf[1]])),
        4 => u64::from(u32::from_be_bytes([first & 0x3F, buf[1], buf[2], buf[3]])),
        8 => u64::from_be_bytes([
            first & 0x3F,
            buf[1],
            buf[2],
            buf[3],
            buf[4],
            buf[5],
            buf[6],
            buf[7],
        ]),
        _ => unreachable!(),
    };
    Ok((val, len))
}

pub fn varint_len(val: u64) -> usize {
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

fn read_u8(buf: &[u8], pos: &mut usize) -> Result<u8> {
    if *pos >= buf.len() {
        return Err(AdtpError::Wire("unexpected EOF reading u8".into()));
    }
    let v = buf[*pos];
    *pos += 1;
    Ok(v)
}

fn read_u16(buf: &[u8], pos: &mut usize) -> Result<u16> {
    let bytes = read_bytes(buf, pos, 2)?;
    Ok(u16::from_be_bytes([bytes[0], bytes[1]]))
}

fn read_u32(buf: &[u8], pos: &mut usize) -> Result<u32> {
    let bytes = read_bytes(buf, pos, 4)?;
    Ok(u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
}

fn read_bytes<'a>(buf: &'a [u8], pos: &mut usize, len: usize) -> Result<&'a [u8]> {
    let end = pos
        .checked_add(len)
        .ok_or_else(|| AdtpError::Wire("length overflow reading slice".into()))?;
    let slice = buf
        .get(*pos..end)
        .ok_or_else(|| AdtpError::Wire("unexpected EOF reading slice".into()))?;
    *pos = end;
    Ok(slice)
}

fn read_varint_at(buf: &[u8], pos: &mut usize) -> Result<u64> {
    let tail = buf
        .get(*pos..)
        .ok_or_else(|| AdtpError::Wire("unexpected EOF reading varint".into()))?;
    let (v, n) = decode_varint(tail)?;
    *pos += n;
    Ok(v)
}

fn read_len_varint_at(buf: &[u8], pos: &mut usize) -> Result<usize> {
    let v = read_varint_at(buf, pos)?;
    usize::try_from(v).map_err(|_| AdtpError::Wire("varint length exceeds usize".into()))
}

// ---------------------------------------------------------------------------
// 10-Byte Unified Base Header + 2-bit Checksum
// ---------------------------------------------------------------------------

/// Packet type in `Byte 0` bits `3..1` (u3).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum PacketType {
    /// Steady-state 1-RTT data packet (`ext == 0` -> 10B header).
    Short = 0,
    /// Handshake Init packet (ClientHello when `FLAG_SERVER_HELLO == 0`, ServerHello when `1`).
    Init = 1,
    /// 0-RTT Early Data packet.
    EarlyData = 2,
    /// Version Negotiation response.
    VersionNeg = 3,
    /// Anti-replay / stateless Retry response.
    Retry = 4,
}

impl PacketType {
    #[inline]
    pub const fn from_u8(v: u8) -> Option<Self> {
        match v {
            0 => Some(Self::Short),
            1 => Some(Self::Init),
            2 => Some(Self::EarlyData),
            3 => Some(Self::VersionNeg),
            4 => Some(Self::Retry),
            _ => None,
        }
    }

    #[inline]
    pub const fn as_u8(self) -> u8 {
        self as u8
    }
}

/// 6-bit header flags stored in `Byte 1` bits `7..2` (represented as lower 6 bits of `u8`).
pub const FLAG_SPIN: u8 = 1 << 5;
pub const FLAG_FEC_REPAIR: u8 = 1 << 4;
pub const FLAG_KEY_PHASE: u8 = 1 << 3;
pub const FLAG_ACK_ELICITING: u8 = 1 << 2;
/// On `PacketType::Init`: `0` = ClientHello, `1` = ServerHello.
pub const FLAG_SERVER_HELLO: u8 = 1 << 1;
/// Set when packet payload is AEAD-encrypted (`cipher != none`).
pub const FLAG_ENCRYPTED: u8 = 1 << 0;

/// Compute the 2-bit checksum `chk2` over the first 14 header bits:
/// all 8 bits of `byte0` + upper 6 bits of `byte1` (`flags << 2`).
/// Uses a non-zero XOR-fold seed (`0x01`) so all-zero garbage fails validation.
#[inline]
pub const fn compute_chk2(byte0: u8, flags6: u8) -> u8 {
    let f = flags6 & 0x3F;
    let fold = (byte0 >> 6) ^ (byte0 >> 4) ^ (byte0 >> 2) ^ byte0 ^ (f >> 4) ^ (f >> 2) ^ f ^ 0x01;
    fold & 0x03
}

/// Unified 10-byte ADTP v1 Base Header.
///
/// Layout:
/// - `Byte 0`: `ver (bits 7..4, u4, v1=1)` | `pkt_type (bits 3..1, u3)` | `ext (bit 0)`
/// - `Byte 1`: `flags (bits 7..2, 6 bit)` | `chk2 (bits 1..0, 2 bit)`
/// - `Bytes 2..6`: `conn_id: u32` (big-endian; `cid & 1 == 0` FEC, `cid & 1 == 1` Retransmit)
/// - `Bytes 6..10`: `packet_number: u32` (big-endian)
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PacketHeader {
    /// 4-bit protocol version (`ADTP_SHORT_VER`).
    pub ver: u8,
    pub pkt_type: PacketType,
    /// Whether an Extension Area (`ext_len: u16` + TLVs) immediately follows byte 10.
    pub ext: bool,
    /// 6-bit flags (`0..=63`).
    pub flags: u8,
    /// 32-bit connection ID (`cid & 1 == 0` -> FEC mode, `cid & 1 == 1` -> Retransmit mode).
    pub cid: u32,
    /// 32-bit packet number (full 64-bit PN reconstructed via `decode_pn_u32`).
    pub pn: u32,
}

impl PacketHeader {
    #[inline]
    pub const fn mode(&self) -> AdtpMode {
        AdtpMode::from_cid(self.cid)
    }

    #[inline]
    pub const fn is_short(&self) -> bool {
        matches!(self.pkt_type, PacketType::Short)
    }

    #[inline]
    pub const fn is_server_hello(&self) -> bool {
        matches!(self.pkt_type, PacketType::Init) && (self.flags & FLAG_SERVER_HELLO) != 0
    }

    #[inline]
    pub const fn is_client_hello(&self) -> bool {
        matches!(self.pkt_type, PacketType::Init) && (self.flags & FLAG_SERVER_HELLO) == 0
    }

    #[inline]
    pub fn encode(&self) -> [u8; BASE_HDR_LEN] {
        let b0 =
            ((self.ver & 0x0F) << 4) | ((self.pkt_type.as_u8() & 0x07) << 1) | u8::from(self.ext);
        let flags6 = self.flags & 0x3F;
        let chk2 = compute_chk2(b0, flags6);
        let b1 = (flags6 << 2) | chk2;
        let mut out = [0u8; BASE_HDR_LEN];
        out[0] = b0;
        out[1] = b1;
        out[2..6].copy_from_slice(&self.cid.to_be_bytes());
        out[6..10].copy_from_slice(&self.pn.to_be_bytes());
        out
    }

    /// Decode and validate the 10-byte unified header.
    /// Immediately rejects packets whose 2-bit `chk2` checksum does not match.
    #[inline]
    pub fn decode(buf: &[u8]) -> Result<Self> {
        if buf.len() < BASE_HDR_LEN {
            return Err(AdtpError::Wire(
                "packet shorter than 10B base header".into(),
            ));
        }
        let b0 = buf[0];
        let b1 = buf[1];
        let flags6 = b1 >> 2;
        let chk2 = b1 & 0x03;
        if compute_chk2(b0, flags6) != chk2 {
            return Err(AdtpError::Wire("header chk2 mismatch".into()));
        }
        let ver = b0 >> 4;
        let pkt_type = PacketType::from_u8((b0 >> 1) & 0x07)
            .ok_or_else(|| AdtpError::Wire(format!("unknown packet type {}", (b0 >> 1) & 0x07)))?;
        let ext = (b0 & 0x01) != 0;
        let cid = u32::from_be_bytes([buf[2], buf[3], buf[4], buf[5]]);
        let pn = u32::from_be_bytes([buf[6], buf[7], buf[8], buf[9]]);
        Ok(Self {
            ver,
            pkt_type,
            ext,
            flags: flags6,
            cid,
            pn,
        })
    }

    /// Peek `(PacketHeader, ext_slice, body_offset)` without decrypting.
    /// Validates `chk2` and `ext_len` bounds.
    pub fn split_packet(pkt: &[u8]) -> Result<(Self, &[u8], usize)> {
        let hdr = Self::decode(pkt)?;
        if !hdr.ext {
            return Ok((hdr, &[], BASE_HDR_LEN));
        }
        if pkt.len() < BASE_HDR_LEN + 2 {
            return Err(AdtpError::Wire(
                "truncated extension length after 10B header".into(),
            ));
        }
        let ext_len = u16::from_be_bytes([pkt[BASE_HDR_LEN], pkt[BASE_HDR_LEN + 1]]) as usize;
        let body_off = BASE_HDR_LEN + 2 + ext_len;
        if pkt.len() < body_off {
            return Err(AdtpError::Wire("truncated extension area".into()));
        }
        Ok((hdr, &pkt[BASE_HDR_LEN + 2..body_off], body_off))
    }
}

// ---------------------------------------------------------------------------
// Extension Area TLVs: `len: u16 | type: u16 | data[len]`
// ---------------------------------------------------------------------------

pub const EXT_PSK_ID: u16 = 0x0001;
pub const EXT_PSK_MAC: u16 = 0x0002;
pub const EXT_MODE: u16 = 0x0003;
pub const EXT_NONCE: u16 = 0x0004;
pub const EXT_TS_MS: u16 = 0x0005;
pub const EXT_EPHEMERAL_PK: u16 = 0x0006;
pub const EXT_CAPABILITIES: u16 = 0x0007;
pub const EXT_SUPPORTED_VERSIONS: u16 = 0x0008;
pub const EXT_RETRY_TOKEN: u16 = 0x0009;
pub const EXT_SERVER_PARAMS: u16 = 0x000A;
pub const EXT_ECHO_VERSION: u16 = 0x000B;
pub const EXT_CLIENT_VERSION: u16 = 0x000C;
/// Empty. The `CLIENT_HELLO` opens nothing, see `ClientHello::check_only`.
pub const EXT_CHECK_ONLY: u16 = 0x000D;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExtTlv {
    pub ty: u16,
    pub data: Vec<u8>,
}

impl ExtTlv {
    pub fn new(ty: u16, data: Vec<u8>) -> Self {
        Self { ty, data }
    }
}

/// Encode a list of `ExtTlv` entries into the `ext_len: u16 || (len: u16 | type: u16 | data[len])*` area.
pub fn encode_extensions(tlvs: &[ExtTlv], out: &mut Vec<u8>) -> Result<()> {
    let mut total_len = 0usize;
    for tlv in tlvs {
        if tlv.data.len() > u16::MAX as usize {
            return Err(AdtpError::Wire(
                "extension TLV value exceeds u16::MAX".into(),
            ));
        }
        total_len = total_len
            .checked_add(4 + tlv.data.len())
            .ok_or_else(|| AdtpError::Wire("extension area overflow".into()))?;
    }
    if total_len > u16::MAX as usize {
        return Err(AdtpError::Wire("extension area exceeds u16::MAX".into()));
    }
    out.extend_from_slice(&(total_len as u16).to_be_bytes());
    for tlv in tlvs {
        out.extend_from_slice(&(tlv.data.len() as u16).to_be_bytes());
        out.extend_from_slice(&tlv.ty.to_be_bytes());
        out.extend_from_slice(&tlv.data);
    }
    Ok(())
}

/// Decode `len: u16 | type: u16 | data[len]` TLVs from the extension slice (excluding `ext_len`).
pub fn decode_extensions(ext_bytes: &[u8]) -> Result<Vec<ExtTlv>> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    while pos < ext_bytes.len() {
        let len = read_u16(ext_bytes, &mut pos)? as usize;
        let ty = read_u16(ext_bytes, &mut pos)?;
        let data = read_bytes(ext_bytes, &mut pos, len)?.to_vec();
        out.push(ExtTlv { ty, data });
    }
    Ok(out)
}

pub fn find_ext(tlvs: &[ExtTlv], ty: u16) -> Option<&[u8]> {
    tlvs.iter().find(|t| t.ty == ty).map(|t| t.data.as_slice())
}

// ---------------------------------------------------------------------------
// Capabilities & Handshake Payloads (carried in Extension Area)
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Capabilities {
    pub fec_policy: FecPolicy,
    pub fec_max_window: u8,
    pub cc_algos: Vec<CcAlgo>,
    pub max_datagram_size: u16,
    pub max_streams: u64,
    pub max_data: u64,
    pub max_stream_data: u64,
    pub idle_timeout_sec: u16,
    pub algo_switch_caps: u8,
    pub cipher_suites: Vec<u8>,
    pub mode: AdtpMode,
    pub dial: i8,
    /// Client's requested active sockets (`1..=8`), omitted on wire when both fields are `1`.
    pub target_sockets: u8,
    /// Maximum validated paths accepted by this endpoint (`1..=8`).
    pub max_paths: u8,
}

impl Default for Capabilities {
    fn default() -> Self {
        Self {
            fec_policy: FecPolicy::Auto,
            fec_max_window: 32,
            cc_algos: vec![CcAlgo::Bbr3, CcAlgo::Copa],
            max_datagram_size: 1200,
            max_streams: 256,
            max_data: 4 * 1024 * 1024,
            max_stream_data: 1024 * 1024,
            idle_timeout_sec: 120,
            algo_switch_caps: 0x07,
            cipher_suites: vec![0x00],
            mode: AdtpMode::Fec,
            dial: 0,
            target_sockets: 1,
            max_paths: 1,
        }
    }
}

impl Capabilities {
    pub fn encode(&self, out: &mut Vec<u8>) {
        out.push(self.fec_policy.as_u8());
        out.push(self.fec_max_window);
        out.push(self.cc_algos.len() as u8);
        for a in &self.cc_algos {
            out.push(a.as_u8());
        }
        out.extend_from_slice(&self.max_datagram_size.to_be_bytes());
        encode_varint(self.max_streams, out);
        encode_varint(self.max_data, out);
        encode_varint(self.max_stream_data, out);
        out.extend_from_slice(&self.idle_timeout_sec.to_be_bytes());
        out.push(self.algo_switch_caps);
        out.push(self.cipher_suites.len() as u8);
        out.extend_from_slice(&self.cipher_suites);
        out.push(self.mode.as_u8());
        out.push(self.dial as u8);
        let path_caps =
            ((self.target_sockets.clamp(1, 8) - 1) << 4) | (self.max_paths.clamp(1, 8) - 1);
        if path_caps != 0 {
            out.push(path_caps);
        }
    }

    pub fn decode(buf: &[u8]) -> Result<Self> {
        let mut pos = 0;
        let fec_policy = FecPolicy::from_u8(read_u8(buf, &mut pos)?)
            .ok_or_else(|| AdtpError::Wire("invalid fec_policy".into()))?;
        let fec_max_window = read_u8(buf, &mut pos)?;
        let n_cc = read_u8(buf, &mut pos)? as usize;
        let mut cc_algos = Vec::with_capacity(n_cc);
        for _ in 0..n_cc {
            let b = read_u8(buf, &mut pos)?;
            if let Some(a) = CcAlgo::from_u8(b) {
                cc_algos.push(a);
            }
        }
        let max_datagram_size = read_u16(buf, &mut pos)?;
        let max_streams = read_varint_at(buf, &mut pos)?;
        let max_data = read_varint_at(buf, &mut pos)?;
        let max_stream_data = read_varint_at(buf, &mut pos)?;
        let idle_timeout_sec = read_u16(buf, &mut pos)?;
        let algo_switch_caps = read_u8(buf, &mut pos)?;
        let n_cs = read_u8(buf, &mut pos)? as usize;
        let cipher_suites = read_bytes(buf, &mut pos, n_cs)?.to_vec();
        let mode = if pos < buf.len() {
            AdtpMode::from_u8(read_u8(buf, &mut pos)?)
                .ok_or_else(|| AdtpError::Wire("invalid mode in capabilities".into()))?
        } else {
            AdtpMode::Fec
        };
        let dial = if pos < buf.len() {
            read_u8(buf, &mut pos)? as i8
        } else {
            0
        };
        let (target_sockets, max_paths) = if pos < buf.len() {
            let raw = read_u8(buf, &mut pos)?;
            (
                ((raw >> 4) & 0x0F).saturating_add(1).clamp(1, 8),
                (raw & 0x0F).saturating_add(1).clamp(1, 8),
            )
        } else {
            (1, 1)
        };
        Ok(Self {
            fec_policy,
            fec_max_window,
            cc_algos,
            max_datagram_size,
            max_streams,
            max_data,
            max_stream_data,
            idle_timeout_sec,
            algo_switch_caps,
            cipher_suites,
            mode,
            dial,
            target_sockets,
            max_paths,
        })
    }
}

/// Logical contents of a `CLIENT_HELLO` (`PacketType::Init`, `FLAG_SERVER_HELLO = 0`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ClientHello {
    pub psk_id: u32,
    pub client_nonce: [u8; 16],
    pub timestamp_ms: u64,
    pub client_ephemeral_pk: [u8; 32],
    pub client_version: u16,
    pub supported_versions: Vec<u16>,
    pub mode: AdtpMode,
    pub capabilities: Capabilities,
    pub retry_token: Vec<u8>,
    /// Only asks whether the server still knows the connection ID. It answers if it does not.
    pub check_only: bool,
    pub early_frames: Vec<Frame>,
}

/// Logical contents of a `SERVER_HELLO` (`PacketType::Init`, `FLAG_SERVER_HELLO = 1`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ServerHello {
    pub psk_id: u32,
    pub server_ephemeral_pk: [u8; 32],
    pub selected_version: u16,
    pub selected_cipher: CipherSuite,
    pub selected_mode: AdtpMode,
    pub selected_dial: i8,
    pub zero_rtt_accepted: bool,
    pub capabilities: Capabilities,
    pub initial_frames: Vec<Frame>,
}

/// Logical contents of a `VERSION_NEGOTIATION` packet (`PacketType::VersionNeg`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VersionNegotiation {
    pub echoed_version: u16,
    pub supported_versions: Vec<u16>,
}

/// Logical contents of a `RETRY` packet (`PacketType::Retry`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RetryPacket {
    pub server_timestamp_ms: u64,
    pub retry_token: Vec<u8>,
}

// ---------------------------------------------------------------------------
// Handshake Packet Seal / Open (10B Base Header + Extension Area TLVs)
// ---------------------------------------------------------------------------

fn build_client_hello_tlvs(ch: &ClientHello) -> Vec<ExtTlv> {
    let mut tlvs = Vec::with_capacity(9);
    if ch.psk_id != 0 {
        tlvs.push(ExtTlv::new(EXT_PSK_ID, ch.psk_id.to_be_bytes().to_vec()));
    }
    tlvs.push(ExtTlv::new(EXT_MODE, vec![ch.mode.as_u8()]));
    tlvs.push(ExtTlv::new(EXT_NONCE, ch.client_nonce.to_vec()));
    tlvs.push(ExtTlv::new(
        EXT_TS_MS,
        ch.timestamp_ms.to_be_bytes().to_vec(),
    ));
    tlvs.push(ExtTlv::new(
        EXT_EPHEMERAL_PK,
        ch.client_ephemeral_pk.to_vec(),
    ));
    tlvs.push(ExtTlv::new(
        EXT_CLIENT_VERSION,
        ch.client_version.to_be_bytes().to_vec(),
    ));
    let mut vers = Vec::with_capacity(ch.supported_versions.len() * 2);
    for &v in &ch.supported_versions {
        vers.extend_from_slice(&v.to_be_bytes());
    }
    tlvs.push(ExtTlv::new(EXT_SUPPORTED_VERSIONS, vers));
    let mut cap_bytes = Vec::new();
    ch.capabilities.encode(&mut cap_bytes);
    tlvs.push(ExtTlv::new(EXT_CAPABILITIES, cap_bytes));
    if !ch.retry_token.is_empty() {
        tlvs.push(ExtTlv::new(EXT_RETRY_TOKEN, ch.retry_token.clone()));
    }
    if ch.check_only {
        tlvs.push(ExtTlv::new(EXT_CHECK_ONLY, Vec::new()));
    }
    tlvs
}

/// Seal a `CLIENT_HELLO` (`PacketType::Init`, `ext = 1`).
///
/// - `aead_keys = Some(keys)` (`cipher != none`): AEAD-encrypts `early_frames` (body) with AAD = header+ext.
/// - `aead_keys = None, mac_key = Some(k)` (`cipher == none` + PSK): appends `EXT_PSK_MAC` (16B BLAKE3 MAC).
/// - `aead_keys = None, mac_key = None` (`cipher == none` without PSK): zero crypto overhead.
pub fn seal_client_hello(
    cid: u32,
    ch: &ClientHello,
    aead_keys: Option<&DirectionKeys>,
    mac_key: Option<&[u8; 32]>,
) -> Result<Vec<u8>> {
    let encrypted = aead_keys.is_some_and(|k| !k.suite.is_none());
    let mut flags = FLAG_ACK_ELICITING;
    if encrypted {
        flags |= FLAG_ENCRYPTED;
    }
    let hdr = PacketHeader {
        ver: (ch.client_version.min(0x0F)) as u8,
        pkt_type: PacketType::Init,
        ext: true,
        flags,
        cid: ch.mode.apply_to_cid(cid),
        pn: 0,
    };
    let mut body = Vec::new();
    for f in &ch.early_frames {
        f.encode(&mut body);
    }

    let mut tlvs = build_client_hello_tlvs(ch);
    let hdr_bytes = hdr.encode();

    if let Some(k) = mac_key.filter(|_| !encrypted) {
        let mut pre_ext = Vec::new();
        encode_extensions(&tlvs, &mut pre_ext)?;
        let mut aad = Vec::with_capacity(BASE_HDR_LEN + pre_ext.len());
        aad.extend_from_slice(&hdr_bytes);
        aad.extend_from_slice(&pre_ext);
        let mac = blake3_mac16(k, &aad, &body);
        tlvs.push(ExtTlv::new(EXT_PSK_MAC, mac.to_vec()));
    }

    let mut out = Vec::with_capacity(BASE_HDR_LEN + 128 + body.len() + AEAD_TAG_LEN);
    out.extend_from_slice(&hdr_bytes);
    encode_extensions(&tlvs, &mut out)?;

    if let Some(keys) = aead_keys.filter(|k| !k.suite.is_none()) {
        keys.seal_in_place(0, &out, &mut body)?;
    }
    out.extend_from_slice(&body);
    Ok(out)
}

/// Parse the outer header and extension TLVs of an incoming `CLIENT_HELLO` (before MAC/AEAD verification).
pub fn parse_client_hello_header(pkt: &[u8]) -> Result<(PacketHeader, Vec<ExtTlv>, usize)> {
    let (hdr, ext_bytes, body_off) = PacketHeader::split_packet(pkt)?;
    if !hdr.is_client_hello() {
        return Err(AdtpError::Wire("expected ClientHello Init packet".into()));
    }
    let tlvs = decode_extensions(ext_bytes)?;
    Ok((hdr, tlvs, body_off))
}

/// Complete verification & decoding of a `CLIENT_HELLO`.
pub fn open_client_hello(
    pkt: &[u8],
    aead_keys: Option<&DirectionKeys>,
    mac_key: Option<&[u8; 32]>,
) -> Result<(PacketHeader, ClientHello)> {
    let (hdr, tlvs, body_off) = parse_client_hello_header(pkt)?;
    let mut body = pkt[body_off..].to_vec();

    if (hdr.flags & FLAG_ENCRYPTED) != 0 {
        let keys = aead_keys
            .ok_or_else(|| AdtpError::Crypto("encrypted ClientHello requires AEAD keys".into()))?;
        keys.open_in_place(0, &pkt[..body_off], &mut body)?;
    } else if let Some(k) = mac_key {
        let rx_mac = find_ext(&tlvs, EXT_PSK_MAC)
            .ok_or_else(|| AdtpError::Crypto("missing EXT_PSK_MAC in ClientHello".into()))?;
        if rx_mac.len() != HANDSHAKE_MAC_LEN {
            return Err(AdtpError::Crypto("invalid EXT_PSK_MAC length".into()));
        }
        let tlvs_without_mac: Vec<ExtTlv> = tlvs
            .iter()
            .filter(|t| t.ty != EXT_PSK_MAC)
            .cloned()
            .collect();
        let mut pre_ext = Vec::new();
        encode_extensions(&tlvs_without_mac, &mut pre_ext)?;
        let mut aad = Vec::with_capacity(BASE_HDR_LEN + pre_ext.len());
        aad.extend_from_slice(&pkt[..BASE_HDR_LEN]);
        aad.extend_from_slice(&pre_ext);
        let expected = blake3_mac16(k, &aad, &body);
        let mut diff = 0u8;
        for (a, b) in rx_mac.iter().zip(expected.iter()) {
            diff |= a ^ b;
        }
        if diff != 0 {
            return Err(AdtpError::Crypto("ClientHello BLAKE3 MAC mismatch".into()));
        }
    }

    let psk_id = find_ext(&tlvs, EXT_PSK_ID)
        .and_then(|b| b.try_into().ok().map(u32::from_be_bytes))
        .unwrap_or(0);
    let nonce_slice =
        find_ext(&tlvs, EXT_NONCE).ok_or_else(|| AdtpError::Wire("missing EXT_NONCE".into()))?;
    let client_nonce: [u8; 16] = nonce_slice
        .try_into()
        .map_err(|_| AdtpError::Wire("invalid EXT_NONCE length".into()))?;
    let ts_slice =
        find_ext(&tlvs, EXT_TS_MS).ok_or_else(|| AdtpError::Wire("missing EXT_TS_MS".into()))?;
    let timestamp_ms = u64::from_be_bytes(
        ts_slice
            .try_into()
            .map_err(|_| AdtpError::Wire("invalid EXT_TS_MS length".into()))?,
    );
    let pk_slice = find_ext(&tlvs, EXT_EPHEMERAL_PK)
        .ok_or_else(|| AdtpError::Wire("missing EXT_EPHEMERAL_PK".into()))?;
    let client_ephemeral_pk: [u8; 32] = pk_slice
        .try_into()
        .map_err(|_| AdtpError::Wire("invalid EXT_EPHEMERAL_PK length".into()))?;
    let client_version = find_ext(&tlvs, EXT_CLIENT_VERSION)
        .and_then(|b| b.try_into().ok().map(u16::from_be_bytes))
        .unwrap_or(u16::from(hdr.ver));
    let mut supported_versions = Vec::new();
    if let Some(vs) = find_ext(&tlvs, EXT_SUPPORTED_VERSIONS) {
        if vs.len() % 2 != 0 {
            return Err(AdtpError::Wire("odd EXT_SUPPORTED_VERSIONS length".into()));
        }
        for chunk in vs.chunks_exact(2) {
            supported_versions.push(u16::from_be_bytes([chunk[0], chunk[1]]));
        }
    }
    let mode = find_ext(&tlvs, EXT_MODE)
        .and_then(|b| b.first().copied().and_then(AdtpMode::from_u8))
        .unwrap_or(AdtpMode::Fec);
    let cap_slice = find_ext(&tlvs, EXT_CAPABILITIES)
        .ok_or_else(|| AdtpError::Wire("missing EXT_CAPABILITIES".into()))?;
    let capabilities = Capabilities::decode(cap_slice)?;
    let retry_token = find_ext(&tlvs, EXT_RETRY_TOKEN)
        .map(|b| b.to_vec())
        .unwrap_or_default();
    let early_frames = if body.is_empty() {
        Vec::new()
    } else {
        decode_frames(&body)?
    };

    Ok((
        hdr,
        ClientHello {
            psk_id,
            client_nonce,
            timestamp_ms,
            client_ephemeral_pk,
            client_version,
            supported_versions,
            mode,
            capabilities,
            retry_token,
            check_only: find_ext(&tlvs, EXT_CHECK_ONLY).is_some(),
            early_frames,
        },
    ))
}

/// Seal a `SERVER_HELLO` (`PacketType::Init`, `FLAG_SERVER_HELLO = 1`, `ext = 1`).
pub fn seal_server_hello(
    cid: u32,
    sh: &ServerHello,
    aead_keys: Option<&DirectionKeys>,
    mac_key: Option<&[u8; 32]>,
) -> Result<Vec<u8>> {
    let encrypted = aead_keys.is_some_and(|k| !k.suite.is_none());
    let mut flags = FLAG_SERVER_HELLO | FLAG_ACK_ELICITING;
    if encrypted {
        flags |= FLAG_ENCRYPTED;
    }
    let hdr = PacketHeader {
        ver: ADTP_SHORT_VER,
        pkt_type: PacketType::Init,
        ext: true,
        flags,
        cid: sh.selected_mode.apply_to_cid(cid),
        pn: 0,
    };
    let mut body = Vec::new();
    for f in &sh.initial_frames {
        f.encode(&mut body);
    }

    let mut tlvs = Vec::with_capacity(6);
    if sh.psk_id != 0 {
        tlvs.push(ExtTlv::new(EXT_PSK_ID, sh.psk_id.to_be_bytes().to_vec()));
    }
    tlvs.push(ExtTlv::new(EXT_MODE, vec![sh.selected_mode.as_u8()]));
    tlvs.push(ExtTlv::new(
        EXT_EPHEMERAL_PK,
        sh.server_ephemeral_pk.to_vec(),
    ));
    let mut params = Vec::with_capacity(6);
    params.extend_from_slice(&sh.selected_version.to_be_bytes());
    params.push(u8::from(sh.zero_rtt_accepted));
    params.push(sh.selected_cipher.wire_id());
    params.push(sh.selected_mode.as_u8());
    params.push(sh.selected_dial as u8);
    tlvs.push(ExtTlv::new(EXT_SERVER_PARAMS, params));
    let mut cap_bytes = Vec::new();
    sh.capabilities.encode(&mut cap_bytes);
    tlvs.push(ExtTlv::new(EXT_CAPABILITIES, cap_bytes));

    let hdr_bytes = hdr.encode();
    if let Some(k) = mac_key.filter(|_| !encrypted) {
        let mut pre_ext = Vec::new();
        encode_extensions(&tlvs, &mut pre_ext)?;
        let mut aad = Vec::with_capacity(BASE_HDR_LEN + pre_ext.len());
        aad.extend_from_slice(&hdr_bytes);
        aad.extend_from_slice(&pre_ext);
        let mac = blake3_mac16(k, &aad, &body);
        tlvs.push(ExtTlv::new(EXT_PSK_MAC, mac.to_vec()));
    }

    let mut out = Vec::with_capacity(BASE_HDR_LEN + 96 + body.len() + AEAD_TAG_LEN);
    out.extend_from_slice(&hdr_bytes);
    encode_extensions(&tlvs, &mut out)?;
    if let Some(keys) = aead_keys.filter(|k| !k.suite.is_none()) {
        keys.seal_in_place(0, &out, &mut body)?;
    }
    out.extend_from_slice(&body);
    Ok(out)
}

/// Open a `SERVER_HELLO` packet.
pub fn open_server_hello(
    pkt: &[u8],
    aead_keys: Option<&DirectionKeys>,
    mac_key: Option<&[u8; 32]>,
) -> Result<(PacketHeader, ServerHello)> {
    let (hdr, ext_bytes, body_off) = PacketHeader::split_packet(pkt)?;
    if !hdr.is_server_hello() {
        return Err(AdtpError::Wire("expected ServerHello Init packet".into()));
    }
    let tlvs = decode_extensions(ext_bytes)?;
    let mut body = pkt[body_off..].to_vec();

    if (hdr.flags & FLAG_ENCRYPTED) != 0 {
        let keys = aead_keys
            .ok_or_else(|| AdtpError::Crypto("encrypted ServerHello requires AEAD keys".into()))?;
        keys.open_in_place(0, &pkt[..body_off], &mut body)?;
    } else if let Some(k) = mac_key {
        let rx_mac = find_ext(&tlvs, EXT_PSK_MAC)
            .ok_or_else(|| AdtpError::Crypto("missing EXT_PSK_MAC in ServerHello".into()))?;
        if rx_mac.len() != HANDSHAKE_MAC_LEN {
            return Err(AdtpError::Crypto("invalid EXT_PSK_MAC length".into()));
        }
        let tlvs_without_mac: Vec<ExtTlv> = tlvs
            .iter()
            .filter(|t| t.ty != EXT_PSK_MAC)
            .cloned()
            .collect();
        let mut pre_ext = Vec::new();
        encode_extensions(&tlvs_without_mac, &mut pre_ext)?;
        let mut aad = Vec::with_capacity(BASE_HDR_LEN + pre_ext.len());
        aad.extend_from_slice(&pkt[..BASE_HDR_LEN]);
        aad.extend_from_slice(&pre_ext);
        let expected = blake3_mac16(k, &aad, &body);
        let mut diff = 0u8;
        for (a, b) in rx_mac.iter().zip(expected.iter()) {
            diff |= a ^ b;
        }
        if diff != 0 {
            return Err(AdtpError::Crypto("ServerHello BLAKE3 MAC mismatch".into()));
        }
    }

    let psk_id = find_ext(&tlvs, EXT_PSK_ID)
        .and_then(|b| b.try_into().ok().map(u32::from_be_bytes))
        .unwrap_or(0);
    let pk_slice = find_ext(&tlvs, EXT_EPHEMERAL_PK)
        .ok_or_else(|| AdtpError::Wire("missing EXT_EPHEMERAL_PK in ServerHello".into()))?;
    let server_ephemeral_pk: [u8; 32] = pk_slice
        .try_into()
        .map_err(|_| AdtpError::Wire("invalid EXT_EPHEMERAL_PK length".into()))?;
    let params = find_ext(&tlvs, EXT_SERVER_PARAMS)
        .ok_or_else(|| AdtpError::Wire("missing EXT_SERVER_PARAMS".into()))?;
    if params.len() < 6 {
        return Err(AdtpError::Wire("truncated EXT_SERVER_PARAMS".into()));
    }
    let selected_version = u16::from_be_bytes([params[0], params[1]]);
    let zero_rtt_accepted = params[2] != 0;
    let selected_cipher = CipherSuite::from_wire_id(params[3])
        .ok_or_else(|| AdtpError::Wire("invalid selected_cipher".into()))?;
    let selected_mode = AdtpMode::from_u8(params[4])
        .ok_or_else(|| AdtpError::Wire("invalid selected_mode".into()))?;
    let selected_dial = params[5] as i8;

    let cap_slice = find_ext(&tlvs, EXT_CAPABILITIES)
        .ok_or_else(|| AdtpError::Wire("missing EXT_CAPABILITIES in ServerHello".into()))?;
    let capabilities = Capabilities::decode(cap_slice)?;
    let initial_frames = if body.is_empty() {
        Vec::new()
    } else {
        decode_frames(&body)?
    };

    Ok((
        hdr,
        ServerHello {
            psk_id,
            server_ephemeral_pk,
            selected_version,
            selected_cipher,
            selected_mode,
            selected_dial,
            zero_rtt_accepted,
            capabilities,
            initial_frames,
        },
    ))
}

/// Seal a `VERSION_NEGOTIATION` packet (`PacketType::VersionNeg`, `ext = 1`).
pub fn seal_version_negotiation(cid: u32, vn: &VersionNegotiation) -> Result<Vec<u8>> {
    let hdr = PacketHeader {
        ver: 0,
        pkt_type: PacketType::VersionNeg,
        ext: true,
        flags: 0,
        cid,
        pn: 0,
    };
    let mut vers = Vec::with_capacity(vn.supported_versions.len() * 2);
    for &v in &vn.supported_versions {
        vers.extend_from_slice(&v.to_be_bytes());
    }
    let tlvs = vec![
        ExtTlv::new(EXT_ECHO_VERSION, vn.echoed_version.to_be_bytes().to_vec()),
        ExtTlv::new(EXT_SUPPORTED_VERSIONS, vers),
    ];
    let mut out = Vec::with_capacity(BASE_HDR_LEN + 32);
    out.extend_from_slice(&hdr.encode());
    encode_extensions(&tlvs, &mut out)?;
    Ok(out)
}

/// Open a `VERSION_NEGOTIATION` packet.
pub fn open_version_negotiation(pkt: &[u8]) -> Result<(PacketHeader, VersionNegotiation)> {
    let (hdr, ext_bytes, _) = PacketHeader::split_packet(pkt)?;
    if hdr.pkt_type != PacketType::VersionNeg {
        return Err(AdtpError::Wire("expected VersionNeg packet".into()));
    }
    let tlvs = decode_extensions(ext_bytes)?;
    let echoed_version = find_ext(&tlvs, EXT_ECHO_VERSION)
        .and_then(|b| b.try_into().ok().map(u16::from_be_bytes))
        .unwrap_or(0);
    let mut supported_versions = Vec::new();
    if let Some(vs) = find_ext(&tlvs, EXT_SUPPORTED_VERSIONS) {
        if vs.len() % 2 != 0 {
            return Err(AdtpError::Wire("odd EXT_SUPPORTED_VERSIONS length".into()));
        }
        for chunk in vs.chunks_exact(2) {
            supported_versions.push(u16::from_be_bytes([chunk[0], chunk[1]]));
        }
    }
    Ok((
        hdr,
        VersionNegotiation {
            echoed_version,
            supported_versions,
        },
    ))
}

/// Seal a `RETRY` packet (`PacketType::Retry`, `ext = 1`).
pub fn seal_retry_packet(cid: u32, retry: &RetryPacket) -> Result<Vec<u8>> {
    let hdr = PacketHeader {
        ver: ADTP_SHORT_VER,
        pkt_type: PacketType::Retry,
        ext: true,
        flags: 0,
        cid,
        pn: 0,
    };
    let tlvs = vec![
        ExtTlv::new(EXT_TS_MS, retry.server_timestamp_ms.to_be_bytes().to_vec()),
        ExtTlv::new(EXT_RETRY_TOKEN, retry.retry_token.clone()),
    ];
    let mut out = Vec::with_capacity(BASE_HDR_LEN + 32 + retry.retry_token.len());
    out.extend_from_slice(&hdr.encode());
    encode_extensions(&tlvs, &mut out)?;
    Ok(out)
}

/// Open a `RETRY` packet.
pub fn open_retry_packet(pkt: &[u8]) -> Result<(PacketHeader, RetryPacket)> {
    let (hdr, ext_bytes, _) = PacketHeader::split_packet(pkt)?;
    if hdr.pkt_type != PacketType::Retry {
        return Err(AdtpError::Wire("expected Retry packet".into()));
    }
    let tlvs = decode_extensions(ext_bytes)?;
    let server_timestamp_ms = find_ext(&tlvs, EXT_TS_MS)
        .and_then(|b| b.try_into().ok().map(u64::from_be_bytes))
        .ok_or_else(|| AdtpError::Wire("missing EXT_TS_MS in Retry".into()))?;
    let retry_token = find_ext(&tlvs, EXT_RETRY_TOKEN)
        .ok_or_else(|| AdtpError::Wire("missing EXT_RETRY_TOKEN in Retry".into()))?
        .to_vec();
    Ok((
        hdr,
        RetryPacket {
            server_timestamp_ms,
            retry_token,
        },
    ))
}

// ---------------------------------------------------------------------------
// Steady-State Short Packet Seal / Open (10B header, ext = 0, 0B ext overhead)
// ---------------------------------------------------------------------------

/// Seal a steady-state 1-RTT `Short` packet (`ext == 0`, strictly 10-byte header) directly
/// into a caller-owned reusable buffer `out`, avoiding per-packet heap allocations and
/// intermediate ciphertext copies.
///
/// - When `keys.suite == CipherSuite::None`: `10B Header || plaintext` (0B tag, 0B HP).
/// - When `keys.suite != CipherSuite::None`: `10B HP-masked Header || AEAD(plaintext) || 16B Tag`.
pub fn seal_short_packet_into(
    keys: &DirectionKeys,
    cid: u32,
    full_pn: u64,
    flags: u8,
    plaintext: &[u8],
    out: &mut Vec<u8>,
) -> Result<()> {
    seal_data_packet_into(PacketType::Short, keys, cid, full_pn, flags, plaintext, out)
}

/// Seal a packet of type `Short` or `EarlyData`. They only differ in their type and key.
pub fn seal_data_packet_into(
    pkt_type: PacketType,
    keys: &DirectionKeys,
    cid: u32,
    full_pn: u64,
    flags: u8,
    plaintext: &[u8],
    out: &mut Vec<u8>,
) -> Result<()> {
    let mut f = flags & 0x3F;
    if !keys.suite.is_none() {
        f |= FLAG_ENCRYPTED;
    }
    let hdr = PacketHeader {
        ver: ADTP_SHORT_VER,
        pkt_type,
        ext: false,
        flags: f,
        cid,
        pn: full_pn as u32,
    };
    let mut hdr_bytes = hdr.encode();

    out.clear();
    let total_cap = BASE_HDR_LEN + plaintext.len() + keys.suite.tag_len();
    if out.capacity() < total_cap {
        out.reserve(total_cap - out.capacity());
    }
    out.extend_from_slice(&hdr_bytes);
    out.extend_from_slice(plaintext);

    if keys.suite.is_none() {
        return Ok(());
    }

    let tag = keys.seal_in_place_slice(full_pn, &hdr_bytes, &mut out[BASE_HDR_LEN..])?;
    out.extend_from_slice(&tag);
    keys.apply_header_hp(&mut hdr_bytes, &tag);
    out[..BASE_HDR_LEN].copy_from_slice(&hdr_bytes);
    Ok(())
}

/// Seal a steady-state 1-RTT `Short` packet (`ext == 0`, strictly 10-byte header).
///
/// - When `keys.suite == CipherSuite::None`: `10B Header || plaintext` (0B tag, 0B HP).
/// - When `keys.suite != CipherSuite::None`: `10B HP-masked Header || AEAD(plaintext) || 16B Tag`.
pub fn seal_short_packet(
    keys: &DirectionKeys,
    cid: u32,
    full_pn: u64,
    flags: u8,
    plaintext: &[u8],
) -> Result<Vec<u8>> {
    let mut out = Vec::with_capacity(BASE_HDR_LEN + plaintext.len() + keys.suite.tag_len());
    seal_short_packet_into(keys, cid, full_pn, flags, plaintext, &mut out)?;
    Ok(out)
}

/// Open a steady-state 1-RTT `Short` packet, reusing `scratch` when decrypting.
/// Validates 2-bit `chk2` at ingress before any decryption.
///
/// - When `keys.suite == CipherSuite::None`: returns a zero-copy slice `&pkt[BASE_HDR_LEN..]`.
/// - When `keys.suite != CipherSuite::None`: decrypts in-place inside `scratch` and returns `&scratch[..]`.
pub fn open_short_packet_into<'a>(
    keys: &DirectionKeys,
    largest_pn: u64,
    pkt: &'a [u8],
    scratch: &'a mut Vec<u8>,
) -> Result<(PacketHeader, u64, &'a [u8])> {
    if pkt.len() < BASE_HDR_LEN {
        return Err(AdtpError::Wire("short packet truncated".into()));
    }
    let mut hdr_bytes = [0u8; BASE_HDR_LEN];
    hdr_bytes.copy_from_slice(&pkt[..BASE_HDR_LEN]);

    // Validate chk2 + version + pkt_type BEFORE decryption (HP only masks bytes 6..10).
    let pre_hdr = PacketHeader::decode(&hdr_bytes)?;
    if pre_hdr.ver != ADTP_SHORT_VER {
        return Err(AdtpError::Wire(format!(
            "unexpected short header version {}",
            pre_hdr.ver
        )));
    }
    if pre_hdr.pkt_type != PacketType::Short {
        return Err(AdtpError::Wire("expected Short packet".into()));
    }
    if pre_hdr.ext {
        return Err(AdtpError::Wire(
            "unexpected extension area on Short packet".into(),
        ));
    }

    if keys.suite.is_none() {
        let full_pn = decode_pn_u32(largest_pn, pre_hdr.pn);
        return Ok((pre_hdr, full_pn, &pkt[BASE_HDR_LEN..]));
    }

    if pkt.len() < BASE_HDR_LEN + AEAD_TAG_LEN {
        return Err(AdtpError::Wire(
            "encrypted short packet missing 16B tag".into(),
        ));
    }
    let tag_start = pkt.len() - AEAD_TAG_LEN;
    let mut tag = [0u8; AEAD_TAG_LEN];
    tag.copy_from_slice(&pkt[tag_start..]);
    keys.apply_header_hp(&mut hdr_bytes, &tag);
    let hdr = PacketHeader::decode(&hdr_bytes)?;
    let full_pn = decode_pn_u32(largest_pn, hdr.pn);

    scratch.clear();
    scratch.extend_from_slice(&pkt[BASE_HDR_LEN..tag_start]);
    keys.open_in_place_slice(full_pn, &hdr_bytes, scratch.as_mut_slice(), &tag)?;
    Ok((hdr, full_pn, scratch.as_slice()))
}

/// Open a steady-state 1-RTT `Short` packet into an owned `Bytes` payload without copying on
/// `CipherSuite::None` (slices directly from `pkt`) and with a single exact-sized buffer on AEAD.
/// `full_pn` expands the packet number of the header.
pub fn open_short_packet_bytes(
    keys: &DirectionKeys,
    full_pn: impl FnOnce(u32) -> u64,
    pkt: &Bytes,
) -> Result<(PacketHeader, u64, Bytes)> {
    open_data_packet_bytes(PacketType::Short, keys, full_pn, pkt)
}

/// Open a packet of type `Short` or `EarlyData`.
pub fn open_data_packet_bytes(
    pkt_type: PacketType,
    keys: &DirectionKeys,
    full_pn: impl FnOnce(u32) -> u64,
    pkt: &Bytes,
) -> Result<(PacketHeader, u64, Bytes)> {
    if pkt.len() < BASE_HDR_LEN {
        return Err(AdtpError::Wire("short packet truncated".into()));
    }
    let mut hdr_bytes = [0u8; BASE_HDR_LEN];
    hdr_bytes.copy_from_slice(&pkt[..BASE_HDR_LEN]);

    let pre_hdr = PacketHeader::decode(&hdr_bytes)?;
    if pre_hdr.ver != ADTP_SHORT_VER {
        return Err(AdtpError::Wire(format!(
            "unexpected short header version {}",
            pre_hdr.ver
        )));
    }
    if pre_hdr.pkt_type != pkt_type {
        return Err(AdtpError::Wire("unexpected packet type".into()));
    }
    if pre_hdr.ext {
        return Err(AdtpError::Wire(
            "unexpected extension area on Short packet".into(),
        ));
    }

    if keys.suite.is_none() {
        let full_pn = full_pn(pre_hdr.pn);
        return Ok((pre_hdr, full_pn, pkt.slice(BASE_HDR_LEN..)));
    }

    if pkt.len() < BASE_HDR_LEN + AEAD_TAG_LEN {
        return Err(AdtpError::Wire(
            "encrypted short packet missing 16B tag".into(),
        ));
    }
    let tag_start = pkt.len() - AEAD_TAG_LEN;
    let mut tag = [0u8; AEAD_TAG_LEN];
    tag.copy_from_slice(&pkt[tag_start..]);
    keys.apply_header_hp(&mut hdr_bytes, &tag);
    let hdr = PacketHeader::decode(&hdr_bytes)?;
    let full_pn = full_pn(hdr.pn);

    let mut plain = pkt[BASE_HDR_LEN..tag_start].to_vec();
    keys.open_in_place_slice(full_pn, &hdr_bytes, plain.as_mut_slice(), &tag)?;
    Ok((hdr, full_pn, Bytes::from(plain)))
}

/// Open a steady-state 1-RTT `Short` packet.
/// Validates 2-bit `chk2` at ingress before any decryption.
pub fn open_short_packet(
    keys: &DirectionKeys,
    largest_pn: u64,
    pkt: &[u8],
) -> Result<(PacketHeader, u64, Vec<u8>)> {
    let mut scratch = Vec::new();
    let (hdr, full_pn, plain) = open_short_packet_into(keys, largest_pn, pkt, &mut scratch)?;
    let body = if keys.suite.is_none() {
        plain.to_vec()
    } else {
        scratch
    };
    Ok((hdr, full_pn, body))
}

// ---------------------------------------------------------------------------
// Slim Frame Set
// ---------------------------------------------------------------------------

/// Slim ADTP v1 Frame Enum:
/// - 9 common base frames (`0x00..=0x08`)
/// - 1 Retransmit-only frame (`0x09`: `RetxAck`)
/// - 3 FEC-only frames (`0x0A`: `FecAck`, `0x0B`: `FecRepair`, `0x0C`: `DialUpdate`)
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Frame {
    // --- 9 Common Base Frames ---
    Padding,
    Ping,
    Stream {
        stream_id: u64,
        offset: u64,
        fin: bool,
        data: Bytes,
    },
    StreamReset {
        stream_id: u64,
        error_code: u64,
        final_size: u64,
    },
    Datagram {
        data: Bytes,
    },
    WindowUpdate {
        stream_id: u64,
        max_offset: u64,
    },
    PathChallenge {
        data: [u8; 8],
    },
    PathResponse {
        data: [u8; 8],
    },
    Close {
        error_code: u64,
        reason: String,
    },
    /// The sender no longer reads `stream_id`; the receiver must abort its send direction
    /// and answer with `StreamReset` carrying the final size (`0x0D`).
    StopSending {
        stream_id: u64,
        error_code: u64,
    },

    // --- Retransmit Mode Exclusive (`cid & 1 == 1`) ---
    RetxAck {
        largest_acked: u64,
        ack_delay_us: u64,
        recv_ranges: Vec<(u64, u64)>,
    },

    // --- FEC Mode Exclusive (`cid & 1 == 0`) ---
    /// Unified 3-in-1 ACK + FEC recovery ranges + receiver delay/jitter telemetry.
    FecAck {
        largest_acked: u64,
        ack_delay_us: u64,
        recv_ranges: Vec<(u64, u64)>,
        fec_ranges: Vec<(u64, u64)>,
        d_avg_us: u32,
        d_p95_us: u32,
        rank_deficit: u16,
        stripes: StripeReport,
    },
    /// Stream frames, as packet `index` of a stripe.
    Stripe {
        stripe: u64,
        index: u8,
        length_before: u8,
        data: Bytes,
    },
    StripeRepair(StripeRepair),
    /// Stripes before this one will not be finished.
    StripeSkip {
        before: u64,
    },
    /// Combination of the protected packets `first_sn .. first_sn + len`.
    FecRepair(FecRepair),
    /// Marks a protected packet and carries its number, counted per direction from 0.
    FecSource {
        sn: u64,
    },
    /// Receiver asks for `needed` fresh repair combinations over `first_sn .. first_sn + len` (`0x0E`).
    FecFeedback {
        first_sn: u64,
        len: u8,
        needed: u8,
    },
    /// Lightweight runtime dial update (`dial ∈ [-100, 100]`).
    DialUpdate {
        seq: u32,
        dial: i8,
    },
}

impl Frame {
    #[inline]
    pub fn is_ack_eliciting(&self) -> bool {
        !matches!(
            self,
            Frame::Padding
                | Frame::RetxAck { .. }
                | Frame::FecAck { .. }
                | Frame::FecFeedback { .. }
        )
    }

    #[inline]
    pub fn is_fec_only(&self) -> bool {
        matches!(
            self,
            Frame::FecAck { .. }
                | Frame::Stripe { .. }
                | Frame::StripeRepair(_)
                | Frame::StripeSkip { .. }
                | Frame::FecRepair(_)
                | Frame::FecFeedback { .. }
                | Frame::DialUpdate { .. }
        )
    }

    #[inline]
    pub fn is_retx_only(&self) -> bool {
        matches!(self, Frame::RetxAck { .. })
    }

    pub fn encode(&self, out: &mut Vec<u8>) {
        match self {
            Frame::Padding => out.push(0x00),
            Frame::Ping => out.push(0x01),
            Frame::Stream {
                stream_id,
                offset,
                fin,
                data,
            } => {
                out.push(0x02);
                out.push(u8::from(*fin));
                encode_varint(*stream_id, out);
                encode_varint(*offset, out);
                encode_varint(data.len() as u64, out);
                out.extend_from_slice(data);
            }
            Frame::StreamReset {
                stream_id,
                error_code,
                final_size,
            } => {
                out.push(0x03);
                encode_varint(*stream_id, out);
                encode_varint(*error_code, out);
                encode_varint(*final_size, out);
            }
            Frame::Datagram { data } => {
                out.push(0x04);
                encode_varint(data.len() as u64, out);
                out.extend_from_slice(data);
            }
            Frame::WindowUpdate {
                stream_id,
                max_offset,
            } => {
                out.push(0x05);
                encode_varint(*stream_id, out);
                encode_varint(*max_offset, out);
            }
            Frame::PathChallenge { data } => {
                out.push(0x06);
                out.extend_from_slice(data);
            }
            Frame::PathResponse { data } => {
                out.push(0x07);
                out.extend_from_slice(data);
            }
            Frame::Close { error_code, reason } => {
                out.push(0x08);
                encode_varint(*error_code, out);
                let b = reason.as_bytes();
                encode_varint(b.len() as u64, out);
                out.extend_from_slice(b);
            }
            Frame::RetxAck {
                largest_acked,
                ack_delay_us,
                recv_ranges,
            } => {
                out.push(0x09);
                encode_varint(*largest_acked, out);
                encode_varint(*ack_delay_us, out);
                encode_varint(recv_ranges.len() as u64, out);
                for &(start, len) in recv_ranges {
                    encode_varint(start, out);
                    encode_varint(len, out);
                }
            }
            Frame::FecAck {
                largest_acked,
                ack_delay_us,
                recv_ranges,
                fec_ranges,
                d_avg_us,
                d_p95_us,
                rank_deficit,
                stripes,
            } => {
                out.push(0x0A);
                encode_varint(*largest_acked, out);
                encode_varint(*ack_delay_us, out);
                encode_varint(recv_ranges.len() as u64, out);
                for &(start, len) in recv_ranges {
                    encode_varint(start, out);
                    encode_varint(len, out);
                }
                encode_varint(fec_ranges.len() as u64, out);
                for &(start, len) in fec_ranges {
                    encode_varint(start, out);
                    encode_varint(len, out);
                }
                out.extend_from_slice(&d_avg_us.to_be_bytes());
                out.extend_from_slice(&d_p95_us.to_be_bytes());
                out.extend_from_slice(&rank_deficit.to_be_bytes());
                // Stripes as distances from the first incomplete one, which are short.
                let first = stripes.complete_before;
                encode_varint(first, out);
                encode_varint(stripes.held.len() as u64, out);
                for &(stripe, held) in &stripes.held {
                    encode_varint(stripe - first, out);
                    out.push(held);
                }
                encode_varint(stripes.complete.len() as u64, out);
                for &stripe in &stripes.complete {
                    encode_varint(stripe - first, out);
                }
            }
            Frame::Stripe {
                stripe,
                index,
                length_before,
                data,
            } => {
                out.push(0x12);
                encode_varint(*stripe, out);
                out.extend_from_slice(&[*index, *length_before]);
                encode_varint(data.len() as u64, out);
                out.extend_from_slice(data);
            }
            Frame::StripeRepair(repair) => {
                out.push(0x13);
                encode_varint(repair.stripe, out);
                out.extend_from_slice(&[repair.len, repair.length_before]);
                out.extend_from_slice(&repair.seed.to_be_bytes());
                encode_varint(repair.payload.len() as u64, out);
                out.extend_from_slice(&repair.payload);
            }
            Frame::StripeSkip { before } => {
                out.push(0x14);
                encode_varint(*before, out);
            }
            Frame::FecRepair(repair) => {
                out.push(0x0B);
                encode_varint(repair.first_sn, out);
                out.push(repair.len);
                out.extend_from_slice(&repair.seed.to_be_bytes());
                encode_varint(repair.payload.len() as u64, out);
                out.extend_from_slice(&repair.payload);
            }
            Frame::FecSource { sn } => {
                out.push(0x11);
                encode_varint(*sn, out);
            }
            Frame::FecFeedback {
                first_sn,
                len,
                needed,
            } => {
                out.push(0x0E);
                encode_varint(*first_sn, out);
                out.push(*len);
                out.push(*needed);
            }
            Frame::DialUpdate { seq, dial } => {
                out.push(0x0C);
                out.extend_from_slice(&seq.to_be_bytes());
                out.push(*dial as u8);
            }
            Frame::StopSending {
                stream_id,
                error_code,
            } => {
                out.push(0x0D);
                encode_varint(*stream_id, out);
                encode_varint(*error_code, out);
            }
        }
    }

    pub fn decode_one(buf: &[u8], pos: &mut usize) -> Result<Self> {
        let ty = read_u8(buf, pos)?;
        match ty {
            0x00 => Ok(Frame::Padding),
            0x01 => Ok(Frame::Ping),
            0x02 => {
                let fin = read_u8(buf, pos)? != 0;
                let stream_id = read_varint_at(buf, pos)?;
                let offset = read_varint_at(buf, pos)?;
                let len = read_len_varint_at(buf, pos)?;
                let data = Bytes::copy_from_slice(read_bytes(buf, pos, len)?);
                Ok(Frame::Stream {
                    stream_id,
                    offset,
                    fin,
                    data,
                })
            }
            0x03 => {
                let stream_id = read_varint_at(buf, pos)?;
                let error_code = read_varint_at(buf, pos)?;
                let final_size = read_varint_at(buf, pos)?;
                Ok(Frame::StreamReset {
                    stream_id,
                    error_code,
                    final_size,
                })
            }
            0x04 => {
                let len = read_len_varint_at(buf, pos)?;
                let data = Bytes::copy_from_slice(read_bytes(buf, pos, len)?);
                Ok(Frame::Datagram { data })
            }
            0x05 => {
                let stream_id = read_varint_at(buf, pos)?;
                let max_offset = read_varint_at(buf, pos)?;
                Ok(Frame::WindowUpdate {
                    stream_id,
                    max_offset,
                })
            }
            0x06 => {
                let slice = read_bytes(buf, pos, 8)?;
                let mut data = [0u8; 8];
                data.copy_from_slice(slice);
                Ok(Frame::PathChallenge { data })
            }
            0x07 => {
                let slice = read_bytes(buf, pos, 8)?;
                let mut data = [0u8; 8];
                data.copy_from_slice(slice);
                Ok(Frame::PathResponse { data })
            }
            0x08 => {
                let error_code = read_varint_at(buf, pos)?;
                let len = read_len_varint_at(buf, pos)?;
                let raw = read_bytes(buf, pos, len)?;
                let reason = String::from_utf8_lossy(raw).into_owned();
                Ok(Frame::Close { error_code, reason })
            }
            0x09 => {
                let largest_acked = read_varint_at(buf, pos)?;
                let ack_delay_us = read_varint_at(buf, pos)?;
                let n = read_len_varint_at(buf, pos)?;
                if n > 256 {
                    return Err(AdtpError::Wire("too many recv_ranges in RetxAck".into()));
                }
                let mut recv_ranges = Vec::with_capacity(n);
                for _ in 0..n {
                    let s = read_varint_at(buf, pos)?;
                    let l = read_varint_at(buf, pos)?;
                    recv_ranges.push((s, l));
                }
                Ok(Frame::RetxAck {
                    largest_acked,
                    ack_delay_us,
                    recv_ranges,
                })
            }
            0x0A => {
                let largest_acked = read_varint_at(buf, pos)?;
                let ack_delay_us = read_varint_at(buf, pos)?;
                let n_r = read_len_varint_at(buf, pos)?;
                if n_r > 256 {
                    return Err(AdtpError::Wire("too many recv_ranges in FecAck".into()));
                }
                let mut recv_ranges = Vec::with_capacity(n_r);
                for _ in 0..n_r {
                    let s = read_varint_at(buf, pos)?;
                    let l = read_varint_at(buf, pos)?;
                    recv_ranges.push((s, l));
                }
                let n_f = read_len_varint_at(buf, pos)?;
                if n_f > 256 {
                    return Err(AdtpError::Wire("too many fec_ranges in FecAck".into()));
                }
                let mut fec_ranges = Vec::with_capacity(n_f);
                for _ in 0..n_f {
                    let s = read_varint_at(buf, pos)?;
                    let l = read_varint_at(buf, pos)?;
                    fec_ranges.push((s, l));
                }
                let d_avg_us = read_u32(buf, pos)?;
                let d_p95_us = read_u32(buf, pos)?;
                let rank_deficit = read_u16(buf, pos)?;
                let mut stripes = StripeReport {
                    complete_before: read_varint_at(buf, pos)?,
                    ..StripeReport::default()
                };
                let first = stripes.complete_before;
                let stripe = |ahead: u64| {
                    let at = first.checked_add(ahead);
                    at.ok_or_else(|| AdtpError::Wire("invalid stripe in FecAck".into()))
                };
                let n_h = read_len_varint_at(buf, pos)?;
                if n_h > 256 {
                    return Err(AdtpError::Wire("too many stripes in FecAck".into()));
                }
                for _ in 0..n_h {
                    let at = stripe(read_varint_at(buf, pos)?)?;
                    stripes.held.push((at, read_u8(buf, pos)?));
                }
                let n_c = read_len_varint_at(buf, pos)?;
                if n_c > 256 {
                    return Err(AdtpError::Wire("too many stripes in FecAck".into()));
                }
                for _ in 0..n_c {
                    let at = stripe(read_varint_at(buf, pos)?)?;
                    stripes.complete.push(at);
                }
                Ok(Frame::FecAck {
                    largest_acked,
                    ack_delay_us,
                    recv_ranges,
                    fec_ranges,
                    d_avg_us,
                    d_p95_us,
                    rank_deficit,
                    stripes,
                })
            }
            0x0B => {
                let first_sn = read_varint_at(buf, pos)?;
                let len = read_u8(buf, pos)?;
                let seed = read_u16(buf, pos)?;
                if len == 0 || usize::from(len) > MAX_FEC_WINDOW {
                    return Err(AdtpError::Wire("invalid window in FecRepair".into()));
                }
                let size = read_len_varint_at(buf, pos)?;
                let payload = Bytes::copy_from_slice(read_bytes(buf, pos, size)?);
                Ok(Frame::FecRepair(FecRepair {
                    first_sn,
                    len,
                    seed,
                    payload,
                }))
            }
            0x12 => {
                let stripe = read_varint_at(buf, pos)?;
                let index = read_u8(buf, pos)?;
                let length_before = read_u8(buf, pos)?;
                let size = read_len_varint_at(buf, pos)?;
                let data = Bytes::copy_from_slice(read_bytes(buf, pos, size)?);
                Ok(Frame::Stripe {
                    stripe,
                    index,
                    length_before,
                    data,
                })
            }
            0x13 => {
                let stripe = read_varint_at(buf, pos)?;
                let len = read_u8(buf, pos)?;
                let length_before = read_u8(buf, pos)?;
                let seed = read_u16(buf, pos)?;
                let size = read_len_varint_at(buf, pos)?;
                if len == 0 || size < 2 {
                    return Err(AdtpError::Wire("invalid StripeRepair".into()));
                }
                let payload = Bytes::copy_from_slice(read_bytes(buf, pos, size)?);
                Ok(Frame::StripeRepair(StripeRepair {
                    stripe,
                    len,
                    length_before,
                    seed,
                    payload,
                }))
            }
            0x14 => Ok(Frame::StripeSkip {
                before: read_varint_at(buf, pos)?,
            }),
            0x11 => Ok(Frame::FecSource {
                sn: read_varint_at(buf, pos)?,
            }),
            0x0E => {
                let first_sn = read_varint_at(buf, pos)?;
                let len = read_u8(buf, pos)?;
                let needed = read_u8(buf, pos)?;
                if len == 0 || usize::from(len) > MAX_FEC_WINDOW || needed == 0 || needed > len {
                    return Err(AdtpError::Wire("invalid FecFeedback".into()));
                }
                Ok(Frame::FecFeedback {
                    first_sn,
                    len,
                    needed,
                })
            }
            0x0C => {
                let seq = read_u32(buf, pos)?;
                let dial = read_u8(buf, pos)? as i8;
                Ok(Frame::DialUpdate { seq, dial })
            }
            0x0D => {
                let stream_id = read_varint_at(buf, pos)?;
                let error_code = read_varint_at(buf, pos)?;
                Ok(Frame::StopSending {
                    stream_id,
                    error_code,
                })
            }
            other => Err(AdtpError::Wire(format!("unknown frame type 0x{other:02x}"))),
        }
    }
}

pub fn decode_frames(buf: &[u8]) -> Result<Vec<Frame>> {
    let mut frames = Vec::new();
    let mut pos = 0usize;
    while pos < buf.len() {
        if buf[pos] == 0x00 {
            // Skip runs of trailing/interleaved PADDING bytes in O(1) per byte without allocating.
            while pos < buf.len() && buf[pos] == 0x00 {
                pos += 1;
            }
            continue;
        }
        frames.push(Frame::decode_one(buf, &mut pos)?);
    }
    Ok(frames)
}

/// Zero-copy `Bytes`-backed frame decoder: slices `Frame::Stream` and `Frame::Datagram` payloads
/// directly out of `buf` instead of allocating/copying per frame.
pub fn decode_frames_bytes(buf: &Bytes) -> Result<Vec<Frame>> {
    let mut frames = Vec::with_capacity(2);
    let mut pos = 0usize;
    let slice = buf.as_ref();
    while pos < slice.len() {
        let ty = slice[pos];
        if ty == 0x00 {
            while pos < slice.len() && slice[pos] == 0x00 {
                pos += 1;
            }
            continue;
        } else if ty == 0x02 {
            pos += 1;
            let fin = read_u8(slice, &mut pos)? != 0;
            let stream_id = read_varint_at(slice, &mut pos)?;
            let offset = read_varint_at(slice, &mut pos)?;
            let len = read_len_varint_at(slice, &mut pos)?;
            let _ = read_bytes(slice, &mut pos, len)?;
            let data = buf.slice(pos - len..pos);
            frames.push(Frame::Stream {
                stream_id,
                offset,
                fin,
                data,
            });
        } else if ty == 0x04 {
            pos += 1;
            let len = read_len_varint_at(slice, &mut pos)?;
            let _ = read_bytes(slice, &mut pos, len)?;
            let data = buf.slice(pos - len..pos);
            frames.push(Frame::Datagram { data });
        } else {
            frames.push(Frame::decode_one(slice, &mut pos)?);
        }
    }
    Ok(frames)
}

/// Build a DPLPMTUD probe payload (`PING` + `PADDING` bytes) reaching `target_payload_len`.
pub fn encode_pmtud_ping_padding(target_payload_len: usize) -> Vec<u8> {
    let len = target_payload_len.max(1);
    let mut buf = vec![0x00u8; len];
    buf[0] = 0x01; // Frame::Ping
    buf
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::{
        ADTP_VERSION, EarlyKeys, derive_handshake_mac_keys, generate_x25519_keypair,
    };

    #[test]
    fn unified_10b_header_chk2_and_mode_bit() {
        let h_fec = PacketHeader {
            ver: ADTP_SHORT_VER,
            pkt_type: PacketType::Short,
            ext: false,
            flags: FLAG_SPIN | FLAG_ACK_ELICITING,
            cid: AdtpMode::Fec.apply_to_cid(0x1234_5679),
            pn: 42,
        };
        assert_eq!(h_fec.mode(), AdtpMode::Fec);
        assert_eq!(h_fec.cid & 1, 0);
        let raw = h_fec.encode();
        assert_eq!(raw.len(), 10);
        assert_eq!(PacketHeader::decode(&raw).unwrap(), h_fec);

        // Flip any bit in Byte 0 or upper 6 bits of Byte 1 -> chk2 must fail
        let mut bad0 = raw;
        bad0[0] ^= 0x01;
        assert!(PacketHeader::decode(&bad0).is_err());

        let mut bad1 = raw;
        bad1[1] ^= 0x04;
        assert!(PacketHeader::decode(&bad1).is_err());

        // All-zero packet must fail chk2
        assert!(PacketHeader::decode(&[0u8; 10]).is_err());

        let h_retx = PacketHeader {
            cid: AdtpMode::Retransmit.apply_to_cid(0x1234_5678),
            ..h_fec
        };
        assert_eq!(h_retx.mode(), AdtpMode::Retransmit);
        assert_eq!(h_retx.cid & 1, 1);
        assert_eq!(PacketHeader::decode(&h_retx.encode()).unwrap(), h_retx);
    }

    #[test]
    fn extension_area_tlv_roundtrip() {
        let tlvs = vec![
            ExtTlv::new(EXT_PSK_ID, 0xAABB_CCDDu32.to_be_bytes().to_vec()),
            ExtTlv::new(EXT_MODE, vec![AdtpMode::Retransmit.as_u8()]),
            ExtTlv::new(EXT_NONCE, vec![7u8; 16]),
        ];
        let mut buf = Vec::new();
        encode_extensions(&tlvs, &mut buf).unwrap();
        let ext_len = u16::from_be_bytes([buf[0], buf[1]]) as usize;
        assert_eq!(ext_len + 2, buf.len());
        let decoded = decode_extensions(&buf[2..]).unwrap();
        assert_eq!(decoded, tlvs);
    }

    #[test]
    fn short_packet_10b_zero_overhead_and_aead_roundtrip() {
        let payload = b"hello unified 10b header";
        let none_keys = DirectionKeys::none();
        let pkt = seal_short_packet(&none_keys, 0x1000, 99, FLAG_ACK_ELICITING, payload).unwrap();
        assert_eq!(pkt.len(), 10 + payload.len());
        let (hdr, pn, plain) = open_short_packet(&none_keys, 90, &pkt).unwrap();
        assert_eq!(hdr.cid, 0x1000);
        assert_eq!(pn, 99);
        assert_eq!(plain, payload);

        let aead_keys =
            DirectionKeys::from_secret(CipherSuite::ChaCha20Poly1305, &[0x55; 32], "c2s");
        let epkt = seal_short_packet(&aead_keys, 0x1001, 123, FLAG_SPIN, payload).unwrap();
        assert_eq!(epkt.len(), 10 + payload.len() + AEAD_TAG_LEN);
        let (ehdr, epn, eplain) = open_short_packet(&aead_keys, 100, &epkt).unwrap();
        assert_eq!(ehdr.mode(), AdtpMode::Retransmit);
        assert_eq!(epn, 123);
        assert_eq!(eplain, payload);
    }

    #[test]
    fn handshake_client_and_server_hello_roundtrip() {
        let psk = [0x33u8; 32];
        let nonce = [0x11u8; 16];
        let (_, c_pk) = generate_x25519_keypair();
        let (_, s_pk) = generate_x25519_keypair();
        let (c2s_mac, s2c_mac) = derive_handshake_mac_keys(&psk, &nonce, ADTP_VERSION);

        let ch = ClientHello {
            psk_id: 0x1122_3344,
            client_nonce: nonce,
            timestamp_ms: 1_700_000_000_000,
            client_ephemeral_pk: c_pk,
            client_version: ADTP_VERSION,
            supported_versions: vec![ADTP_VERSION],
            mode: AdtpMode::Fec,
            capabilities: Capabilities::default(),
            retry_token: Vec::new(),
            check_only: true,
            early_frames: vec![Frame::Ping],
        };
        // cipher=none + PSK MAC
        let pkt = seal_client_hello(0x2000, &ch, None, Some(&c2s_mac)).unwrap();
        let (hdr, decoded_ch) = open_client_hello(&pkt, None, Some(&c2s_mac)).unwrap();
        assert_eq!(hdr.mode(), AdtpMode::Fec);
        assert_eq!(decoded_ch, ch);
        assert!(open_client_hello(&pkt, None, Some(&s2c_mac)).is_err());

        // AEAD encrypted ClientHello
        let early = EarlyKeys::derive(&psk, &nonce, ADTP_VERSION);
        let epkt = seal_client_hello(0x2000, &ch, Some(&early.c2s_early), None).unwrap();
        let (_, decoded_ech) = open_client_hello(&epkt, Some(&early.c2s_early), None).unwrap();
        assert_eq!(decoded_ech, ch);

        let sh = ServerHello {
            psk_id: 0x1122_3344,
            server_ephemeral_pk: s_pk,
            selected_version: ADTP_VERSION,
            selected_cipher: CipherSuite::None,
            selected_mode: AdtpMode::Retransmit,
            selected_dial: -50,
            zero_rtt_accepted: true,
            capabilities: Capabilities::default(),
            initial_frames: vec![Frame::Ping],
        };
        let spkt = seal_server_hello(0x2000, &sh, None, Some(&s2c_mac)).unwrap();
        let (shdr, decoded_sh) = open_server_hello(&spkt, None, Some(&s2c_mac)).unwrap();
        assert_eq!(shdr.mode(), AdtpMode::Retransmit);
        assert_eq!(decoded_sh, sh);
    }

    #[test]
    fn all_slim_frames_roundtrip() {
        let frames = vec![
            Frame::Ping,
            Frame::Stream {
                stream_id: 4,
                offset: 128,
                fin: true,
                data: Bytes::from_static(b"abc"),
            },
            Frame::StreamReset {
                stream_id: 4,
                error_code: 1,
                final_size: 131,
            },
            Frame::Datagram {
                data: Bytes::from_static(b"dg"),
            },
            Frame::WindowUpdate {
                stream_id: 0,
                max_offset: 1_000_000,
            },
            Frame::PathChallenge { data: [1; 8] },
            Frame::PathResponse { data: [2; 8] },
            Frame::Close {
                error_code: 0,
                reason: "bye".into(),
            },
            Frame::RetxAck {
                largest_acked: 100,
                ack_delay_us: 250,
                recv_ranges: vec![(90, 11)],
            },
            Frame::FecAck {
                largest_acked: 200,
                ack_delay_us: 300,
                recv_ranges: vec![(190, 8)],
                fec_ranges: vec![(198, 3)],
                d_avg_us: 22_000,
                d_p95_us: 28_500,
                rank_deficit: 1,
                stripes: StripeReport {
                    complete_before: 7,
                    held: vec![(7, 3), (9, 255)],
                    complete: vec![8],
                },
            },
            Frame::Stripe {
                stripe: 300,
                index: 254,
                length_before: 64,
                data: Bytes::from_static(b"frames"),
            },
            Frame::StripeRepair(StripeRepair {
                stripe: 300,
                len: 255,
                length_before: 64,
                seed: 9,
                payload: vec![7; 20].into(),
            }),
            Frame::StripeSkip { before: 1 << 40 },
            Frame::FecRepair(FecRepair {
                first_sn: 190,
                len: 10,
                seed: 42,
                payload: vec![9; 16].into(),
            }),
            Frame::FecSource { sn: 1 << 20 },
            Frame::FecFeedback {
                first_sn: 42,
                len: 12,
                needed: 3,
            },
            Frame::DialUpdate { seq: 3, dial: -75 },
            Frame::StopSending {
                stream_id: 6,
                error_code: 1,
            },
        ];
        let mut buf = Vec::new();
        for f in &frames {
            f.encode(&mut buf);
        }
        buf.extend_from_slice(&[0x00, 0x00, 0x00]); // trailing Padding
        let decoded = decode_frames(&buf).unwrap();
        assert_eq!(decoded, frames);
    }

    #[test]
    fn malformed_fec_feedback_is_rejected() {
        for (len, needed) in [(0u8, 1u8), (65, 1), (8, 0), (8, 9)] {
            let wire = [0x0E, 10, len, needed];
            assert!(
                Frame::decode_one(&wire, &mut 0).is_err(),
                "len={len} needed={needed}"
            );
        }
    }

    #[test]
    fn oversized_varint_lengths_and_near_max_offsets_do_not_overflow() {
        // 8-byte QUIC/ADTP varint encoding 2^61 (exceeds buffer and 32-bit usize).
        let mut wire = vec![0x02, 0x00, 0x00]; // Frame::Stream { fin: false, stream_id: 0, ... }
        encode_varint((1u64 << 61) + 7, &mut wire); // offset
        encode_varint((1u64 << 61) + 9, &mut wire); // data_len
        assert!(Frame::decode_one(&wire, &mut 0).is_err());
        assert!(decode_frames_bytes(&Bytes::from(wire)).is_err());

        // Near-usize::MAX cursor position must return Err rather than overflowing `pos + len`.
        let mut pos = usize::MAX - 1;
        assert!(read_u16(&[0x12, 0x34], &mut pos).is_err());
        assert!(read_u32(&[0x12, 0x34, 0x56, 0x78], &mut pos).is_err());
    }
}
