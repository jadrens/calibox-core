//! Calibox-only software-fast & ultra-low-CPU ciphers for Shadowsocks (`ss`) and Shadowsocks-2022 (`ss2022`).
//!
//! Designed for CPUs without hardware AES acceleration (AES-NI / ARMv8-Crypto) or AVX2
//! (such as single-vCPU QEMU/KVM guests like single-vCPU cloud VMs, low-power routers, and embedded boards).
//! **Not backward-compatible** with standard Shadowsocks / Shadowsocks-2022 implementations
//! (except `ss` `none`/`plain`); both transit and landing endpoints should run Calibox.
//!
//! Supported unofficial ciphers:
//! - `ss`:
//!   - `none` / `plain` (zero-encryption raw address framing; pair with ADTP PSK / cipher)
//!   - `chacha8-lite` (continuous ChaCha8 keystream + 64-bit SipHash-1-3 frame MAC; 10B/chunk overhead)
//!   - `chacha8-ietf-poly1305` (SIP004 framing with 8-round ChaCha8 + AVX2/64-bit Poly1305)
//!   - `chacha12-ietf-poly1305` (SIP004 framing with 12-round ChaCha12 + AVX2/64-bit Poly1305)
//! - `ss2022` (accepts both 16-byte and 32-byte Base64 PSKs):
//!   - `2022-blake3-none` (full SIP022 ChaCha8-Poly1305 encrypted/anti-replay headers + zero-crypto payload)
//!   - `2022-blake3-chacha8-lite` (full SIP022 headers + continuous ChaCha8 keystream + SipHash-1-3 MAC)
//!   - `2022-blake3-chacha8-poly1305` (SIP022 framing with ChaCha8/XChaCha8 + AVX2/64-bit Poly1305)
//!   - `2022-blake3-chacha12-poly1305` (SIP022 framing with ChaCha12/XChaCha12 + AVX2/64-bit Poly1305)

use std::{
    io,
    pin::Pin,
    sync::Arc,
    task::{Context, Poll, ready},
    time::{SystemTime, UNIX_EPOCH},
};

use calibox_adtp::crypto::{poly1305_donna64_aad, sipround};

use anyhow::{Context as _, Result, anyhow, bail, ensure};
use base64::Engine as _;
use bytes::{BufMut, BytesMut};
use calibox_transport::{AddressFormat, Stream};

use chacha20::{
    ChaCha8, ChaCha12,
    cipher::{KeyIvInit, StreamCipher, StreamCipherSeek, consts::U4, consts::U6},
    hchacha,
};
use hkdf::Hkdf;
use md5::{Digest as _, Md5};
use rand::RngCore;
use sha1::Sha1;
use shadowsocks::{
    context::SharedContext,
    crypto::CipherKind,
    relay::{Address, udprelay::options::UdpSocketControlData as Control},
};
use subtle::ConstantTimeEq;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};

use crate::{SaltFilter, to_address};

const SALT_LEN: usize = 32;
const KEY_LEN: usize = 32;
const NONCE_LEN: usize = 12;
const XNONCE_LEN: usize = 24;
const TAG_LEN: usize = 16;
const LITE_TAG_LEN: usize = 8;
const SS_MAX_CHUNK: usize = 0x3FFF; // 16383
const LITE_MAX_CHUNK: usize = 0x3FFF; // 16383 (bounds pre-MAC buffer to 16 KiB)
const SS2022_MAX_CHUNK: usize = 0xFFFF; // 65535
const SS2022_MAX_TIME_DIFF: u64 = 30;
const SS2022_SUBKEY_CONTEXT: &str = "shadowsocks 2022 session subkey";
const SS2022_16B_EXPAND_CONTEXT: &str = "calibox ss2022 16b psk expand";
const SS2022_HEADER_TYPE_CLIENT: u8 = 0;
const SS2022_HEADER_TYPE_SERVER: u8 = 1;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum CustomCipherKind {
    SsNone,
    ChaCha8Lite,
    ChaCha8IetfPoly1305,
    ChaCha12IetfPoly1305,
    Aead2022Blake3None,
    Aead2022Blake3ChaCha8Lite,
    Aead2022Blake3ChaCha8Poly1305,
    Aead2022Blake3ChaCha12Poly1305,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Rounds {
    R8,
    R12,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ChunkMode {
    PassThrough,
    PlainFramed,
    LiteStream,
    Aead(Rounds),
}

impl CustomCipherKind {
    pub(crate) fn parse(kind: &str, cipher: &str) -> Option<Self> {
        match (kind, cipher) {
            ("ss", "none" | "plain") => Some(Self::SsNone),
            ("ss", "chacha8-lite") => Some(Self::ChaCha8Lite),
            ("ss", "chacha8-ietf-poly1305") => Some(Self::ChaCha8IetfPoly1305),
            ("ss", "chacha12-ietf-poly1305") => Some(Self::ChaCha12IetfPoly1305),
            ("ss2022", "2022-blake3-none") => Some(Self::Aead2022Blake3None),
            ("ss2022", "2022-blake3-chacha8-lite") => Some(Self::Aead2022Blake3ChaCha8Lite),
            ("ss2022", "2022-blake3-chacha8-poly1305") => Some(Self::Aead2022Blake3ChaCha8Poly1305),
            ("ss2022", "2022-blake3-chacha12-poly1305") => {
                Some(Self::Aead2022Blake3ChaCha12Poly1305)
            }
            _ => None,
        }
    }

    pub(crate) fn is_aead_2022(self) -> bool {
        matches!(
            self,
            Self::Aead2022Blake3None
                | Self::Aead2022Blake3ChaCha8Lite
                | Self::Aead2022Blake3ChaCha8Poly1305
                | Self::Aead2022Blake3ChaCha12Poly1305
        )
    }

    pub(crate) fn is_ss_plain(self) -> bool {
        matches!(self, Self::SsNone)
    }

    pub(crate) fn has_udp_salt(self) -> bool {
        !self.is_aead_2022() && !self.is_ss_plain()
    }

    pub(crate) fn max_chunk(self) -> usize {
        match self.chunk_mode() {
            ChunkMode::PassThrough => SS2022_MAX_CHUNK,
            ChunkMode::PlainFramed => SS2022_MAX_CHUNK,
            ChunkMode::LiteStream => LITE_MAX_CHUNK,
            ChunkMode::Aead(_) => {
                if self.is_aead_2022() {
                    SS2022_MAX_CHUNK
                } else {
                    SS_MAX_CHUNK
                }
            }
        }
    }

    fn chunk_mode(self) -> ChunkMode {
        match self {
            Self::SsNone => ChunkMode::PassThrough,
            Self::Aead2022Blake3None => ChunkMode::PlainFramed,
            Self::ChaCha8Lite | Self::Aead2022Blake3ChaCha8Lite => ChunkMode::LiteStream,
            Self::ChaCha8IetfPoly1305 | Self::Aead2022Blake3ChaCha8Poly1305 => {
                ChunkMode::Aead(Rounds::R8)
            }
            Self::ChaCha12IetfPoly1305 | Self::Aead2022Blake3ChaCha12Poly1305 => {
                ChunkMode::Aead(Rounds::R12)
            }
        }
    }

    fn header_rounds(self) -> Rounds {
        match self {
            Self::ChaCha12IetfPoly1305 | Self::Aead2022Blake3ChaCha12Poly1305 => Rounds::R12,
            _ => Rounds::R8,
        }
    }

    fn replay_cipher_kind(self) -> CipherKind {
        if self.is_aead_2022() {
            CipherKind::AEAD2022_BLAKE3_CHACHA20_POLY1305
        } else {
            CipherKind::CHACHA20_POLY1305
        }
    }

    pub(crate) fn derive_master_key(
        self,
        password: &str,
        allow_identity_keys: bool,
    ) -> Result<[u8; KEY_LEN]> {
        if self.is_ss_plain() {
            return Ok([0u8; KEY_LEN]);
        }
        ensure!(!password.is_empty(), "missing Shadowsocks password");
        if self.is_aead_2022() {
            if !allow_identity_keys {
                ensure!(
                    !password.contains(':'),
                    "SS2022 requires a single base64 key"
                );
            }
            let raw_b64 = password.rsplit(':').next().unwrap_or(password);
            let decoded = base64::engine::general_purpose::STANDARD
                .decode(raw_b64)
                .map_err(|_| anyhow!("invalid Shadowsocks key encoding or length"))?;
            match decoded.len() {
                KEY_LEN => {
                    let mut key = [0u8; KEY_LEN];
                    key.copy_from_slice(&decoded);
                    Ok(key)
                }
                16 => Ok(blake3::derive_key(SS2022_16B_EXPAND_CONTEXT, &decoded)),
                _ => bail!("invalid Shadowsocks key encoding or length"),
            }
        } else {
            Ok(evp_bytes_to_key(password.as_bytes()))
        }
    }
}

fn evp_bytes_to_key(password: &[u8]) -> [u8; KEY_LEN] {
    let mut key = [0u8; KEY_LEN];
    let d1 = Md5::digest(password);
    key[..16].copy_from_slice(&d1);
    let mut hasher = Md5::new();
    hasher.update(d1);
    hasher.update(password);
    let d2 = hasher.finalize();
    key[16..32].copy_from_slice(&d2);
    key
}

fn derive_subkey(
    kind: CustomCipherKind,
    master_key: &[u8; KEY_LEN],
    salt: &[u8; SALT_LEN],
) -> [u8; KEY_LEN] {
    if kind.is_ss_plain() {
        return [0u8; KEY_LEN];
    }
    if kind.is_aead_2022() {
        let mut material = [0u8; KEY_LEN + SALT_LEN];
        material[..KEY_LEN].copy_from_slice(master_key);
        material[KEY_LEN..].copy_from_slice(salt);
        blake3::derive_key(SS2022_SUBKEY_CONTEXT, &material)
    } else {
        let hk = Hkdf::<Sha1>::new(Some(salt), master_key);
        let mut subkey = [0u8; KEY_LEN];
        hk.expand(b"ss-subkey", &mut subkey)
            .expect("32-byte HKDF-SHA1 output is always valid");
        subkey
    }
}

fn increment_nonce(nonce: &mut [u8; NONCE_LEN]) {
    for byte in nonce.iter_mut() {
        let (next, overflow) = byte.overflowing_add(1);
        *byte = next;
        if !overflow {
            break;
        }
    }
}

// ── Fast Poly1305 (AVX2 + 64-bit u128 3-limb fallback) & SipHash-1-3 ───────

#[inline]
fn poly1305_tag(otk: &[u8; 32], ciphertext: &[u8]) -> [u8; TAG_LEN] {
    poly1305_donna64_aad(otk, &[], ciphertext)
}

/// 64-bit SipHash-1-3 frame authenticator over `(seq_u64 || prefix || ciphertext)`.
#[inline]
fn siphash13_chunk(k0: u64, k1: u64, seq: u64, prefix: &[u8], body: &[u8]) -> [u8; LITE_TAG_LEN] {
    let mut v0 = 0x736f_6d65_7073_6575 ^ k0;
    let mut v1 = 0x646f_7261_6e64_6f6d ^ k1;
    let mut v2 = 0x6c79_6765_6e65_7261 ^ k0;
    let mut v3 = 0x7465_6462_7974_6573 ^ k1;

    // Absorb sequence number + prefix/body lengths
    v3 ^= seq;
    sipround(&mut v0, &mut v1, &mut v2, &mut v3);
    v0 ^= seq;

    let mut pending = [0u8; 8];
    let mut pend_len = 0usize;
    let total_len = prefix.len().wrapping_add(body.len());

    for slice in [prefix, body] {
        let mut idx = 0usize;
        if pend_len > 0 {
            let take = (8 - pend_len).min(slice.len());
            pending[pend_len..pend_len + take].copy_from_slice(&slice[..take]);
            pend_len += take;
            idx += take;
            if pend_len == 8 {
                let m = u64::from_le_bytes(pending);
                v3 ^= m;
                sipround(&mut v0, &mut v1, &mut v2, &mut v3);
                v0 ^= m;
                pend_len = 0;
            }
        }
        let rest = &slice[idx..];
        let mut chunks = rest.chunks_exact(8);
        for chunk in &mut chunks {
            let m = u64::from_le_bytes(chunk.try_into().unwrap());
            v3 ^= m;
            sipround(&mut v0, &mut v1, &mut v2, &mut v3);
            v0 ^= m;
        }
        let rem = chunks.remainder();
        if !rem.is_empty() {
            pending[..rem.len()].copy_from_slice(rem);
            pend_len = rem.len();
        }
    }

    let mut b = ((total_len & 0xff) as u64) << 56;
    for (i, &byte) in pending[..pend_len].iter().enumerate() {
        b |= u64::from(byte) << (i * 8);
    }
    v3 ^= b;
    sipround(&mut v0, &mut v1, &mut v2, &mut v3);
    v0 ^= b;

    v2 ^= 0xff;
    sipround(&mut v0, &mut v1, &mut v2, &mut v3);
    sipround(&mut v0, &mut v1, &mut v2, &mut v3);
    sipround(&mut v0, &mut v1, &mut v2, &mut v3);
    (v0 ^ v1 ^ v2 ^ v3).to_le_bytes()
}

/// 128-bit SipHash-1-3-128 UDP packet authenticator.
#[inline]
fn siphash13_128_udp(k0: u64, k1: u64, data: &[u8]) -> [u8; TAG_LEN] {
    let mut v0 = 0x736f_6d65_7073_6575 ^ k0;
    let mut v1 = (0x646f_7261_6e64_6f6d ^ k1) ^ 0xee;
    let mut v2 = 0x6c79_6765_6e65_7261 ^ k0;
    let mut v3 = 0x7465_6462_7974_6573 ^ k1;

    let mut chunks = data.chunks_exact(8);
    for chunk in &mut chunks {
        let m = u64::from_le_bytes(chunk.try_into().unwrap());
        v3 ^= m;
        sipround(&mut v0, &mut v1, &mut v2, &mut v3);
        v0 ^= m;
    }
    let rem = chunks.remainder();
    let mut b = ((data.len() & 0xff) as u64) << 56;
    for (i, &byte) in rem.iter().enumerate() {
        b |= u64::from(byte) << (i * 8);
    }
    v3 ^= b;
    sipround(&mut v0, &mut v1, &mut v2, &mut v3);
    v0 ^= b;

    v2 ^= 0xee;
    sipround(&mut v0, &mut v1, &mut v2, &mut v3);
    sipround(&mut v0, &mut v1, &mut v2, &mut v3);
    sipround(&mut v0, &mut v1, &mut v2, &mut v3);
    let lo = v0 ^ v1 ^ v2 ^ v3;

    v1 ^= 0xdd;
    sipround(&mut v0, &mut v1, &mut v2, &mut v3);
    sipround(&mut v0, &mut v1, &mut v2, &mut v3);
    sipround(&mut v0, &mut v1, &mut v2, &mut v3);
    let hi = v0 ^ v1 ^ v2 ^ v3;

    let mut out = [0u8; TAG_LEN];
    out[0..8].copy_from_slice(&lo.to_le_bytes());
    out[8..16].copy_from_slice(&hi.to_le_bytes());
    out
}

#[inline]
fn blake3_mac16(key: &[u8; KEY_LEN], data: &[u8]) -> [u8; TAG_LEN] {
    let digest = blake3::keyed_hash(key, data);
    let mut out = [0u8; TAG_LEN];
    out.copy_from_slice(&digest.as_bytes()[..TAG_LEN]);
    out
}

struct LiteDirState {
    cipher: ChaCha8,
    k0: u64,
    k1: u64,
    seq: u64,
}

impl LiteDirState {
    fn from_subkey(subkey: &[u8; KEY_LEN]) -> Self {
        let mut h_key = blake3::Hasher::new_keyed(subkey);
        h_key.update(b"calibox-lite-stream-key");
        let stream_key = *h_key.finalize().as_bytes();

        let mut h_iv = blake3::Hasher::new_keyed(subkey);
        h_iv.update(b"calibox-lite-stream-iv");
        let iv_full = h_iv.finalize();
        let mut stream_iv = [0u8; NONCE_LEN];
        stream_iv.copy_from_slice(&iv_full.as_bytes()[..NONCE_LEN]);

        let mut h_mac = blake3::Hasher::new_keyed(subkey);
        h_mac.update(b"calibox-lite-siphash13");
        let mac_full = h_mac.finalize();
        let mac_bytes = mac_full.as_bytes();
        let k0 = u64::from_le_bytes(mac_bytes[0..8].try_into().unwrap());
        let k1 = u64::from_le_bytes(mac_bytes[8..16].try_into().unwrap());

        Self {
            cipher: ChaCha8::new((&stream_key).into(), (&stream_iv).into()),
            k0,
            k1,
            seq: 0,
        }
    }

    fn seal_chunk(&mut self, plain: &[u8], out: &mut Vec<u8>) {
        let mut len_ct = (plain.len() as u16).to_be_bytes();
        self.cipher.apply_keystream(&mut len_ct);
        out.extend_from_slice(&len_ct);
        let body_start = out.len();
        out.extend_from_slice(plain);
        self.cipher.apply_keystream(&mut out[body_start..]);
        let tag = siphash13_chunk(self.k0, self.k1, self.seq, &len_ct, &out[body_start..]);
        self.seq = self.seq.wrapping_add(1);
        out.extend_from_slice(&tag);
    }

    fn seal_2022_first_resp_body(&mut self, plain: &[u8], out: &mut Vec<u8>) {
        let body_start = out.len();
        out.extend_from_slice(plain);
        self.cipher.apply_keystream(&mut out[body_start..]);
        let tag = siphash13_chunk(self.k0, self.k1, self.seq, &[], &out[body_start..]);
        self.seq = self.seq.wrapping_add(1);
        out.extend_from_slice(&tag);
    }
}

fn aead_seal_in_place(
    rounds: Rounds,
    key: &[u8; KEY_LEN],
    nonce: &[u8; NONCE_LEN],
    buf: &mut [u8],
) -> [u8; TAG_LEN] {
    let mut otk = [0u8; 32];
    match rounds {
        Rounds::R8 => {
            let mut cipher = ChaCha8::new(key.into(), nonce.into());
            cipher.apply_keystream(&mut otk);
            cipher.seek(64u32);
            cipher.apply_keystream(buf);
        }
        Rounds::R12 => {
            let mut cipher = ChaCha12::new(key.into(), nonce.into());
            cipher.apply_keystream(&mut otk);
            cipher.seek(64u32);
            cipher.apply_keystream(buf);
        }
    }
    poly1305_tag(&otk, buf)
}

fn aead_open_in_place(
    rounds: Rounds,
    key: &[u8; KEY_LEN],
    nonce: &[u8; NONCE_LEN],
    buf: &mut [u8],
    tag: &[u8; TAG_LEN],
) -> bool {
    let mut otk = [0u8; 32];
    match rounds {
        Rounds::R8 => {
            let mut cipher = ChaCha8::new(key.into(), nonce.into());
            cipher.apply_keystream(&mut otk);
            let expected = poly1305_tag(&otk, buf);
            if expected.ct_eq(tag).unwrap_u8() != 1 {
                return false;
            }
            cipher.seek(64u32);
            cipher.apply_keystream(buf);
        }
        Rounds::R12 => {
            let mut cipher = ChaCha12::new(key.into(), nonce.into());
            cipher.apply_keystream(&mut otk);
            let expected = poly1305_tag(&otk, buf);
            if expected.ct_eq(tag).unwrap_u8() != 1 {
                return false;
            }
            cipher.seek(64u32);
            cipher.apply_keystream(buf);
        }
    }
    true
}

fn xchacha_subkey_and_nonce(
    rounds: Rounds,
    key: &[u8; KEY_LEN],
    nonce24: &[u8; XNONCE_LEN],
) -> ([u8; KEY_LEN], [u8; NONCE_LEN]) {
    let mut n16 = [0u8; 16];
    n16.copy_from_slice(&nonce24[..16]);
    let sub = match rounds {
        Rounds::R8 => hchacha::<U4>(key.into(), &n16.into()),
        Rounds::R12 => hchacha::<U6>(key.into(), &n16.into()),
    };
    let mut subkey = [0u8; KEY_LEN];
    subkey.copy_from_slice(&sub);
    let mut ietf_nonce = [0u8; NONCE_LEN];
    ietf_nonce[4..12].copy_from_slice(&nonce24[16..24]);
    (subkey, ietf_nonce)
}

fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

fn check_timestamp(ts: u64) -> Result<()> {
    let now = now_unix_secs();
    ensure!(
        now.abs_diff(ts) <= SS2022_MAX_TIME_DIFF,
        "SS2022 timestamp out of range"
    );
    Ok(())
}

fn parse_address(buf: &[u8]) -> Result<(Address, usize)> {
    let (target, rest) = AddressFormat::SOCKS
        .split(buf)?
        .context("truncated Shadowsocks address")?;
    Ok((to_address(target), buf.len() - rest.len()))
}

async fn read_exact_address(inner: &mut Stream) -> Result<Address> {
    Ok(to_address(AddressFormat::SOCKS.read(inner).await?))
}

// ── TCP Stream (Zero Steady-State Heap Allocations) ─────────────────────────

enum ReadPhase {
    PassThrough,
    NeedSalt {
        buf: [u8; SALT_LEN],
        filled: usize,
    },
    Need2022RespHeader {
        buf: [u8; 43 + TAG_LEN],
        filled: usize,
    },
    NeedPlainLen {
        buf: [u8; 2],
        filled: usize,
    },
    NeedPlainPayload {
        len: usize,
        filled: usize,
    },
    NeedLiteLen {
        buf: [u8; 2],
        filled: usize,
    },
    NeedLitePayload {
        len: usize,
        has_len_ct: bool,
        len_ct: [u8; 2],
        filled: usize,
    },
    NeedAeadLen {
        buf: [u8; 2 + TAG_LEN],
        filled: usize,
    },
    NeedAeadPayload {
        len: usize,
        filled: usize,
    },
    PlainReady {
        len: usize,
        pos: usize,
    },
    Eof,
}

pub(crate) struct CustomTcpStream {
    inner: Stream,
    write_buf: Vec<u8>,
    write_pos: usize,
    context: SharedContext,
    salt_filter: Option<Arc<SaltFilter>>,
    kind: CustomCipherKind,
    master_key: [u8; KEY_LEN],
    is_client: bool,
    // Write state
    tx_subkey: [u8; KEY_LEN],
    tx_nonce: [u8; NONCE_LEN],
    tx_lite: Option<LiteDirState>,
    tx_salt: [u8; SALT_LEN],
    tx_header_sent: bool,
    peer_request_salt: Option<[u8; SALT_LEN]>,
    // Read state (reusable rx_buf eliminates per-chunk heap allocations)
    rx_subkey: [u8; KEY_LEN],
    rx_nonce: [u8; NONCE_LEN],
    rx_lite: Option<LiteDirState>,
    pending_replay_salt: Option<[u8; SALT_LEN]>,
    rx_buf: Vec<u8>,
    read_phase: ReadPhase,
}

impl CustomTcpStream {
    fn next_len_phase(kind: CustomCipherKind) -> ReadPhase {
        match kind.chunk_mode() {
            ChunkMode::PassThrough => ReadPhase::PassThrough,
            ChunkMode::PlainFramed => ReadPhase::NeedPlainLen {
                buf: [0u8; 2],
                filled: 0,
            },
            ChunkMode::LiteStream => ReadPhase::NeedLiteLen {
                buf: [0u8; 2],
                filled: 0,
            },
            ChunkMode::Aead(_) => ReadPhase::NeedAeadLen {
                buf: [0u8; 2 + TAG_LEN],
                filled: 0,
            },
        }
    }

    #[inline]
    fn check_salt_replay(&self, salt: &[u8; SALT_LEN]) -> io::Result<()> {
        if let Some(filter) = &self.salt_filter {
            filter.check_and_insert(salt)
        } else {
            self.context
                .check_nonce_replay(self.kind.replay_cipher_kind(), salt)
        }
    }

    fn poll_drain_write(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while self.write_pos < self.write_buf.len() {
            match Pin::new(&mut self.inner).poll_write(cx, &self.write_buf[self.write_pos..]) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(err)) if err.kind() == io::ErrorKind::Interrupted => continue,
                Poll::Ready(Err(err)) => {
                    self.write_buf.clear();
                    self.write_pos = 0;
                    return Poll::Ready(Err(err));
                }
                Poll::Ready(Ok(0)) => {
                    self.write_buf.clear();
                    self.write_pos = 0;
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "write zero byte into Shadowsocks transport",
                    )));
                }
                Poll::Ready(Ok(n)) => {
                    self.write_pos += n;
                }
            }
        }
        self.write_buf.clear();
        self.write_pos = 0;
        Poll::Ready(Ok(()))
    }

    pub(crate) async fn connect_client(
        mut inner: Stream,
        context: SharedContext,
        salt_filter: Option<Arc<SaltFilter>>,
        kind: CustomCipherKind,
        master_key: [u8; KEY_LEN],
        target: Address,
    ) -> Result<Self> {
        if kind.is_ss_plain() {
            let mut addr_buf = Vec::with_capacity(target.serialized_len());
            target.write_to_buf(&mut addr_buf);
            inner.write_all(&addr_buf).await?;
            inner.flush().await?;
            return Ok(Self {
                inner,
                write_buf: Vec::new(),
                write_pos: 0,
                context,
                salt_filter,
                kind,
                master_key,
                is_client: true,
                tx_subkey: [0u8; KEY_LEN],
                tx_nonce: [0u8; NONCE_LEN],
                tx_lite: None,
                tx_salt: [0u8; SALT_LEN],
                tx_header_sent: true,
                peer_request_salt: None,
                rx_subkey: [0u8; KEY_LEN],
                rx_nonce: [0u8; NONCE_LEN],
                rx_lite: None,
                pending_replay_salt: None,
                rx_buf: Vec::new(),
                read_phase: ReadPhase::PassThrough,
            });
        }

        let mut tx_salt = [0u8; SALT_LEN];
        if !kind.is_aead_2022() {
            if let Some(filter) = &salt_filter {
                filter.generate_unique(&mut tx_salt);
            } else {
                context.generate_nonce(kind.replay_cipher_kind(), &mut tx_salt, true);
            }
        } else {
            rand::rng().fill_bytes(&mut tx_salt);
        }
        let tx_subkey = derive_subkey(kind, &master_key, &tx_salt);
        let mut tx_nonce = [0u8; NONCE_LEN];
        let mut tx_lite = matches!(kind.chunk_mode(), ChunkMode::LiteStream)
            .then(|| LiteDirState::from_subkey(&tx_subkey));

        let mut init_wire = Vec::with_capacity(SALT_LEN + target.serialized_len() + 128);
        init_wire.extend_from_slice(&tx_salt);

        if kind.is_aead_2022() {
            let pad_len: u16 = rand::Rng::random_range(&mut rand::rng(), 1..=900);
            let mut var_hdr =
                Vec::with_capacity(target.serialized_len() + 2 + usize::from(pad_len));
            target.write_to_buf(&mut var_hdr);
            var_hdr.extend_from_slice(&pad_len.to_be_bytes());
            let pad_start = var_hdr.len();
            var_hdr.resize(pad_start + usize::from(pad_len), 0);
            rand::rng().fill_bytes(&mut var_hdr[pad_start..]);

            let hdr_rounds = kind.header_rounds();
            let mut fixed = [0u8; 11];
            fixed[0] = SS2022_HEADER_TYPE_CLIENT;
            fixed[1..9].copy_from_slice(&now_unix_secs().to_be_bytes());
            fixed[9..11].copy_from_slice(&(var_hdr.len() as u16).to_be_bytes());
            let tag0 = aead_seal_in_place(hdr_rounds, &tx_subkey, &tx_nonce, &mut fixed);
            increment_nonce(&mut tx_nonce);
            init_wire.extend_from_slice(&fixed);
            init_wire.extend_from_slice(&tag0);

            let tag1 = aead_seal_in_place(hdr_rounds, &tx_subkey, &tx_nonce, &mut var_hdr);
            increment_nonce(&mut tx_nonce);
            init_wire.extend_from_slice(&var_hdr);
            init_wire.extend_from_slice(&tag1);
        } else {
            let mut addr_buf = Vec::with_capacity(target.serialized_len());
            target.write_to_buf(&mut addr_buf);
            match kind.chunk_mode() {
                ChunkMode::LiteStream => {
                    tx_lite
                        .as_mut()
                        .expect("tx_lite initialized")
                        .seal_chunk(&addr_buf, &mut init_wire);
                }
                ChunkMode::Aead(rounds) => {
                    seal_aead_chunk(rounds, &tx_subkey, &mut tx_nonce, &addr_buf, &mut init_wire);
                }
                ChunkMode::PassThrough | ChunkMode::PlainFramed => unreachable!(),
            }
        }

        inner.write_all(&init_wire).await?;
        inner.flush().await?;

        Ok(Self {
            inner,
            write_buf: Vec::with_capacity(16 * 1024 + 64),
            write_pos: 0,
            context,
            salt_filter,
            kind,
            master_key,
            is_client: true,
            tx_subkey,
            tx_nonce,
            tx_lite,
            tx_salt,
            tx_header_sent: true,
            peer_request_salt: Some(tx_salt),
            rx_subkey: [0u8; KEY_LEN],
            rx_nonce: [0u8; NONCE_LEN],
            rx_lite: None,
            pending_replay_salt: None,
            rx_buf: Vec::with_capacity(16 * 1024 + 32),
            read_phase: ReadPhase::NeedSalt {
                buf: [0u8; SALT_LEN],
                filled: 0,
            },
        })
    }

    pub(crate) async fn accept_server(
        mut inner: Stream,
        context: SharedContext,
        kind: CustomCipherKind,
        master_key: [u8; KEY_LEN],
    ) -> Result<(Self, Address)> {
        if kind.is_ss_plain() {
            let target = read_exact_address(&mut inner).await?;
            let stream = Self {
                inner,
                write_buf: Vec::new(),
                write_pos: 0,
                context,
                salt_filter: None,
                kind,
                master_key,
                is_client: false,
                tx_subkey: [0u8; KEY_LEN],
                tx_nonce: [0u8; NONCE_LEN],
                tx_lite: None,
                tx_salt: [0u8; SALT_LEN],
                tx_header_sent: true,
                peer_request_salt: None,
                rx_subkey: [0u8; KEY_LEN],
                rx_nonce: [0u8; NONCE_LEN],
                rx_lite: None,
                pending_replay_salt: None,
                rx_buf: Vec::new(),
                read_phase: ReadPhase::PassThrough,
            };
            return Ok((stream, target));
        }

        let mut req_salt = [0u8; SALT_LEN];
        inner.read_exact(&mut req_salt).await?;
        let rx_subkey = derive_subkey(kind, &master_key, &req_salt);
        let mut rx_nonce = [0u8; NONCE_LEN];
        let mut rx_lite = matches!(kind.chunk_mode(), ChunkMode::LiteStream)
            .then(|| LiteDirState::from_subkey(&rx_subkey));

        let (target, leftover) = if kind.is_aead_2022() {
            let hdr_rounds = kind.header_rounds();
            let mut fixed_ct = [0u8; 11 + TAG_LEN];
            inner.read_exact(&mut fixed_ct).await?;
            let (ct, tag_slice) = fixed_ct.split_at_mut(11);
            let tag: [u8; TAG_LEN] = tag_slice.try_into().unwrap();
            ensure!(
                aead_open_in_place(hdr_rounds, &rx_subkey, &rx_nonce, ct, &tag),
                "SS2022 fixed header authentication failed"
            );
            increment_nonce(&mut rx_nonce);
            ensure!(
                ct[0] == SS2022_HEADER_TYPE_CLIENT,
                "invalid SS2022 header type"
            );
            let ts = u64::from_be_bytes(ct[1..9].try_into().unwrap());
            check_timestamp(ts)?;
            let var_len = usize::from(u16::from_be_bytes([ct[9], ct[10]]));
            ensure!(var_len > 0, "empty SS2022 variable header");

            let mut var_ct = vec![0u8; var_len + TAG_LEN];
            inner.read_exact(&mut var_ct).await?;
            let (vct, vtag_slice) = var_ct.split_at_mut(var_len);
            let vtag: [u8; TAG_LEN] = vtag_slice.try_into().unwrap();
            ensure!(
                aead_open_in_place(hdr_rounds, &rx_subkey, &rx_nonce, vct, &vtag),
                "SS2022 variable header authentication failed"
            );
            increment_nonce(&mut rx_nonce);

            let (addr, addr_len) = parse_address(vct)?;
            ensure!(vct.len() >= addr_len + 2, "truncated SS2022 padding length");
            let pad_len = usize::from(u16::from_be_bytes([vct[addr_len], vct[addr_len + 1]]));
            let payload_start = addr_len + 2 + pad_len;
            ensure!(vct.len() >= payload_start, "truncated SS2022 padding");
            let leftover = vct[payload_start..].to_vec();
            (addr, leftover)
        } else {
            match kind.chunk_mode() {
                ChunkMode::LiteStream => {
                    let lite = rx_lite.as_mut().expect("rx_lite initialized");
                    let mut len_ct = [0u8; 2];
                    inner.read_exact(&mut len_ct).await?;
                    let raw_len_ct = len_ct;
                    lite.cipher.apply_keystream(&mut len_ct);
                    let chunk_len = usize::from(u16::from_be_bytes(len_ct));
                    ensure!(
                        (1..=LITE_MAX_CHUNK).contains(&chunk_len),
                        "invalid chacha8-lite initial chunk length"
                    );
                    let mut body_ct = vec![0u8; chunk_len + LITE_TAG_LEN];
                    inner.read_exact(&mut body_ct).await?;
                    let (bct, btag_slice) = body_ct.split_at_mut(chunk_len);
                    let expected = siphash13_chunk(lite.k0, lite.k1, lite.seq, &raw_len_ct, bct);
                    ensure!(
                        expected.ct_eq(btag_slice).unwrap_u8() == 1,
                        "chacha8-lite initial chunk authentication failed"
                    );
                    lite.cipher.apply_keystream(bct);
                    lite.seq = lite.seq.wrapping_add(1);
                    let (addr, addr_len) = parse_address(bct)?;
                    let leftover = bct[addr_len..].to_vec();
                    (addr, leftover)
                }
                ChunkMode::Aead(rounds) => {
                    let mut len_ct = [0u8; 2 + TAG_LEN];
                    inner.read_exact(&mut len_ct).await?;
                    let (lct, ltag_slice) = len_ct.split_at_mut(2);
                    let ltag: [u8; TAG_LEN] = ltag_slice.try_into().unwrap();
                    ensure!(
                        aead_open_in_place(rounds, &rx_subkey, &rx_nonce, lct, &ltag),
                        "Shadowsocks length authentication failed"
                    );
                    increment_nonce(&mut rx_nonce);
                    let chunk_len = usize::from(u16::from_be_bytes([lct[0], lct[1]]) & 0x3FFF);
                    ensure!(chunk_len > 0, "empty Shadowsocks initial chunk");

                    let mut body_ct = vec![0u8; chunk_len + TAG_LEN];
                    inner.read_exact(&mut body_ct).await?;
                    let (bct, btag_slice) = body_ct.split_at_mut(chunk_len);
                    let btag: [u8; TAG_LEN] = btag_slice.try_into().unwrap();
                    ensure!(
                        aead_open_in_place(rounds, &rx_subkey, &rx_nonce, bct, &btag),
                        "Shadowsocks payload authentication failed"
                    );
                    increment_nonce(&mut rx_nonce);

                    let (addr, addr_len) = parse_address(bct)?;
                    let leftover = bct[addr_len..].to_vec();
                    (addr, leftover)
                }
                ChunkMode::PassThrough | ChunkMode::PlainFramed => unreachable!(),
            }
        };

        context
            .check_nonce_replay(kind.replay_cipher_kind(), &req_salt)
            .map_err(|_| anyhow!("Shadowsocks duplicate salt detected (replay)"))?;

        let mut tx_salt = [0u8; SALT_LEN];
        rand::rng().fill_bytes(&mut tx_salt);
        let tx_subkey = derive_subkey(kind, &master_key, &tx_salt);
        let tx_lite = matches!(kind.chunk_mode(), ChunkMode::LiteStream)
            .then(|| LiteDirState::from_subkey(&tx_subkey));

        let mut rx_buf = Vec::with_capacity(16 * 1024 + 32);
        let read_phase = if leftover.is_empty() {
            Self::next_len_phase(kind)
        } else {
            let len = leftover.len();
            rx_buf.extend_from_slice(&leftover);
            ReadPhase::PlainReady { len, pos: 0 }
        };

        let stream = Self {
            inner,
            write_buf: Vec::with_capacity(16 * 1024 + 64),
            write_pos: 0,
            context,
            salt_filter: None,
            kind,
            master_key,
            is_client: false,
            tx_subkey,
            tx_nonce: [0u8; NONCE_LEN],
            tx_lite,
            tx_salt,
            tx_header_sent: false,
            peer_request_salt: Some(req_salt),
            rx_subkey,
            rx_nonce,
            rx_lite,
            pending_replay_salt: None,
            rx_buf,
            read_phase,
        };
        Ok((stream, target))
    }

    pub(crate) fn max_chunk(&self) -> usize {
        self.kind.max_chunk()
    }
}

fn seal_aead_chunk(
    rounds: Rounds,
    subkey: &[u8; KEY_LEN],
    nonce: &mut [u8; NONCE_LEN],
    plain: &[u8],
    out: &mut Vec<u8>,
) {
    let mut len_bytes = (plain.len() as u16).to_be_bytes();
    let len_tag = aead_seal_in_place(rounds, subkey, nonce, &mut len_bytes);
    increment_nonce(nonce);
    out.extend_from_slice(&len_bytes);
    out.extend_from_slice(&len_tag);

    let start = out.len();
    out.extend_from_slice(plain);
    let body_tag = aead_seal_in_place(rounds, subkey, nonce, &mut out[start..]);
    increment_nonce(nonce);
    out.extend_from_slice(&body_tag);
}

impl AsyncWrite for CustomTcpStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        if this.kind.is_ss_plain() {
            return Pin::new(&mut this.inner).poll_write(cx, buf);
        }

        if this.write_pos < this.write_buf.len() {
            ready!(this.poll_drain_write(cx))?;
        }

        let chunk_len = buf.len().min(this.kind.max_chunk());
        let chunk = &buf[..chunk_len];

        if !this.tx_header_sent {
            this.tx_header_sent = true;
            this.write_buf.extend_from_slice(&this.tx_salt);
            if this.kind.is_aead_2022() && !this.is_client {
                let req_salt = this.peer_request_salt.unwrap_or([0u8; SALT_LEN]);
                let mut fixed = [0u8; 43];
                fixed[0] = SS2022_HEADER_TYPE_SERVER;
                fixed[1..9].copy_from_slice(&now_unix_secs().to_be_bytes());
                fixed[9..41].copy_from_slice(&req_salt);
                fixed[41..43].copy_from_slice(&(chunk_len as u16).to_be_bytes());
                let tag0 = aead_seal_in_place(
                    this.kind.header_rounds(),
                    &this.tx_subkey,
                    &this.tx_nonce,
                    &mut fixed,
                );
                increment_nonce(&mut this.tx_nonce);
                this.write_buf.extend_from_slice(&fixed);
                this.write_buf.extend_from_slice(&tag0);

                match this.kind.chunk_mode() {
                    ChunkMode::PlainFramed => {
                        this.write_buf.extend_from_slice(chunk);
                    }
                    ChunkMode::LiteStream => {
                        this.tx_lite
                            .as_mut()
                            .expect("tx_lite initialized")
                            .seal_2022_first_resp_body(chunk, &mut this.write_buf);
                    }
                    ChunkMode::Aead(rounds) => {
                        let start = this.write_buf.len();
                        this.write_buf.extend_from_slice(chunk);
                        let tag1 = aead_seal_in_place(
                            rounds,
                            &this.tx_subkey,
                            &this.tx_nonce,
                            &mut this.write_buf[start..],
                        );
                        increment_nonce(&mut this.tx_nonce);
                        this.write_buf.extend_from_slice(&tag1);
                    }
                    ChunkMode::PassThrough => unreachable!(),
                }
            } else {
                match this.kind.chunk_mode() {
                    ChunkMode::LiteStream => {
                        this.tx_lite
                            .as_mut()
                            .expect("tx_lite initialized")
                            .seal_chunk(chunk, &mut this.write_buf);
                    }
                    ChunkMode::Aead(rounds) => {
                        seal_aead_chunk(
                            rounds,
                            &this.tx_subkey,
                            &mut this.tx_nonce,
                            chunk,
                            &mut this.write_buf,
                        );
                    }
                    ChunkMode::PlainFramed => {
                        this.write_buf
                            .extend_from_slice(&(chunk_len as u16).to_be_bytes());
                        this.write_buf.extend_from_slice(chunk);
                    }
                    ChunkMode::PassThrough => unreachable!(),
                }
            }
        } else {
            match this.kind.chunk_mode() {
                ChunkMode::PlainFramed => {
                    this.write_buf
                        .extend_from_slice(&(chunk_len as u16).to_be_bytes());
                    this.write_buf.extend_from_slice(chunk);
                }
                ChunkMode::LiteStream => {
                    this.tx_lite
                        .as_mut()
                        .expect("tx_lite initialized")
                        .seal_chunk(chunk, &mut this.write_buf);
                }
                ChunkMode::Aead(rounds) => {
                    seal_aead_chunk(
                        rounds,
                        &this.tx_subkey,
                        &mut this.tx_nonce,
                        chunk,
                        &mut this.write_buf,
                    );
                }
                ChunkMode::PassThrough => unreachable!(),
            }
        }

        match this.poll_drain_write(cx) {
            Poll::Ready(Err(err)) => Poll::Ready(Err(err)),
            Poll::Ready(Ok(())) | Poll::Pending => Poll::Ready(Ok(chunk_len)),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if this.kind.is_ss_plain() {
            return Pin::new(&mut this.inner).poll_flush(cx);
        }
        ready!(this.poll_drain_write(cx))?;
        Pin::new(&mut this.inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if this.kind.is_ss_plain() {
            return Pin::new(&mut this.inner).poll_shutdown(cx);
        }
        ready!(this.poll_drain_write(cx))?;
        ready!(Pin::new(&mut this.inner).poll_flush(cx))?;
        Pin::new(&mut this.inner).poll_shutdown(cx)
    }
}

impl CustomTcpStream {
    #[inline]
    fn poll_inner_read(
        &mut self,
        cx: &mut Context<'_>,
        rb: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(cx, rb)
    }

    #[inline]
    fn verify_pending_replay_salt(&mut self) -> io::Result<()> {
        if let Some(salt) = self.pending_replay_salt.take()
            && self.check_salt_replay(&salt).is_err()
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "Shadowsocks duplicate response salt",
            ));
        }
        Ok(())
    }
}

impl AsyncRead for CustomTcpStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        out: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if out.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        loop {
            match &mut this.read_phase {
                ReadPhase::PassThrough => {
                    return this.poll_inner_read(cx, out);
                }
                ReadPhase::Eof => return Poll::Ready(Ok(())),
                ReadPhase::PlainReady { len, pos } => {
                    let avail = &this.rx_buf[*pos..*len];
                    let n = avail.len().min(out.remaining());
                    out.put_slice(&avail[..n]);
                    *pos += n;
                    if *pos == *len {
                        this.read_phase = Self::next_len_phase(this.kind);
                    }
                    return Poll::Ready(Ok(()));
                }
                ReadPhase::NeedSalt { buf, filled } => {
                    let mut local_buf = *buf;
                    let mut local_filled = *filled;
                    while local_filled < SALT_LEN {
                        let mut rb = ReadBuf::new(&mut local_buf[local_filled..]);
                        match this.poll_inner_read(cx, &mut rb) {
                            Poll::Pending => {
                                if let ReadPhase::NeedSalt { buf, filled } = &mut this.read_phase {
                                    *buf = local_buf;
                                    *filled = local_filled;
                                }
                                return Poll::Pending;
                            }
                            Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
                            Poll::Ready(Ok(())) => {
                                let n = rb.filled().len();
                                if n == 0 {
                                    if local_filled == 0 {
                                        this.read_phase = ReadPhase::Eof;
                                        return Poll::Ready(Ok(()));
                                    }
                                    return Poll::Ready(Err(io::Error::new(
                                        io::ErrorKind::UnexpectedEof,
                                        "truncated Shadowsocks salt",
                                    )));
                                }
                                local_filled += n;
                            }
                        }
                    }
                    let salt = local_buf;
                    this.pending_replay_salt = Some(salt);
                    this.rx_subkey = derive_subkey(this.kind, &this.master_key, &salt);
                    this.rx_nonce = [0u8; NONCE_LEN];
                    this.rx_lite = matches!(this.kind.chunk_mode(), ChunkMode::LiteStream)
                        .then(|| LiteDirState::from_subkey(&this.rx_subkey));
                    if this.kind.is_aead_2022() && this.is_client {
                        this.read_phase = ReadPhase::Need2022RespHeader {
                            buf: [0u8; 43 + TAG_LEN],
                            filled: 0,
                        };
                    } else {
                        this.read_phase = Self::next_len_phase(this.kind);
                    }
                }
                ReadPhase::Need2022RespHeader { buf, filled } => {
                    let target_len = 43 + TAG_LEN;
                    let mut local_buf = *buf;
                    let mut local_filled = *filled;
                    while local_filled < target_len {
                        let mut rb = ReadBuf::new(&mut local_buf[local_filled..]);
                        match this.poll_inner_read(cx, &mut rb) {
                            Poll::Pending => {
                                if let ReadPhase::Need2022RespHeader { buf, filled } =
                                    &mut this.read_phase
                                {
                                    *buf = local_buf;
                                    *filled = local_filled;
                                }
                                return Poll::Pending;
                            }
                            Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
                            Poll::Ready(Ok(())) => {
                                let n = rb.filled().len();
                                if n == 0 {
                                    return Poll::Ready(Err(io::Error::new(
                                        io::ErrorKind::UnexpectedEof,
                                        "truncated SS2022 response header",
                                    )));
                                }
                                local_filled += n;
                            }
                        }
                    }
                    let mut raw = local_buf;
                    let (ct, tag_slice) = raw.split_at_mut(43);
                    let tag: [u8; TAG_LEN] = tag_slice.try_into().unwrap();
                    if !aead_open_in_place(
                        this.kind.header_rounds(),
                        &this.rx_subkey,
                        &this.rx_nonce,
                        ct,
                        &tag,
                    ) {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "SS2022 response header authentication failed",
                        )));
                    }
                    increment_nonce(&mut this.rx_nonce);
                    if ct[0] != SS2022_HEADER_TYPE_SERVER {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "invalid SS2022 response header type",
                        )));
                    }
                    let ts = u64::from_be_bytes(ct[1..9].try_into().unwrap());
                    if check_timestamp(ts).is_err() {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "SS2022 response timestamp out of range",
                        )));
                    }
                    if let Some(expected_salt) = this.peer_request_salt
                        && ct[9..41] != expected_salt
                    {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "SS2022 response request_salt mismatch",
                        )));
                    }
                    this.verify_pending_replay_salt()?;
                    let first_len = usize::from(u16::from_be_bytes([ct[41], ct[42]]));
                    if first_len == 0 {
                        this.read_phase = Self::next_len_phase(this.kind);
                    } else {
                        match this.kind.chunk_mode() {
                            ChunkMode::PlainFramed => {
                                if this.rx_buf.len() < first_len {
                                    this.rx_buf.resize(first_len, 0);
                                }
                                this.read_phase = ReadPhase::NeedPlainPayload {
                                    len: first_len,
                                    filled: 0,
                                };
                            }
                            ChunkMode::LiteStream => {
                                if first_len > LITE_MAX_CHUNK {
                                    return Poll::Ready(Err(io::Error::new(
                                        io::ErrorKind::InvalidData,
                                        "2022-blake3-chacha8-lite oversized initial chunk",
                                    )));
                                }
                                let needed = first_len + LITE_TAG_LEN;
                                if this.rx_buf.len() < needed {
                                    this.rx_buf.resize(needed, 0);
                                }
                                this.read_phase = ReadPhase::NeedLitePayload {
                                    len: first_len,
                                    has_len_ct: false,
                                    len_ct: [0u8; 2],
                                    filled: 0,
                                };
                            }
                            ChunkMode::Aead(_) => {
                                let needed = first_len + TAG_LEN;
                                if this.rx_buf.len() < needed {
                                    this.rx_buf.resize(needed, 0);
                                }
                                this.read_phase = ReadPhase::NeedAeadPayload {
                                    len: first_len,
                                    filled: 0,
                                };
                            }
                            ChunkMode::PassThrough => unreachable!(),
                        }
                    }
                }
                ReadPhase::NeedPlainLen { buf, filled } => {
                    let mut local_buf = *buf;
                    let mut local_filled = *filled;
                    while local_filled < 2 {
                        let mut rb = ReadBuf::new(&mut local_buf[local_filled..]);
                        match this.poll_inner_read(cx, &mut rb) {
                            Poll::Pending => {
                                if let ReadPhase::NeedPlainLen { buf, filled } =
                                    &mut this.read_phase
                                {
                                    *buf = local_buf;
                                    *filled = local_filled;
                                }
                                return Poll::Pending;
                            }
                            Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
                            Poll::Ready(Ok(())) => {
                                let n = rb.filled().len();
                                if n == 0 {
                                    if local_filled == 0 {
                                        this.read_phase = ReadPhase::Eof;
                                        return Poll::Ready(Ok(()));
                                    }
                                    return Poll::Ready(Err(io::Error::new(
                                        io::ErrorKind::UnexpectedEof,
                                        "truncated 2022-blake3-none chunk length",
                                    )));
                                }
                                local_filled += n;
                            }
                        }
                    }
                    let chunk_len = usize::from(u16::from_be_bytes(local_buf));
                    if chunk_len == 0 {
                        if let ReadPhase::NeedPlainLen { buf, filled } = &mut this.read_phase {
                            *buf = local_buf;
                            *filled = 0;
                        }
                    } else {
                        if this.rx_buf.len() < chunk_len {
                            this.rx_buf.resize(chunk_len, 0);
                        }
                        this.read_phase = ReadPhase::NeedPlainPayload {
                            len: chunk_len,
                            filled: 0,
                        };
                    }
                }
                ReadPhase::NeedPlainPayload { len, filled } => {
                    let target_len = *len;
                    let mut local_filled = *filled;
                    while local_filled < target_len {
                        let mut rb = ReadBuf::new(&mut this.rx_buf[local_filled..target_len]);
                        match Pin::new(&mut this.inner).poll_read(cx, &mut rb) {
                            Poll::Pending => {
                                if let ReadPhase::NeedPlainPayload { filled, .. } =
                                    &mut this.read_phase
                                {
                                    *filled = local_filled;
                                }
                                return Poll::Pending;
                            }
                            Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
                            Poll::Ready(Ok(())) => {
                                let n = rb.filled().len();
                                if n == 0 {
                                    return Poll::Ready(Err(io::Error::new(
                                        io::ErrorKind::UnexpectedEof,
                                        "truncated 2022-blake3-none chunk payload",
                                    )));
                                }
                                local_filled += n;
                            }
                        }
                    }
                    this.read_phase = ReadPhase::PlainReady {
                        len: target_len,
                        pos: 0,
                    };
                }
                ReadPhase::NeedLiteLen { buf, filled } => {
                    let mut local_buf = *buf;
                    let mut local_filled = *filled;
                    while local_filled < 2 {
                        let mut rb = ReadBuf::new(&mut local_buf[local_filled..]);
                        match this.poll_inner_read(cx, &mut rb) {
                            Poll::Pending => {
                                if let ReadPhase::NeedLiteLen { buf, filled } = &mut this.read_phase
                                {
                                    *buf = local_buf;
                                    *filled = local_filled;
                                }
                                return Poll::Pending;
                            }
                            Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
                            Poll::Ready(Ok(())) => {
                                let n = rb.filled().len();
                                if n == 0 {
                                    if local_filled == 0 {
                                        this.read_phase = ReadPhase::Eof;
                                        return Poll::Ready(Ok(()));
                                    }
                                    return Poll::Ready(Err(io::Error::new(
                                        io::ErrorKind::UnexpectedEof,
                                        "truncated chacha8-lite chunk length",
                                    )));
                                }
                                local_filled += n;
                            }
                        }
                    }
                    let raw_len_ct = local_buf;
                    let mut dec_len = raw_len_ct;
                    this.rx_lite
                        .as_mut()
                        .expect("rx_lite initialized")
                        .cipher
                        .apply_keystream(&mut dec_len);
                    let chunk_len = usize::from(u16::from_be_bytes(dec_len));
                    if chunk_len > LITE_MAX_CHUNK {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "chacha8-lite chunk length tampered or oversized",
                        )));
                    }
                    let needed = chunk_len + LITE_TAG_LEN;
                    if this.rx_buf.len() < needed {
                        this.rx_buf.resize(needed, 0);
                    }
                    this.read_phase = ReadPhase::NeedLitePayload {
                        len: chunk_len,
                        has_len_ct: true,
                        len_ct: raw_len_ct,
                        filled: 0,
                    };
                }
                ReadPhase::NeedLitePayload {
                    len,
                    has_len_ct,
                    len_ct,
                    filled,
                } => {
                    let plain_len = *len;
                    let local_has_len_ct = *has_len_ct;
                    let local_len_ct = *len_ct;
                    let mut local_filled = *filled;
                    let target_len = plain_len + LITE_TAG_LEN;
                    while local_filled < target_len {
                        let mut rb = ReadBuf::new(&mut this.rx_buf[local_filled..target_len]);
                        match Pin::new(&mut this.inner).poll_read(cx, &mut rb) {
                            Poll::Pending => {
                                if let ReadPhase::NeedLitePayload { filled, .. } =
                                    &mut this.read_phase
                                {
                                    *filled = local_filled;
                                }
                                return Poll::Pending;
                            }
                            Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
                            Poll::Ready(Ok(())) => {
                                let n = rb.filled().len();
                                if n == 0 {
                                    return Poll::Ready(Err(io::Error::new(
                                        io::ErrorKind::UnexpectedEof,
                                        "truncated chacha8-lite chunk payload",
                                    )));
                                }
                                local_filled += n;
                            }
                        }
                    }
                    let prefix: &[u8] = if local_has_len_ct {
                        local_len_ct.as_slice()
                    } else {
                        &[]
                    };
                    let (ct, tag_slice) = this.rx_buf[..target_len].split_at_mut(plain_len);
                    let lite = this.rx_lite.as_mut().expect("rx_lite initialized");
                    let expected = siphash13_chunk(lite.k0, lite.k1, lite.seq, prefix, ct);
                    if expected.ct_eq(tag_slice).unwrap_u8() != 1 {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "chacha8-lite chunk SipHash-1-3 authentication failed",
                        )));
                    }
                    lite.cipher.apply_keystream(ct);
                    lite.seq = lite.seq.wrapping_add(1);
                    this.verify_pending_replay_salt()?;
                    if plain_len == 0 {
                        this.read_phase = Self::next_len_phase(this.kind);
                    } else {
                        this.read_phase = ReadPhase::PlainReady {
                            len: plain_len,
                            pos: 0,
                        };
                    }
                }
                ReadPhase::NeedAeadLen { buf, filled } => {
                    let target_len = 2 + TAG_LEN;
                    let mut local_buf = *buf;
                    let mut local_filled = *filled;
                    while local_filled < target_len {
                        let mut rb = ReadBuf::new(&mut local_buf[local_filled..]);
                        match this.poll_inner_read(cx, &mut rb) {
                            Poll::Pending => {
                                if let ReadPhase::NeedAeadLen { buf, filled } = &mut this.read_phase
                                {
                                    *buf = local_buf;
                                    *filled = local_filled;
                                }
                                return Poll::Pending;
                            }
                            Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
                            Poll::Ready(Ok(())) => {
                                let n = rb.filled().len();
                                if n == 0 {
                                    if local_filled == 0 {
                                        this.read_phase = ReadPhase::Eof;
                                        return Poll::Ready(Ok(()));
                                    }
                                    return Poll::Ready(Err(io::Error::new(
                                        io::ErrorKind::UnexpectedEof,
                                        "truncated Shadowsocks chunk length",
                                    )));
                                }
                                local_filled += n;
                            }
                        }
                    }
                    let mut raw = local_buf;
                    let (ct, tag_slice) = raw.split_at_mut(2);
                    let tag: [u8; TAG_LEN] = tag_slice.try_into().unwrap();
                    let ChunkMode::Aead(rounds) = this.kind.chunk_mode() else {
                        unreachable!();
                    };
                    if !aead_open_in_place(rounds, &this.rx_subkey, &this.rx_nonce, ct, &tag) {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "Shadowsocks chunk length authentication failed",
                        )));
                    }
                    increment_nonce(&mut this.rx_nonce);
                    let mut chunk_len = usize::from(u16::from_be_bytes([ct[0], ct[1]]));
                    if !this.kind.is_aead_2022() {
                        chunk_len &= SS_MAX_CHUNK;
                    }
                    if chunk_len == 0 {
                        this.verify_pending_replay_salt()?;
                        if let ReadPhase::NeedAeadLen { buf, filled } = &mut this.read_phase {
                            *buf = local_buf;
                            *filled = 0;
                        }
                    } else {
                        let needed = chunk_len + TAG_LEN;
                        if this.rx_buf.len() < needed {
                            this.rx_buf.resize(needed, 0);
                        }
                        this.read_phase = ReadPhase::NeedAeadPayload {
                            len: chunk_len,
                            filled: 0,
                        };
                    }
                }
                ReadPhase::NeedAeadPayload { len, filled } => {
                    let plain_len = *len;
                    let mut local_filled = *filled;
                    let target_len = plain_len + TAG_LEN;
                    while local_filled < target_len {
                        let mut rb = ReadBuf::new(&mut this.rx_buf[local_filled..target_len]);
                        match Pin::new(&mut this.inner).poll_read(cx, &mut rb) {
                            Poll::Pending => {
                                if let ReadPhase::NeedAeadPayload { filled, .. } =
                                    &mut this.read_phase
                                {
                                    *filled = local_filled;
                                }
                                return Poll::Pending;
                            }
                            Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
                            Poll::Ready(Ok(())) => {
                                let n = rb.filled().len();
                                if n == 0 {
                                    return Poll::Ready(Err(io::Error::new(
                                        io::ErrorKind::UnexpectedEof,
                                        "truncated Shadowsocks chunk payload",
                                    )));
                                }
                                local_filled += n;
                            }
                        }
                    }
                    let (ct, tag_slice) = this.rx_buf[..target_len].split_at_mut(plain_len);
                    let tag: [u8; TAG_LEN] = tag_slice.try_into().unwrap();
                    let ChunkMode::Aead(rounds) = this.kind.chunk_mode() else {
                        unreachable!();
                    };
                    if !aead_open_in_place(rounds, &this.rx_subkey, &this.rx_nonce, ct, &tag) {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "Shadowsocks chunk payload authentication failed",
                        )));
                    }
                    increment_nonce(&mut this.rx_nonce);
                    this.verify_pending_replay_salt()?;
                    this.read_phase = ReadPhase::PlainReady {
                        len: plain_len,
                        pos: 0,
                    };
                }
            }
        }
    }
}

// ── UDP Packet Cipher ───────────────────────────────────────────────────────

pub(crate) fn encrypt_udp_packet(
    kind: CustomCipherKind,
    master_key: &[u8; KEY_LEN],
    is_client: bool,
    addr: &Address,
    ctrl: &Control,
    data: &[u8],
    out: &mut BytesMut,
) {
    if kind.is_ss_plain() {
        let mut addr_buf = Vec::with_capacity(addr.serialized_len());
        addr.write_to_buf(&mut addr_buf);
        out.put_slice(&addr_buf);
        out.put_slice(data);
        return;
    }

    if kind.is_aead_2022() {
        let mut nonce24 = [0u8; XNONCE_LEN];
        rand::rng().fill_bytes(&mut nonce24);
        let (subkey, ietf_nonce) =
            xchacha_subkey_and_nonce(kind.header_rounds(), master_key, &nonce24);

        let pad_len: u16 = if data.is_empty() {
            rand::Rng::random_range(&mut rand::rng(), 1..=64)
        } else {
            0
        };
        out.put_slice(&nonce24);
        let plain_start = out.len();
        if is_client {
            out.put_u64(ctrl.client_session_id);
            out.put_u64(ctrl.packet_id);
            out.put_u8(SS2022_HEADER_TYPE_CLIENT);
            out.put_u64(now_unix_secs());
        } else {
            out.put_u64(ctrl.server_session_id);
            out.put_u64(ctrl.packet_id);
            out.put_u8(SS2022_HEADER_TYPE_SERVER);
            out.put_u64(now_unix_secs());
            out.put_u64(ctrl.client_session_id);
        }
        out.put_u16(pad_len);
        if pad_len > 0 {
            let p_start = out.len();
            out.resize(p_start + usize::from(pad_len), 0);
            rand::rng().fill_bytes(&mut out[p_start..]);
        }
        let mut addr_buf = Vec::with_capacity(addr.serialized_len());
        addr.write_to_buf(&mut addr_buf);
        out.put_slice(&addr_buf);
        let hdr_end = out.len();
        out.put_slice(data);

        match kind.chunk_mode() {
            ChunkMode::PlainFramed => {
                // Encrypt only SIP022 header + padding + target Address; keep payload raw;
                // authenticate entire datagram body with 16B keyed BLAKE3 MAC.
                let mut cipher = ChaCha8::new((&subkey).into(), (&ietf_nonce).into());
                cipher.apply_keystream(&mut out[plain_start..hdr_end]);
                let tag = blake3_mac16(&subkey, &out[plain_start..]);
                out.put_slice(&tag);
            }
            ChunkMode::LiteStream => {
                let mut cipher = ChaCha8::new((&subkey).into(), (&ietf_nonce).into());
                cipher.apply_keystream(&mut out[plain_start..]);
                let mac_key = blake3::derive_key("calibox ss2022 udp lite sip13", &subkey);
                let k0 = u64::from_le_bytes(mac_key[0..8].try_into().unwrap());
                let k1 = u64::from_le_bytes(mac_key[8..16].try_into().unwrap());
                let tag = siphash13_128_udp(k0, k1, &out[plain_start..]);
                out.put_slice(&tag);
            }
            ChunkMode::Aead(rounds) => {
                let tag = aead_seal_in_place(rounds, &subkey, &ietf_nonce, &mut out[plain_start..]);
                out.put_slice(&tag);
            }
            ChunkMode::PassThrough => unreachable!(),
        }
    } else {
        let mut salt = [0u8; SALT_LEN];
        rand::rng().fill_bytes(&mut salt);
        let subkey = derive_subkey(kind, master_key, &salt);
        let nonce = [0u8; NONCE_LEN];

        out.put_slice(&salt);
        let plain_start = out.len();
        let mut addr_buf = Vec::with_capacity(addr.serialized_len());
        addr.write_to_buf(&mut addr_buf);
        out.put_slice(&addr_buf);
        out.put_slice(data);

        match kind.chunk_mode() {
            ChunkMode::LiteStream => {
                let mut cipher = ChaCha8::new((&subkey).into(), (&nonce).into());
                cipher.apply_keystream(&mut out[plain_start..]);
                let mac_key = blake3::derive_key("calibox ss udp lite sip13", &subkey);
                let k0 = u64::from_le_bytes(mac_key[0..8].try_into().unwrap());
                let k1 = u64::from_le_bytes(mac_key[8..16].try_into().unwrap());
                let tag = siphash13_128_udp(k0, k1, &out[plain_start..]);
                out.put_slice(&tag);
            }
            ChunkMode::Aead(rounds) => {
                let tag = aead_seal_in_place(rounds, &subkey, &nonce, &mut out[plain_start..]);
                out.put_slice(&tag);
            }
            ChunkMode::PassThrough | ChunkMode::PlainFramed => unreachable!(),
        }
    }
}

pub(crate) fn decrypt_udp_packet(
    context: &SharedContext,
    salt_filter: Option<&SaltFilter>,
    kind: CustomCipherKind,
    master_key: &[u8; KEY_LEN],
    expect_client: bool,
    packet: &mut [u8],
) -> Result<(Address, Vec<u8>, Option<Control>)> {
    if kind.is_ss_plain() {
        let (addr, addr_len) = parse_address(packet)?;
        return Ok((addr, packet[addr_len..].to_vec(), None));
    }

    if kind.is_aead_2022() {
        ensure!(
            packet.len() > XNONCE_LEN + TAG_LEN,
            "truncated SS2022 UDP packet"
        );
        let nonce24: [u8; XNONCE_LEN] = packet[..XNONCE_LEN].try_into().unwrap();
        let (subkey, ietf_nonce) =
            xchacha_subkey_and_nonce(kind.header_rounds(), master_key, &nonce24);
        let ct_end = packet.len() - TAG_LEN;
        let tag: [u8; TAG_LEN] = packet[ct_end..].try_into().unwrap();
        let plain = &mut packet[XNONCE_LEN..ct_end];
        let min_hdr = if expect_client {
            16 + 1 + 8 + 2
        } else {
            16 + 1 + 8 + 8 + 2
        };
        ensure!(plain.len() >= min_hdr, "truncated SS2022 UDP header");

        match kind.chunk_mode() {
            ChunkMode::PlainFramed => {
                let expected = blake3_mac16(&subkey, plain);
                ensure!(
                    expected.ct_eq(&tag).unwrap_u8() == 1,
                    "SS2022 2022-blake3-none UDP authentication failed"
                );
                // Decrypt fixed header + pad_len first, then padding + exact Address length
                let mut cipher = ChaCha8::new((&subkey).into(), (&ietf_nonce).into());
                cipher.apply_keystream(&mut plain[..min_hdr]);
                let offset = min_hdr - 2;
                let pad_len = usize::from(u16::from_be_bytes([plain[offset], plain[offset + 1]]));
                let addr_start = offset + 2 + pad_len;
                ensure!(
                    plain.len() >= addr_start + 2,
                    "truncated SS2022 UDP address"
                );
                cipher.apply_keystream(&mut plain[min_hdr..addr_start + 2]);
                let addr_total = match plain[addr_start] {
                    0x01 => 7,
                    0x04 => 19,
                    0x03 => 4 + usize::from(plain[addr_start + 1]),
                    other => bail!("invalid Shadowsocks ATYP: {other}"),
                };
                ensure!(
                    plain.len() >= addr_start + addr_total,
                    "truncated SS2022 UDP address body"
                );
                cipher.apply_keystream(&mut plain[addr_start + 2..addr_start + addr_total]);
            }
            ChunkMode::LiteStream => {
                let mac_key = blake3::derive_key("calibox ss2022 udp lite sip13", &subkey);
                let k0 = u64::from_le_bytes(mac_key[0..8].try_into().unwrap());
                let k1 = u64::from_le_bytes(mac_key[8..16].try_into().unwrap());
                let expected = siphash13_128_udp(k0, k1, plain);
                ensure!(
                    expected.ct_eq(&tag).unwrap_u8() == 1,
                    "SS2022 2022-blake3-chacha8-lite UDP authentication failed"
                );
                let mut cipher = ChaCha8::new((&subkey).into(), (&ietf_nonce).into());
                cipher.apply_keystream(plain);
            }
            ChunkMode::Aead(rounds) => {
                ensure!(
                    aead_open_in_place(rounds, &subkey, &ietf_nonce, plain, &tag),
                    "SS2022 UDP authentication failed"
                );
            }
            ChunkMode::PassThrough => unreachable!(),
        }

        let session_id = u64::from_be_bytes(plain[0..8].try_into().unwrap());
        let packet_id = u64::from_be_bytes(plain[8..16].try_into().unwrap());
        let htype = plain[16];
        let expected_type = if expect_client {
            SS2022_HEADER_TYPE_CLIENT
        } else {
            SS2022_HEADER_TYPE_SERVER
        };
        ensure!(htype == expected_type, "invalid SS2022 UDP header type");
        let ts = u64::from_be_bytes(plain[17..25].try_into().unwrap());
        check_timestamp(ts)?;
        let (ctrl, offset) = if expect_client {
            let mut c = Control::default();
            c.client_session_id = session_id;
            c.packet_id = packet_id;
            (c, 25)
        } else {
            let client_sid = u64::from_be_bytes(plain[25..33].try_into().unwrap());
            let mut c = Control::default();
            c.server_session_id = session_id;
            c.packet_id = packet_id;
            c.client_session_id = client_sid;
            (c, 33)
        };
        let pad_len = usize::from(u16::from_be_bytes([plain[offset], plain[offset + 1]]));
        let addr_start = offset + 2 + pad_len;
        ensure!(plain.len() > addr_start, "truncated SS2022 UDP padding");
        let (addr, addr_len) = parse_address(&plain[addr_start..])?;
        let payload = plain[addr_start + addr_len..].to_vec();
        Ok((addr, payload, Some(ctrl)))
    } else {
        ensure!(
            packet.len() > SALT_LEN + TAG_LEN,
            "truncated Shadowsocks UDP packet"
        );
        let salt: [u8; SALT_LEN] = packet[..SALT_LEN].try_into().unwrap();
        let subkey = derive_subkey(kind, master_key, &salt);
        let nonce = [0u8; NONCE_LEN];
        let ct_end = packet.len() - TAG_LEN;
        let tag: [u8; TAG_LEN] = packet[ct_end..].try_into().unwrap();
        let plain = &mut packet[SALT_LEN..ct_end];
        match kind.chunk_mode() {
            ChunkMode::LiteStream => {
                let mac_key = blake3::derive_key("calibox ss udp lite sip13", &subkey);
                let k0 = u64::from_le_bytes(mac_key[0..8].try_into().unwrap());
                let k1 = u64::from_le_bytes(mac_key[8..16].try_into().unwrap());
                let expected = siphash13_128_udp(k0, k1, plain);
                ensure!(
                    expected.ct_eq(&tag).unwrap_u8() == 1,
                    "Shadowsocks chacha8-lite UDP authentication failed"
                );
                let mut cipher = ChaCha8::new((&subkey).into(), (&nonce).into());
                cipher.apply_keystream(plain);
            }
            ChunkMode::Aead(rounds) => {
                ensure!(
                    aead_open_in_place(rounds, &subkey, &nonce, plain, &tag),
                    "Shadowsocks UDP authentication failed"
                );
            }
            ChunkMode::PassThrough | ChunkMode::PlainFramed => unreachable!(),
        }
        let replay_res = if let Some(filter) = salt_filter {
            filter.check_and_insert(&salt)
        } else {
            context.check_nonce_replay(kind.replay_cipher_kind(), &salt)
        };
        replay_res.map_err(|_| anyhow!("Shadowsocks UDP duplicate salt detected"))?;
        let (addr, addr_len) = parse_address(plain)?;
        let payload = plain[addr_len..].to_vec();
        Ok((addr, payload, None))
    }
}
