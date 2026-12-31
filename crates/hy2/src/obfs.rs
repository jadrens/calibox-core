//! What hides QUIC in every UDP payload. Salamander turns it into an 8-byte salt followed by the
//! payload XORed with BLAKE2b-256(password || salt). A header of another protocol may go before
//! that, as with the `mkcp-legacy` masks of Xray.
use std::{
    fmt,
    io::{self, IoSliceMut},
    pin::Pin,
    sync::{
        Arc,
        atomic::{AtomicU32, Ordering},
    },
    task::{Context, Poll, ready},
};

use anyhow::{Result, ensure};
use quinn::{
    AsyncUdpSocket, UdpPoller,
    udp::{RecvMeta, Transmit},
};
use rand::RngCore;
use serde::Deserialize;

pub const SALT_LEN: usize = 8;
const KEY_LEN: usize = 32;
const MIN_PASSWORD: usize = 4;

#[derive(Clone, Deserialize)]
#[serde(tag = "type", deny_unknown_fields)]
pub enum Obfs {
    #[serde(rename = "salamander")]
    Salamander {
        password: String,
        #[serde(default)]
        header: Option<Header>,
        #[serde(default, rename = "max-packet-size")]
        max_packet_size: Option<u16>,
    },
    #[serde(rename = "header")]
    Header {
        header: Header,
        #[serde(default, rename = "max-packet-size")]
        max_packet_size: Option<u16>,
    },
}

/// What goes before each packet, so that it looks like one of another protocol. The receiver only
/// removes it: Xray does not look at it either, and sends zeros where RTP has its version.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Header {
    /// Media of a video call.
    Srtp,
    /// A video call of WeChat.
    Wechat,
    /// DTLS 1.2 application data.
    Dtls,
    /// BitTorrent.
    Utp,
    /// WireGuard transport data.
    Wireguard,
}

impl Header {
    pub const fn len(self) -> usize {
        match self {
            Self::Srtp | Self::Utp | Self::Wireguard => 4,
            Self::Wechat | Self::Dtls => 13,
        }
    }

    /// Appends the header of packet `n`, which `len` bytes follow.
    fn write(self, n: u32, len: usize, out: &mut Vec<u8>) {
        match self {
            Self::Srtp => {
                // Version 2 and payload type 96, the first of the dynamic ones, as video has.
                out.extend_from_slice(&[0x80, 96]);
                out.extend_from_slice(&(n as u16).to_be_bytes());
            }
            Self::Wechat => {
                out.extend_from_slice(&[0xa1, 0x08]);
                out.extend_from_slice(&n.to_be_bytes());
                out.extend_from_slice(&[0x00, 0x10, 0x11, 0x18, 0x30, 0x22, 0x30]);
            }
            Self::Dtls => {
                // Application data comes in the epoch after the handshake.
                out.extend_from_slice(&[23, 254, 253, 0, 1, 0, 0]);
                out.extend_from_slice(&n.to_be_bytes());
                out.extend_from_slice(&(len as u16).to_be_bytes());
            }
            // The layout of Xray: a connection ID, the type and version, and no extension.
            Self::Utp => out.extend_from_slice(&[0x5a, 0x31, 0x01, 0x00]),
            Self::Wireguard => out.extend_from_slice(&[4, 0, 0, 0]),
        }
    }
}

impl Obfs {
    pub fn max_packet_size(&self) -> Option<u16> {
        match self {
            Self::Salamander {
                max_packet_size, ..
            }
            | Self::Header {
                max_packet_size, ..
            } => *max_packet_size,
        }
    }

    fn header(&self) -> Option<Header> {
        match self {
            Self::Salamander { header, .. } => *header,
            Self::Header { header, .. } => Some(*header),
        }
    }

    /// Bytes added to each packet.
    pub fn overhead(&self) -> usize {
        let salt = match self {
            Self::Salamander { .. } => SALT_LEN,
            Self::Header { .. } => 0,
        };
        salt + self.header().map_or(0, Header::len)
    }

    pub fn mask(&self) -> Result<Mask> {
        self.mask_with_simd(true)
    }

    pub fn mask_with_simd(&self, use_simd: bool) -> Result<Mask> {
        let salamander = match self {
            Self::Salamander { password, .. } => {
                ensure!(
                    (MIN_PASSWORD..=4096).contains(&password.len()),
                    "HY2 obfs password must be 4 to 4096 bytes"
                );
                Some(Salamander::new(password.as_bytes(), use_simd))
            }
            Self::Header { .. } => None,
        };
        let least = 1200 + self.overhead();
        if let Some(limit) = self.max_packet_size() {
            ensure!(
                (least..=65507).contains(&usize::from(limit)),
                "HY2 obfs max-packet-size must be {least} to 65507 bytes"
            );
        }
        Ok(Mask {
            salamander,
            header: self.header(),
            overhead: self.overhead(),
            max_packet_size: self.max_packet_size().map(usize::from),
        })
    }
}

/// What `Obfs` configures, ready for use.
#[derive(Clone, Debug)]
pub struct Mask {
    salamander: Option<Salamander>,
    header: Option<Header>,
    overhead: usize,
    max_packet_size: Option<usize>,
}

impl Mask {
    /// Replaces `out` with packet `n`, which hides `payload`.
    fn seal(&self, n: u32, payload: &[u8], out: &mut Vec<u8>) {
        out.clear();
        out.reserve(self.overhead + payload.len());
        if let Some(header) = self.header {
            header.write(n, self.overhead - header.len() + payload.len(), out);
        }
        match &self.salamander {
            Some(salamander) => {
                let mut salt = [0; SALT_LEN];
                rand::thread_rng().fill_bytes(&mut salt);
                salamander.seal(salt, payload, out);
            }
            None => out.extend_from_slice(payload),
        }
    }

    /// Decodes `packet[from..to]` to `packet[at..]` and returns the payload
    /// length, or None for a packet too short to carry a payload.
    fn open(&self, packet: &mut [u8], from: usize, to: usize, at: usize) -> Option<usize> {
        let len = (to - from).checked_sub(self.overhead).filter(|n| *n > 0)?;
        let from = from + self.header.map_or(0, Header::len);
        match &self.salamander {
            Some(salamander) => salamander.open(packet, from, to, at),
            None => {
                packet.copy_within(from..to, at);
                Some(len)
            }
        }
    }
}

pub type XorFn = fn(&mut [u8], &[u8; KEY_LEN]);

#[derive(Clone)]
struct Blake2bPrefix {
    h: [u64; 8],
    block: [u8; 128],
    filled: usize,
    total: u128,
}

impl Blake2bPrefix {
    fn new(password: &[u8]) -> Self {
        let mut h = IV;
        h[0] ^= 0x0101_0000 ^ KEY_LEN as u64;
        let mut block = [0u8; 128];
        let (mut filled, mut total) = (0usize, 0u128);
        let mut part = password;
        while !part.is_empty() {
            if filled == block.len() {
                total += block.len() as u128;
                compress(&mut h, &block, total, false);
                filled = 0;
            }
            let take = part.len().min(block.len() - filled);
            block[filled..filled + take].copy_from_slice(&part[..take]);
            filled += take;
            part = &part[take..];
        }
        Self {
            h,
            block,
            filled,
            total,
        }
    }

    #[inline]
    fn finalize_with_salt(&self, salt: &[u8]) -> [u8; KEY_LEN] {
        let mut h = self.h;
        let mut block = self.block;
        let mut filled = self.filled;
        let mut total = self.total;
        let mut part = salt;
        while !part.is_empty() {
            if filled == block.len() {
                total += block.len() as u128;
                compress(&mut h, &block, total, false);
                filled = 0;
            }
            let take = part.len().min(block.len() - filled);
            block[filled..filled + take].copy_from_slice(&part[..take]);
            filled += take;
            part = &part[take..];
        }
        total += filled as u128;
        block[filled..].fill(0);
        compress(&mut h, &block, total, true);
        let mut out = [0u8; KEY_LEN];
        for (chunk, word) in out.as_chunks_mut::<8>().0.iter_mut().zip(h) {
            chunk.copy_from_slice(&word.to_le_bytes());
        }
        out
    }
}

/// Word-at-a-time (u64) unrolled safe Rust XOR with a repeating 32-byte key.
pub(crate) fn xor_scalar(data: &mut [u8], key: &[u8; KEY_LEN]) {
    let k0 = u64::from_ne_bytes(key[0..8].try_into().unwrap());
    let k1 = u64::from_ne_bytes(key[8..16].try_into().unwrap());
    let k2 = u64::from_ne_bytes(key[16..24].try_into().unwrap());
    let k3 = u64::from_ne_bytes(key[24..32].try_into().unwrap());

    let (blocks, tail) = data.as_chunks_mut::<32>();
    for block in blocks {
        let (lanes, _) = block.as_chunks_mut::<8>();
        lanes[0] = (u64::from_ne_bytes(lanes[0]) ^ k0).to_ne_bytes();
        lanes[1] = (u64::from_ne_bytes(lanes[1]) ^ k1).to_ne_bytes();
        lanes[2] = (u64::from_ne_bytes(lanes[2]) ^ k2).to_ne_bytes();
        lanes[3] = (u64::from_ne_bytes(lanes[3]) ^ k3).to_ne_bytes();
    }
    xor_tail_scalar(tail, key);
}

#[inline]
fn xor_tail_scalar(tail: &mut [u8], key: &[u8; KEY_LEN]) {
    let mut offset = 0usize;
    while offset + 8 <= tail.len() {
        let k = u64::from_ne_bytes(key[offset..offset + 8].try_into().unwrap());
        let chunk: &mut [u8; 8] = (&mut tail[offset..offset + 8]).try_into().unwrap();
        *chunk = (u64::from_ne_bytes(*chunk) ^ k).to_ne_bytes();
        offset += 8;
    }
    for i in offset..tail.len() {
        tail[i] ^= key[i];
    }
}

#[cfg(target_arch = "x86_64")]
#[allow(unsafe_code)]
#[target_feature(enable = "avx2")]
unsafe fn xor_avx2(data: &mut [u8], key: &[u8; KEY_LEN]) {
    use std::arch::x86_64::{__m256i, _mm256_loadu_si256, _mm256_storeu_si256, _mm256_xor_si256};

    // SAFETY: `key` is a 32-byte array, valid for an unaligned 256-bit load.
    let kvec = unsafe { _mm256_loadu_si256(key.as_ptr().cast::<__m256i>()) };
    let (blocks, tail) = data.as_chunks_mut::<32>();
    for block in blocks {
        let ptr = block.as_mut_ptr().cast::<__m256i>();
        // SAFETY: `block` is a 32-byte mutable slice, valid for unaligned 256-bit load/store.
        unsafe {
            let v = _mm256_loadu_si256(ptr);
            _mm256_storeu_si256(ptr, _mm256_xor_si256(v, kvec));
        }
    }
    xor_tail_scalar(tail, key);
}

#[cfg(target_arch = "x86_64")]
#[allow(unsafe_code)]
fn xor_avx2_entry(data: &mut [u8], key: &[u8; KEY_LEN]) {
    // SAFETY: `xor_avx2_entry` is only selected after `is_x86_feature_detected!("avx2")` succeeds.
    unsafe { xor_avx2(data, key) }
}

#[cfg(target_arch = "x86_64")]
#[allow(unsafe_code)]
#[target_feature(enable = "sse2")]
unsafe fn xor_sse2(data: &mut [u8], key: &[u8; KEY_LEN]) {
    use std::arch::x86_64::{__m128i, _mm_loadu_si128, _mm_storeu_si128, _mm_xor_si128};

    // SAFETY: `key` is 32 bytes, so both 16-byte halves are valid for unaligned 128-bit loads.
    let (klo, khi) = unsafe {
        (
            _mm_loadu_si128(key.as_ptr().cast::<__m128i>()),
            _mm_loadu_si128(key.as_ptr().add(16).cast::<__m128i>()),
        )
    };
    let (blocks, tail) = data.as_chunks_mut::<32>();
    for block in blocks {
        let ptr = block.as_mut_ptr();
        // SAFETY: `block` is 32 bytes, valid for two consecutive unaligned 128-bit load/stores.
        unsafe {
            let lo = _mm_loadu_si128(ptr.cast::<__m128i>());
            let hi = _mm_loadu_si128(ptr.add(16).cast::<__m128i>());
            _mm_storeu_si128(ptr.cast::<__m128i>(), _mm_xor_si128(lo, klo));
            _mm_storeu_si128(ptr.add(16).cast::<__m128i>(), _mm_xor_si128(hi, khi));
        }
    }
    xor_tail_scalar(tail, key);
}

#[cfg(target_arch = "x86_64")]
#[allow(unsafe_code)]
fn xor_sse2_entry(data: &mut [u8], key: &[u8; KEY_LEN]) {
    // SAFETY: SSE2 is guaranteed baseline on x86_64.
    unsafe { xor_sse2(data, key) }
}

#[cfg(target_arch = "aarch64")]
#[allow(unsafe_code)]
#[target_feature(enable = "neon")]
unsafe fn xor_neon(data: &mut [u8], key: &[u8; KEY_LEN]) {
    use std::arch::aarch64::{veorq_u8, vld1q_u8, vst1q_u8};

    // SAFETY: `key` is 32 bytes, valid for two 16-byte NEON loads.
    let (klo, khi) = unsafe { (vld1q_u8(key.as_ptr()), vld1q_u8(key.as_ptr().add(16))) };
    let (blocks, tail) = data.as_chunks_mut::<32>();
    for block in blocks {
        let ptr = block.as_mut_ptr();
        // SAFETY: `block` is 32 bytes, valid for two 16-byte NEON load/stores.
        unsafe {
            let lo = vld1q_u8(ptr);
            let hi = vld1q_u8(ptr.add(16));
            vst1q_u8(ptr, veorq_u8(lo, klo));
            vst1q_u8(ptr.add(16), veorq_u8(hi, khi));
        }
    }
    xor_tail_scalar(tail, key);
}

#[cfg(target_arch = "aarch64")]
#[allow(unsafe_code)]
fn xor_neon_entry(data: &mut [u8], key: &[u8; KEY_LEN]) {
    // SAFETY: `xor_neon_entry` is only selected after `is_aarch64_feature_detected!("neon")` succeeds.
    unsafe { xor_neon(data, key) }
}

/// Resolve the best XOR implementation once at construction (zero per-packet branching).
pub(crate) fn select_xor_fn(use_simd: bool) -> XorFn {
    if !use_simd {
        return xor_scalar;
    }
    #[cfg(target_arch = "x86_64")]
    {
        if std::arch::is_x86_feature_detected!("avx2") {
            return xor_avx2_entry;
        }
        xor_sse2_entry
    }
    #[cfg(target_arch = "aarch64")]
    {
        if std::arch::is_aarch64_feature_detected!("neon") {
            return xor_neon_entry;
        }
        xor_scalar
    }
    #[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
    {
        xor_scalar
    }
}

#[cfg(test)]
pub(crate) fn xor_simd(data: &mut [u8], key: &[u8; KEY_LEN]) {
    select_xor_fn(true)(data, key);
}

#[derive(Clone)]
pub struct Salamander {
    prefix: Arc<Blake2bPrefix>,
    xor_fn: XorFn,
}

impl fmt::Debug for Salamander {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Salamander")
    }
}

impl Salamander {
    pub fn new(password: &[u8], use_simd: bool) -> Self {
        Self {
            prefix: Arc::new(Blake2bPrefix::new(password)),
            xor_fn: select_xor_fn(use_simd),
        }
    }

    fn key(&self, salt: &[u8]) -> [u8; KEY_LEN] {
        self.prefix.finalize_with_salt(salt)
    }

    /// Appends the obfuscated form of `payload` to `out`.
    pub fn seal(&self, salt: [u8; SALT_LEN], payload: &[u8], out: &mut Vec<u8>) {
        let key = self.key(&salt);
        out.extend_from_slice(&salt);
        let start = out.len();
        out.extend_from_slice(payload);
        (self.xor_fn)(&mut out[start..], &key);
    }

    /// Decodes `packet[from..to]` to `packet[at..]` and returns the payload
    /// length, or None for a packet too short to carry a payload.
    pub(crate) fn open(
        &self,
        packet: &mut [u8],
        from: usize,
        to: usize,
        at: usize,
    ) -> Option<usize> {
        let len = (to - from).checked_sub(SALT_LEN).filter(|n| *n > 0)?;
        let key = self.key(&packet[from..from + SALT_LEN]);
        packet.copy_within(from + SALT_LEN..from + SALT_LEN + len, at);
        (self.xor_fn)(&mut packet[at..at + len], &key);
        Some(len)
    }
}

/// Wraps a QUIC socket. One datagram per transmit, so no segmentation offload.
#[derive(Debug)]
pub struct Socket {
    inner: Arc<dyn AsyncUdpSocket>,
    mask: Mask,
    /// Packets sent, for the headers that count them. It starts anywhere, as in RTP.
    sent: AtomicU32,
}

impl Socket {
    pub fn new(inner: Arc<dyn AsyncUdpSocket>, mask: Mask) -> Self {
        Self {
            inner,
            mask,
            sent: AtomicU32::new(rand::thread_rng().next_u32() >> 16),
        }
    }
}

impl AsyncUdpSocket for Socket {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        self.inner.clone().create_io_poller()
    }

    #[cfg_attr(
        target_os = "android",
        allow(
            clippy::missing_const_for_thread_local,
            reason = "Android's thread_local! expansion triggers this lint even with a const block"
        )
    )]
    fn try_send(&self, transmit: &Transmit) -> io::Result<()> {
        thread_local! {
            static SCRATCH: std::cell::RefCell<Vec<u8>> = const { std::cell::RefCell::new(Vec::new()) };
        }
        debug_assert!(
            transmit
                .segment_size
                .is_none_or(|n| n >= transmit.contents.len())
        );
        if let Some(max) = self.mask.max_packet_size
            && self.mask.overhead.saturating_add(transmit.contents.len()) > max
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "obfs packet exceeds max-packet-size",
            ));
        }
        SCRATCH.with_borrow_mut(|buf| {
            let n = self.sent.fetch_add(1, Ordering::Relaxed);
            self.mask.seal(n, transmit.contents, buf);
            self.inner.try_send(&Transmit {
                destination: transmit.destination,
                ecn: transmit.ecn,
                contents: buf,
                segment_size: None,
                src_ip: transmit.src_ip,
            })
        })
    }

    fn poll_recv(
        &self,
        cx: &mut Context,
        bufs: &mut [IoSliceMut<'_>],
        meta: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        let count = ready!(self.inner.poll_recv(cx, bufs, meta))?;
        for (meta, buf) in meta.iter_mut().zip(bufs.iter_mut()).take(count) {
            // A coalesced read holds equal segments, the last possibly shorter.
            let orig_len = meta.len;
            if orig_len == 0 {
                meta.stride = 1;
                continue;
            }
            let stride = if meta.stride == 0 {
                orig_len
            } else {
                meta.stride
            };
            if stride <= self.mask.overhead {
                meta.len = 0;
                meta.stride = 1;
                continue;
            }
            let (mut from, mut at) = (0, 0);
            while from < orig_len {
                let to = (from + stride).min(orig_len);
                at += self.mask.open(buf, from, to, at).unwrap_or(0);
                from = to;
            }
            meta.len = at;
            meta.stride = if at == 0 {
                1
            } else if orig_len <= stride {
                at
            } else {
                stride - self.mask.overhead
            };
        }
        Poll::Ready(Ok(count))
    }

    fn local_addr(&self) -> io::Result<std::net::SocketAddr> {
        self.inner.local_addr()
    }

    fn max_transmit_segments(&self) -> usize {
        1
    }

    fn max_receive_segments(&self) -> usize {
        self.inner.max_receive_segments()
    }

    fn max_receive_batch(&self) -> usize {
        self.inner.max_receive_batch()
    }

    fn may_fragment(&self) -> bool {
        self.inner.may_fragment()
    }
}

const IV: [u64; 8] = [
    0x6a09e667f3bcc908,
    0xbb67ae8584caa73b,
    0x3c6ef372fe94f82b,
    0xa54ff53a5f1d36f1,
    0x510e527fade682d1,
    0x9b05688c2b3e6c1f,
    0x1f83d9abfb41bd6b,
    0x5be0cd19137e2179,
];

const SIGMA: [[usize; 16]; 10] = [
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
    [14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3],
    [11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4],
    [7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8],
    [9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13],
    [2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9],
    [12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11],
    [13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10],
    [6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5],
    [10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0],
];

fn compress(h: &mut [u64; 8], block: &[u8; 128], bytes: u128, last: bool) {
    let mut m = [0u64; 16];
    for (word, chunk) in m.iter_mut().zip(block.as_chunks::<8>().0) {
        *word = u64::from_le_bytes(*chunk);
    }
    let mut v = [0u64; 16];
    v[..8].copy_from_slice(h);
    v[8..].copy_from_slice(&IV);
    v[12] ^= bytes as u64;
    v[13] ^= (bytes >> 64) as u64;
    if last {
        v[14] = !v[14];
    }
    for round in 0..12 {
        let s = &SIGMA[round % 10];
        let mut g = |a: usize, b: usize, c: usize, d: usize, x: u64, y: u64| {
            v[a] = v[a].wrapping_add(v[b]).wrapping_add(x);
            v[d] = (v[d] ^ v[a]).rotate_right(32);
            v[c] = v[c].wrapping_add(v[d]);
            v[b] = (v[b] ^ v[c]).rotate_right(24);
            v[a] = v[a].wrapping_add(v[b]).wrapping_add(y);
            v[d] = (v[d] ^ v[a]).rotate_right(16);
            v[c] = v[c].wrapping_add(v[d]);
            v[b] = (v[b] ^ v[c]).rotate_right(63);
        };
        g(0, 4, 8, 12, m[s[0]], m[s[1]]);
        g(1, 5, 9, 13, m[s[2]], m[s[3]]);
        g(2, 6, 10, 14, m[s[4]], m[s[5]]);
        g(3, 7, 11, 15, m[s[6]], m[s[7]]);
        g(0, 5, 10, 15, m[s[8]], m[s[9]]);
        g(1, 6, 11, 12, m[s[10]], m[s[11]]);
        g(2, 7, 8, 13, m[s[12]], m[s[13]]);
        g(3, 4, 9, 14, m[s[14]], m[s[15]]);
    }
    for i in 0..8 {
        h[i] ^= v[i] ^ v[i + 8];
    }
}

/// Unkeyed BLAKE2b with a 32-byte digest (RFC 7693) over the concatenated parts.
#[cfg(test)]
fn blake2b_256(parts: &[&[u8]]) -> [u8; KEY_LEN] {
    let mut h = IV;
    h[0] ^= 0x0101_0000 ^ KEY_LEN as u64;
    let mut block = [0u8; 128];
    let (mut filled, mut total) = (0usize, 0u128);
    for mut part in parts.iter().copied() {
        while !part.is_empty() {
            // The final block is compressed last, so a full one is only
            // flushed when more input follows.
            if filled == block.len() {
                total += block.len() as u128;
                compress(&mut h, &block, total, false);
                filled = 0;
            }
            let take = part.len().min(block.len() - filled);
            block[filled..filled + take].copy_from_slice(&part[..take]);
            filled += take;
            part = &part[take..];
        }
    }
    total += filled as u128;
    block[filled..].fill(0);
    compress(&mut h, &block, total, true);
    let mut out = [0u8; KEY_LEN];
    for (chunk, word) in out.as_chunks_mut::<8>().0.iter_mut().zip(h) {
        chunk.copy_from_slice(&word.to_le_bytes());
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(data: &[u8]) -> String {
        data.iter().map(|b| format!("{b:02x}")).collect()
    }

    // Digests from Python's hashlib.blake2b(digest_size=32).
    #[test]
    fn blake2b_256_vectors() {
        assert_eq!(
            hex(&blake2b_256(&[])),
            "0e5751c026e543b2e8ab2eb06099daa1d1e5df47778f7787faab45cdf12fe3a8"
        );
        assert_eq!(
            hex(&blake2b_256(&[b"a", b"bc"])),
            "bddd813c634239723171ef3fee98579b94964e3bb1cb3e427262c8c068d52319"
        );
        let long: Vec<u8> = (0..300u32).map(|i| (i % 251) as u8).collect();
        assert_eq!(hex(&blake2b_256(&[&long[..128]])), VECTOR_128);
        assert_eq!(hex(&blake2b_256(&[&long[..7], &long[7..]])), VECTOR_300);
    }
    const VECTOR_128: &str = "c3582f71ebb2be66fa5dd750f80baae97554f3b015663c8be377cfcb2488c1d1";
    const VECTOR_300: &str = "940563f11807c8ba3192299e05cf544b82463742c8a5e80c2a5d81751cd8b0ca";

    #[test]
    fn salamander_vector_and_round_trip() {
        let obfs = Obfs::Salamander {
            password: "average_password".into(),
            header: None,
            max_packet_size: None,
        }
        .mask()
        .unwrap()
        .salamander
        .unwrap();
        let mut packet = Vec::new();
        obfs.seal(
            *b"saltsalt",
            b"hello hysteria, this spans more than one 32-byte key",
            &mut packet,
        );
        assert_eq!(hex(&packet), VECTOR_PACKET);
        let len = packet.len();
        assert_eq!(obfs.open(&mut packet, 0, len, 0), Some(len - SALT_LEN));
        assert_eq!(
            &packet[..len - SALT_LEN],
            b"hello hysteria, this spans more than one 32-byte key"
        );
        assert_eq!(obfs.open(&mut [0; SALT_LEN], 0, SALT_LEN, 0), None);
        assert!(
            Obfs::Salamander {
                password: "abc".into(),
                header: None,
                max_packet_size: None,
            }
            .mask()
            .is_err()
        );
        assert!(
            Obfs::Salamander {
                password: "abcd".into(),
                header: None,
                max_packet_size: Some(1207),
            }
            .mask()
            .is_err()
        );
        assert!(
            Obfs::Salamander {
                password: "abcd".into(),
                header: None,
                max_packet_size: Some(65508),
            }
            .mask()
            .is_err()
        );
        let valid = Obfs::Salamander {
            password: "abcd".into(),
            header: None,
            max_packet_size: Some(1208),
        };
        assert_eq!(valid.max_packet_size(), Some(1208));
        assert!(valid.mask().is_ok());
    }

    #[test]
    fn socket_rejects_packet_exceeding_max_packet_size() {
        #[derive(Debug)]
        struct NoopSocket;

        #[derive(Debug)]
        struct NoopPoller;

        impl UdpPoller for NoopPoller {
            fn poll_writable(self: Pin<&mut Self>, _cx: &mut Context) -> Poll<io::Result<()>> {
                Poll::Ready(Ok(()))
            }
        }

        impl AsyncUdpSocket for NoopSocket {
            fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
                Box::pin(NoopPoller)
            }
            fn try_send(&self, _transmit: &Transmit) -> io::Result<()> {
                Ok(())
            }
            fn poll_recv(
                &self,
                _cx: &mut Context,
                _bufs: &mut [IoSliceMut<'_>],
                _meta: &mut [RecvMeta],
            ) -> Poll<io::Result<usize>> {
                Poll::Pending
            }
            fn local_addr(&self) -> io::Result<std::net::SocketAddr> {
                Ok(([127, 0, 0, 1], 1).into())
            }
        }

        let mask = Obfs::Salamander {
            password: "abcd".into(),
            header: None,
            max_packet_size: Some(1208),
        }
        .mask()
        .unwrap();
        let socket = Socket::new(Arc::new(NoopSocket), mask.clone());
        let dst = ([127, 0, 0, 1], 443).into();
        let ok_payload = vec![0u8; 1200];
        assert!(
            socket
                .try_send(&Transmit {
                    destination: dst,
                    ecn: None,
                    contents: &ok_payload,
                    segment_size: None,
                    src_ip: None,
                })
                .is_ok()
        );
        let big_payload = vec![0u8; 1201];
        let err = socket
            .try_send(&Transmit {
                destination: dst,
                ecn: None,
                contents: &big_payload,
                segment_size: None,
                src_ip: None,
            })
            .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);
        assert!(err.to_string().contains("max-packet-size"));
        assert_eq!(socket.max_transmit_segments(), 1);
    }

    #[test]
    fn headers_come_first_and_are_removed() {
        let payload = [7u8; 1200];
        let with = |salamander: bool, header| {
            let max_packet_size = None;
            match salamander {
                true => Obfs::Salamander {
                    password: "a".repeat(MIN_PASSWORD),
                    header: Some(header),
                    max_packet_size,
                },
                false => Obfs::Header {
                    header,
                    max_packet_size,
                },
            }
        };
        for (header, start) in [
            (Header::Srtp, &[0x80, 96, 0x02, 0x03][..]),
            (
                Header::Wechat,
                &[0xa1, 8, 0, 1, 2, 3, 0, 0x10, 0x11, 0x18, 0x30, 0x22, 0x30],
            ),
            // The length is that of what follows, 1200 + 8 with a salt.
            (
                Header::Dtls,
                &[23, 254, 253, 0, 1, 0, 0, 0, 1, 2, 3, 0x04, 0xb8],
            ),
            (Header::Utp, &[0x5a, 0x31, 1, 0]),
            (Header::Wireguard, &[4, 0, 0, 0]),
        ] {
            let obfs = with(true, header);
            assert_eq!(obfs.overhead(), start.len() + SALT_LEN);
            let mask = obfs.mask().unwrap();
            let mut packet = vec![1; 3];
            mask.seal(0x0001_0203, &payload, &mut packet);
            assert_eq!(packet.len(), payload.len() + obfs.overhead());
            assert_eq!(&packet[..start.len()], start, "{header:?}");
            assert_ne!(&packet[obfs.overhead()..], payload, "{header:?}");

            let bare = with(false, header).mask().unwrap();
            let mut shown = Vec::new();
            bare.seal(0, &payload, &mut shown);
            assert_eq!(&shown[start.len()..], payload, "{header:?}");

            for (mask, mut packet) in [(mask, packet), (bare, shown)] {
                let len = packet.len();
                // Two at once, as a coalesced read has them.
                packet.extend_from_within(..);
                assert_eq!(mask.open(&mut packet, 0, len, 0), Some(1200));
                assert_eq!(mask.open(&mut packet, len, 2 * len, 1200), Some(1200));
                assert_eq!(packet[..2400], [7; 2400], "{header:?}");
                assert_eq!(mask.open(&mut packet, 0, mask.overhead, 0), None);
            }
        }
    }

    #[test]
    fn socket_poll_recv_handles_gro_short_trailing_and_all_short_segments() {
        #[derive(Debug)]
        struct StubSocket(Vec<u8>, usize);

        #[derive(Debug)]
        struct StubPoller;

        impl UdpPoller for StubPoller {
            fn poll_writable(self: Pin<&mut Self>, _cx: &mut Context) -> Poll<io::Result<()>> {
                Poll::Ready(Ok(()))
            }
        }

        impl AsyncUdpSocket for StubSocket {
            fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
                Box::pin(StubPoller)
            }
            fn try_send(&self, _transmit: &Transmit) -> io::Result<()> {
                Ok(())
            }
            fn poll_recv(
                &self,
                _cx: &mut Context,
                bufs: &mut [IoSliceMut<'_>],
                meta: &mut [RecvMeta],
            ) -> Poll<io::Result<usize>> {
                bufs[0][..self.0.len()].copy_from_slice(&self.0);
                meta[0].len = self.0.len();
                meta[0].stride = self.1;
                Poll::Ready(Ok(1))
            }
            fn local_addr(&self) -> io::Result<std::net::SocketAddr> {
                Ok(([127, 0, 0, 1], 1).into())
            }
        }

        let mask = Obfs::Salamander {
            password: "abcd".into(),
            header: None,
            max_packet_size: None,
        }
        .mask()
        .unwrap();

        let salamander = mask.salamander.clone().unwrap();
        let waker = std::task::Waker::noop();
        let mut cx = Context::from_waker(waker);

        // 1. Two full 20-byte sealed segments (12-byte plaintext each) + trailing 5-byte short fragment.
        let mut seg1 = Vec::new();
        let mut seg2 = Vec::new();
        salamander.seal(*b"salt0001", b"first_packet", &mut seg1);
        salamander.seal(*b"salt0002", b"secondpacket", &mut seg2);
        let mut wire = Vec::new();
        wire.extend_from_slice(&seg1);
        wire.extend_from_slice(&seg2);
        wire.extend_from_slice(&[0xff; 5]);

        let sock = Socket::new(Arc::new(StubSocket(wire, seg1.len())), mask.clone());
        let mut buf = [0u8; 128];
        let mut meta = [RecvMeta::default()];
        let count = {
            let mut slices = [IoSliceMut::new(&mut buf)];
            match sock.poll_recv(&mut cx, &mut slices, &mut meta) {
                Poll::Ready(Ok(n)) => n,
                other => panic!("unexpected poll_recv result: {other:?}"),
            }
        };
        assert_eq!(count, 1);
        assert_eq!(meta[0].len, 24);
        assert_eq!(meta[0].stride, 12);
        let mut chunks = buf[..meta[0].len].chunks(meta[0].stride);
        assert_eq!(chunks.next().unwrap(), b"first_packet");
        assert_eq!(chunks.next().unwrap(), b"secondpacket");
        assert!(chunks.next().is_none());

        // 2. Single short datagram where stride > orig_len -> stride collapses to decoded payload length.
        let mut single = Vec::new();
        salamander.seal(*b"salt0003", b"tiny", &mut single);
        let sock_single = Socket::new(Arc::new(StubSocket(single, 1200)), mask.clone());
        let mut meta = [RecvMeta::default()];
        let _ = {
            let mut slices = [IoSliceMut::new(&mut buf)];
            sock_single.poll_recv(&mut cx, &mut slices, &mut meta)
        };
        assert_eq!(meta[0].len, 4);
        assert_eq!(meta[0].stride, 4);
        assert_eq!(&buf[..meta[0].len], b"tiny");

        // 3. All-short GRO stride <= SALT_LEN discards safely with non-zero stride.
        let sock_short = Socket::new(Arc::new(StubSocket(vec![0u8; 16], 8)), mask.clone());
        let mut meta = [RecvMeta::default()];
        let _ = {
            let mut slices = [IoSliceMut::new(&mut buf)];
            sock_short.poll_recv(&mut cx, &mut slices, &mut meta)
        };
        assert_eq!(meta[0].len, 0);
        assert_eq!(meta[0].stride, 1);
    }

    #[test]
    fn xor_simd_matches_xor_scalar_across_lengths_0_to_257() {
        let key: [u8; KEY_LEN] =
            std::array::from_fn(|i| (i as u8).wrapping_mul(37).wrapping_add(11));
        for len in 0..=257 {
            let orig: Vec<u8> = (0..len)
                .map(|i| ((i as u32).wrapping_mul(131).wrapping_add(len as u32) & 0xff) as u8)
                .collect();
            let mut scalar_buf = orig.clone();
            let mut simd_buf = orig.clone();
            xor_scalar(&mut scalar_buf, &key);
            xor_simd(&mut simd_buf, &key);
            assert_eq!(simd_buf, scalar_buf, "xor_simd != xor_scalar at len={len}");
            #[cfg(target_arch = "x86_64")]
            {
                let mut sse2_buf = orig.clone();
                xor_sse2_entry(&mut sse2_buf, &key);
                assert_eq!(sse2_buf, scalar_buf, "xor_sse2 != xor_scalar at len={len}");
            }
            // Involution check: applying again restores original bytes.
            xor_simd(&mut simd_buf, &key);
            assert_eq!(simd_buf, orig, "double xor did not restore at len={len}");
        }
    }

    #[test]
    fn blake2b_prefix_matches_full_hash() {
        let salt = *b"01234567";
        for pw_len in [4, 16, 120, 127, 128, 129, 255, 256, 300] {
            let pw: Vec<u8> = (0..pw_len).map(|i| (i % 251) as u8).collect();
            let prefix = Blake2bPrefix::new(&pw);
            assert_eq!(
                prefix.finalize_with_salt(&salt),
                blake2b_256(&[&pw, &salt]),
                "prefix mismatch at pw_len={pw_len}"
            );
        }
    }
    const VECTOR_PACKET: &str = "73616c7473616c74629e00c8449fbb1bf03060e69c79fc17e98af82eed5b5cd18396dd983e38f21b7e930dca0bd0bd07a37737b99761a452bd89f424";
}
