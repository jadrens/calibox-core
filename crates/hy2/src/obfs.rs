//! Salamander packet obfuscation: every UDP payload becomes an 8-byte salt
//! followed by the payload XORed with BLAKE2b-256(password || salt).
use std::{
    fmt,
    io::{self, IoSliceMut},
    pin::Pin,
    sync::Arc,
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
    Salamander { password: String },
}

impl Obfs {
    pub fn salamander(&self) -> Result<Salamander> {
        let Self::Salamander { password } = self;
        ensure!(
            (MIN_PASSWORD..=4096).contains(&password.len()),
            "HY2 obfs password must be 4 to 4096 bytes"
        );
        Ok(Salamander {
            password: password.as_bytes().into(),
        })
    }
}

#[derive(Clone)]
pub struct Salamander {
    password: Arc<[u8]>,
}

impl fmt::Debug for Salamander {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Salamander")
    }
}

impl Salamander {
    fn key(&self, salt: &[u8]) -> [u8; KEY_LEN] {
        blake2b_256(&[&self.password, salt])
    }

    /// Replaces `out` with the obfuscated form of `payload`.
    pub fn seal(&self, salt: [u8; SALT_LEN], payload: &[u8], out: &mut Vec<u8>) {
        let key = self.key(&salt);
        out.clear();
        out.reserve(SALT_LEN + payload.len());
        out.extend_from_slice(&salt);
        out.extend(payload.iter().zip(key.iter().cycle()).map(|(b, k)| b ^ k));
    }

    /// Decodes `packet[from..to]` to `packet[at..]` and returns the payload
    /// length, or None for a packet too short to carry a payload.
    fn open(&self, packet: &mut [u8], from: usize, to: usize, at: usize) -> Option<usize> {
        let len = (to - from).checked_sub(SALT_LEN).filter(|n| *n > 0)?;
        let key = self.key(&packet[from..from + SALT_LEN]);
        for i in 0..len {
            packet[at + i] = packet[from + SALT_LEN + i] ^ key[i % KEY_LEN];
        }
        Some(len)
    }
}

/// Wraps a QUIC socket. One datagram per transmit, so no segmentation offload.
#[derive(Debug)]
pub struct Socket {
    pub inner: Arc<dyn AsyncUdpSocket>,
    pub obfs: Salamander,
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
        SCRATCH.with_borrow_mut(|buf| {
            let mut salt = [0; SALT_LEN];
            rand::rngs::OsRng.fill_bytes(&mut salt);
            self.obfs.seal(salt, transmit.contents, buf);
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
            let stride = meta.stride.max(1);
            let (mut from, mut at) = (0, 0);
            while from < meta.len {
                let to = (from + stride).min(meta.len);
                at += self.obfs.open(buf, from, to, at).unwrap_or(0);
                from = to;
            }
            meta.len = at;
            meta.stride = stride.saturating_sub(SALT_LEN).max(1);
        }
        Poll::Ready(Ok(count))
    }

    fn local_addr(&self) -> io::Result<std::net::SocketAddr> {
        self.inner.local_addr()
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
        }
        .salamander()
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
                password: "abc".into()
            }
            .salamander()
            .is_err()
        );
    }
    const VECTOR_PACKET: &str = "73616c7473616c74629e00c8449fbb1bf03060e69c79fc17e98af82eed5b5cd18396dd983e38f21b7e930dca0bd0bd07a37737b99761a452bd89f424";
}
