//! ADTP over UDP with every datagram scrambled (`adtp-udp-obfs`).
//!
//! Datagram: `salt(8) || AES-128-CTR(key, iv = salt || 0^8, check(4) || packet)`. The salt is
//! random, `check` is four zero bytes, and the key comes from the configured password. This hides
//! the ADTP header, it does not protect the content: that is the job of ADTP's own cipher.
//!
//! `check` is there because ADTP answers a hello of an unknown version, and random bytes look like
//! one now and then. With it a datagram that was not made with the password gets no reply.
//!
//! Hysteria's Salamander repeats a 32-byte key over the datagram, so runs of equal bytes, such as
//! the padding of MTU probes, stay visible. A real keystream has no such pattern. It costs less for
//! small packets and up to 80 ns more for full ones. AWS-LC uses the AES instructions on x86 and
//! ARM, while the `aes` crate needs a build flag for them on ARM.

use std::cell::RefCell;
use std::io;
use std::net::SocketAddr;

use aws_lc_rs::cipher::{AES_128, EncryptingKey, EncryptionContext, UnboundCipherKey};
use bytes::Bytes;
use bytes::{Buf, BytesMut};
use rand::RngCore;

use super::{CarrierFuture, PacketCarrier, udp::UdpCarrier};

const SALT_LEN: usize = 8;
const CHECK_LEN: usize = 4;
/// Bytes added to every ADTP packet.
pub const OVERHEAD: usize = SALT_LEN + CHECK_LEN;
/// Largest payload of an IPv4 UDP datagram, which also limits a GSO batch.
const MAX_DATAGRAM: usize = 65_507;

struct Codec(EncryptingKey);

impl Codec {
    fn new(password: &str) -> io::Result<Self> {
        let key = blake3::derive_key("calibox adtp-udp-obfs v1 key", password.as_bytes());
        UnboundCipherKey::new(&AES_128, &key[..16])
            .and_then(EncryptingKey::ctr)
            .map(Self)
            .map_err(io::Error::other)
    }

    fn apply(&self, salt: &[u8], data: &mut [u8]) -> io::Result<()> {
        let mut iv = [0u8; 16];
        iv[..SALT_LEN].copy_from_slice(salt);
        self.0
            .less_safe_encrypt(data, EncryptionContext::Iv128(iv.into()))
            .map(|_| ())
            .map_err(io::Error::other)
    }

    /// Append the scrambled form of `packet` to `out`.
    fn seal(&self, packet: &[u8], out: &mut Vec<u8>) -> io::Result<()> {
        let mut head = [0u8; OVERHEAD];
        rand::thread_rng().fill_bytes(&mut head[..SALT_LEN]);
        let start = out.len();
        out.reserve(OVERHEAD + packet.len());
        out.extend_from_slice(&head);
        out.extend_from_slice(packet);
        self.apply(&head[..SALT_LEN], &mut out[start + SALT_LEN..])
    }

    /// Recover the packet behind `check` in `data`, which is the datagram without its salt.
    fn open(&self, salt: &[u8], data: &mut [u8]) -> bool {
        data.len() > CHECK_LEN
            && self.apply(salt, data).is_ok()
            && data[..CHECK_LEN] == [0; CHECK_LEN]
    }

    /// Copy the packet of `datagram` into `slab` and split it off, or leave `slab` empty.
    fn open_into(&self, datagram: &[u8], slab: &mut BytesMut) -> Option<Bytes> {
        let (salt, data) = datagram.split_at_checked(SALT_LEN)?;
        slab.extend_from_slice(data);
        if !self.open(salt, slab) {
            slab.clear();
            return None;
        }
        let mut packet = slab.split().freeze();
        packet.advance(CHECK_LEN);
        Some(packet)
    }
}

/// [`UdpCarrier`] whose datagrams are scrambled with a password.
pub struct ObfsCarrier {
    udp: UdpCarrier,
    codec: Codec,
}

impl ObfsCarrier {
    pub fn new(udp: UdpCarrier, password: &str) -> io::Result<Self> {
        Ok(Self {
            udp,
            codec: Codec::new(password)?,
        })
    }

    /// Scramble every packet into a buffer of this thread and hand it to `send`.
    #[cfg_attr(
        target_os = "android",
        allow(
            clippy::missing_const_for_thread_local,
            reason = "Android's thread_local! expansion triggers this lint even with a const block"
        )
    )]
    fn sealed<'a, T>(
        &self,
        packets: impl Iterator<Item = &'a [u8]>,
        send: impl FnOnce(&[u8]) -> io::Result<T>,
    ) -> io::Result<T> {
        thread_local! {
            static WIRE: RefCell<Vec<u8>> = const { RefCell::new(Vec::new()) };
        }
        WIRE.with_borrow_mut(|wire| {
            wire.clear();
            for packet in packets {
                self.codec.seal(packet, wire)?;
            }
            send(wire)
        })
    }
}

impl PacketCarrier for ObfsCarrier {
    fn max_inner_payload(&self, link_mtu: usize, is_ipv6: bool) -> usize {
        self.udp
            .max_inner_payload(link_mtu, is_ipv6)
            .saturating_sub(OVERHEAD)
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.udp.local_addr()
    }

    fn supports_segments(&self) -> bool {
        self.udp.supports_segments()
    }

    fn try_send_segments_count(
        &self,
        dst: SocketAddr,
        data: &[u8],
        segment: u16,
    ) -> io::Result<usize> {
        if segment == 0 {
            return Ok(0);
        }
        let inner = usize::from(segment);
        let wire_segment = u16::try_from(inner + OVERHEAD).map_err(io::Error::other)?;
        // The rest of a batch that no longer fits goes out as single packets.
        let count = MAX_DATAGRAM / usize::from(wire_segment);
        self.sealed(data.chunks(inner).take(count), |wire| {
            self.udp.try_send_segments_count(dst, wire, wire_segment)
        })
    }

    fn try_send_inner(&self, dst: SocketAddr, packet: &[u8]) -> Option<io::Result<()>> {
        self.sealed(std::iter::once(packet), |wire| {
            Ok(self.udp.try_send_inner(dst, wire))
        })
        .unwrap_or_else(|e| Some(Err(e)))
    }

    fn send_inner<'a>(&'a self, dst: SocketAddr, packet: &'a [u8]) -> CarrierFuture<'a, ()> {
        Box::pin(async move {
            loop {
                if let Some(result) = self.try_send_inner(dst, packet) {
                    return result;
                }
                self.udp.inner_socket().writable().await?;
            }
        })
    }

    fn recv_inner<'a>(&'a self, buf: &'a mut [u8]) -> CarrierFuture<'a, (usize, SocketAddr)> {
        Box::pin(async move {
            // Packets of an earlier batch are already in the clear.
            if let Some((packet, src)) = self.udp.try_recv_packet_bytes() {
                let n = packet.len().min(buf.len());
                buf[..n].copy_from_slice(&packet[..n]);
                return Ok((n, src));
            }
            loop {
                let (n, src) = self.udp.inner_socket().recv_from(buf).await?;
                if let Some((salt, data)) = buf[..n].split_at_mut_checked(SALT_LEN)
                    && self.codec.open(salt, data)
                {
                    buf.copy_within(OVERHEAD..n, 0);
                    return Ok((n - OVERHEAD, src));
                }
            }
        })
    }

    fn try_recv_packet_bytes(&self) -> Option<(Bytes, SocketAddr)> {
        self.udp.try_recv_packet_bytes()
    }

    fn recv_packet_bytes<'a>(
        &'a self,
        _buf: &'a mut [u8],
    ) -> CarrierFuture<'a, (Bytes, SocketAddr)> {
        Box::pin(
            self.udp
                .recv_batch(|datagram, _, slab| self.codec.open_into(datagram, slab)),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;
    use tokio::net::UdpSocket;

    const PASSWORD: &str = "carrier test password";

    async fn recv(carrier: &ObfsCarrier) -> Bytes {
        let mut buf = vec![0u8; 65_535];
        tokio::time::timeout(Duration::from_secs(5), carrier.recv_packet_bytes(&mut buf))
            .await
            .unwrap()
            .unwrap()
            .0
    }

    async fn carrier(password: &str) -> ObfsCarrier {
        let udp = UdpCarrier::bind("127.0.0.1:0".parse().unwrap())
            .await
            .unwrap();
        ObfsCarrier::new(udp, password).unwrap()
    }

    fn seal(codec: &Codec, packet: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        codec.seal(packet, &mut out).unwrap();
        out
    }

    /// Fixes the wire format: both ends must agree on it across versions.
    #[test]
    fn known_datagram() {
        let codec = Codec::new("known answer").unwrap();
        let mut data = *b"\0\0\0\0adtp packet";
        codec.apply(&[1, 2, 3, 4, 5, 6, 7, 8], &mut data).unwrap();
        let key = blake3::derive_key("calibox adtp-udp-obfs v1 key", b"known answer");
        use aes::cipher::{BlockEncrypt, KeyInit};
        let mut block = [1, 2, 3, 4, 5, 6, 7, 8, 0, 0, 0, 0, 0, 0, 0, 0].into();
        aes::Aes128::new_from_slice(&key[..16])
            .unwrap()
            .encrypt_block(&mut block);
        let expected: Vec<u8> = b"\0\0\0\0adtp packet"
            .iter()
            .zip(block)
            .map(|(a, b)| a ^ b)
            .collect();
        assert_eq!(data[..], expected);
    }

    #[test]
    fn every_size_round_trips() {
        let codec = Codec::new(PASSWORD).unwrap();
        let data: Vec<u8> = (0..1500u32).map(|i| (i * 7) as u8).collect();
        let mut slab = BytesMut::new();
        for len in (1..=data.len()).chain([9000, 65_507 - OVERHEAD]) {
            let packet: Vec<u8> = data.iter().copied().cycle().take(len).collect();
            let wire = seal(&codec, &packet);
            assert_eq!(wire.len(), len + OVERHEAD);
            assert_eq!(codec.open_into(&wire, &mut slab).unwrap(), packet);
            assert!(slab.is_empty());
        }
    }

    #[test]
    fn foreign_datagrams_are_dropped() {
        let codec = Codec::new(PASSWORD).unwrap();
        let other = Codec::new("carrier test passwore").unwrap();
        let mut slab = BytesMut::new();
        let wire = seal(&codec, &[0x5a; 200]);
        for len in 0..=OVERHEAD {
            assert!(codec.open_into(&wire[..len], &mut slab).is_none(), "{len}");
        }
        for _ in 0..1000 {
            let wire = seal(&other, &[0; 100]);
            assert!(codec.open_into(&wire, &mut slab).is_none());
            assert!(slab.is_empty());
        }
        let mut random = vec![0u8; 1500];
        for len in 0..=random.len() {
            rand::thread_rng().fill_bytes(&mut random);
            assert!(codec.open_into(&random[..len], &mut slab).is_none());
            assert!(slab.is_empty());
        }
        assert!(codec.open_into(&wire, &mut slab).is_some());
    }

    /// The same all-zero packet each time: no bit of the datagram may keep a value, and no two
    /// blocks of one datagram may be equal.
    #[test]
    fn nothing_in_the_datagram_is_constant() {
        let codec = Codec::new(PASSWORD).unwrap();
        const ROUNDS: usize = 4000;
        let mut ones = vec![0usize; (200 + OVERHEAD) * 8];
        for _ in 0..ROUNDS {
            let wire = seal(&codec, &[0; 200]);
            for (i, count) in ones.iter_mut().enumerate() {
                *count += usize::from(wire[i / 8] >> (i % 8) & 1);
            }
            let blocks: std::collections::HashSet<_> = wire[SALT_LEN..].chunks_exact(16).collect();
            assert_eq!(blocks.len(), (wire.len() - SALT_LEN) / 16);
        }
        // Eight standard deviations.
        let slack = 4 * (ROUNDS as f64).sqrt() as usize;
        for (bit, count) in ones.into_iter().enumerate() {
            assert!(count.abs_diff(ROUNDS / 2) < slack, "bit {bit}: {count}");
        }
    }

    #[test]
    fn budget_leaves_room_for_the_overhead() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let carrier = rt.block_on(carrier(PASSWORD));
        assert_eq!(carrier.max_inner_payload(1500, false), 1500 - 28 - OVERHEAD);
        assert_eq!(carrier.max_inner_payload(1500, true), 1500 - 48 - OVERHEAD);
        assert_eq!(carrier.max_inner_payload(20, false), 0);
    }

    #[tokio::test]
    async fn single_packets_and_garbage() {
        let (tx, rx) = (carrier(PASSWORD).await, carrier(PASSWORD).await);
        let wrong = carrier("another password").await;
        let raw = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let dst = rx.local_addr().unwrap();
        for i in 0..40u8 {
            raw.send_to(&vec![i; usize::from(i)], dst).await.unwrap();
            wrong.send_inner(dst, &[i; 64]).await.unwrap();
        }
        tx.send_inner(dst, b"first").await.unwrap();
        raw.send_to(&[], dst).await.unwrap();
        tx.send_inner(dst, b"second").await.unwrap();
        assert_eq!(recv(&rx).await, &b"first"[..]);
        let mut buf = [0u8; 64];
        let (n, src) = tokio::time::timeout(Duration::from_secs(5), rx.recv_inner(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!((&buf[..n], src), (&b"second"[..], tx.local_addr().unwrap()));
    }

    #[cfg(any(target_os = "linux", target_os = "android", windows))]
    #[tokio::test]
    async fn segments_arrive_as_separate_packets() {
        let (tx, rx) = (carrier(PASSWORD).await, carrier(PASSWORD).await);
        let dst = rx.local_addr().unwrap();
        assert!(tx.supports_segments());
        tx.udp.inner_socket().writable().await.unwrap();
        for (len, segment) in [(7usize, 3usize), (1400 * 16, 1400), (1400 * 9 + 1, 1400)] {
            let data: Vec<u8> = (0..len).map(|i| (i % 251) as u8).collect();
            let sent = tx
                .try_send_segments_count(dst, &data, segment as u16)
                .unwrap();
            assert_eq!(sent, len.div_ceil(segment));
            for expected in data.chunks(segment) {
                assert_eq!(recv(&rx).await, expected);
            }
        }
    }

    /// A batch that is only too long with the overhead is sent in part, not refused.
    #[cfg(any(target_os = "linux", target_os = "android", windows))]
    #[tokio::test]
    async fn oversized_batch_is_sent_in_part() {
        let (tx, rx) = (carrier(PASSWORD).await, carrier(PASSWORD).await);
        tx.udp.inner_socket().writable().await.unwrap();
        let data = vec![7u8; 65_504];
        let sent = tx
            .try_send_segments_count(rx.local_addr().unwrap(), &data, 8188)
            .unwrap();
        assert_eq!(sent, 7);
        for _ in 0..sent {
            assert_eq!(recv(&rx).await, data[..8188]);
        }
    }
}

#[doc(hidden)]
pub(crate) fn fuzz_entry(data: &[u8]) {
    if let Ok(codec) = Codec::new("fuzz-obfs-pass") {
        let mut sealed = Vec::new();
        let _ = codec.seal(data, &mut sealed);
        if let Some((salt, rest)) = data.split_at_checked(SALT_LEN) {
            let mut copy = rest.to_vec();
            let _ = codec.open(salt, &mut copy);
        }
    }
}
