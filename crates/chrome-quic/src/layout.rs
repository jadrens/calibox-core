// Adapted from xray-quinn-proto 0.11.1900, src/chrome_parrot.rs. SPDX-License-Identifier: MIT
// See THIRD-PARTY.md and LICENSE-MIT-quinn in the calibox-chrome-quic package.
//! How Chrome lays out a ClientHello in Initial packets. A hello too large for one packet puts its
//! head and its tail into the first. Within a packet the CRYPTO frames are cut at random, mixed
//! with PING frames and runs of PADDING, and shuffled.

use rand::Rng;
use rand::seq::SliceRandom;

/// How many extra CRYPTO frames to attempt (`chaosMinAddedCryptoFrames`,
/// `chaosMaxAddedCryptoFrames`)
const ADDED_CRYPTO_FRAMES: std::ops::RangeInclusive<usize> = 2..=10;
/// How many PING frames to mix in
const PING_FRAMES: std::ops::RangeInclusive<usize> = 2..=10;
/// The leading CRYPTO frame of a split ClientHello
const FIRST_FRAME_LEN: std::ops::Range<usize> = 55..87;

/// The payloads of the Initial packets that carry `hello`, each exactly `room` bytes long. Every
/// call draws a new layout.
pub fn initial_payloads(hello: &[u8], room: usize, rng: &mut impl Rng) -> Vec<Vec<u8>> {
    assert!(room > 100, "an Initial packet has room for a ClientHello");
    let mut packets = Vec::new();
    let mut next = 0;
    let mut end = hello.len();
    if let Some((first, last)) = split(hello.len(), room, rng) {
        next = first;
        end -= last;
        packets.push(vec![(0, &hello[..first]), (end, &hello[end..])]);
    }
    while next < end {
        let most = room - header_len(end, end - next);
        let len = most.min(end - next);
        packets.push(vec![(next, &hello[next..next + len])]);
        next += len;
    }
    packets
        .into_iter()
        .map(|frames| shuffled(frames, room, rng))
        .collect()
}

fn varint_len(value: usize) -> usize {
    match value {
        0..0x40 => 1,
        0x40..0x4000 => 2,
        _ => 4,
    }
}

fn put_varint(out: &mut Vec<u8>, value: usize) {
    let value = u32::try_from(value).expect("a ClientHello is small");
    match varint_len(value as usize) {
        1 => out.push(value as u8),
        2 => out.extend_from_slice(&(value as u16 | 0x4000).to_be_bytes()),
        _ => out.extend_from_slice(&(value | 0x8000_0000).to_be_bytes()),
    }
}

/// Size of a CRYPTO frame's header
fn header_len(offset: usize, len: usize) -> usize {
    1 + varint_len(offset) + varint_len(len)
}

/// `chromeCryptoSplit`: the lengths of the head and the tail that the first packet carries
/// together, or `None` when everything fits in one packet.
fn split(pending: usize, room: usize, rng: &mut impl Rng) -> Option<(usize, usize)> {
    if pending == 0 {
        return None;
    }
    let min_frame = header_len(pending - 1, pending);
    // The first packet holds two frames, later packets one.
    let max_first = room.checked_sub(2 * min_frame)?;
    let max_other = room - min_frame;
    if pending <= max_first {
        return None;
    }
    let packets = (pending + min_frame).div_ceil(max_other);
    let data_first = (pending + min_frame)
        .div_ceil(packets)
        .checked_sub(min_frame)?;
    let first = rng.gen_range(FIRST_FRAME_LEN);
    (pending > first && data_first > first).then(|| (first, data_first - first))
}

/// `appendChaosProtectedPayload` for a packet without an ACK.
fn shuffled(mut crypto: Vec<(usize, &[u8])>, room: usize, rng: &mut impl Rng) -> Vec<u8> {
    enum Frame<'a> {
        Crypto(usize, &'a [u8]),
        Ping,
        Padding(usize),
    }

    let used: usize = crypto
        .iter()
        .map(|(offset, data)| header_len(*offset, data.len()) + data.len())
        .sum();
    let mut budget = room - used;
    let low = crypto.iter().map(|(offset, _)| *offset).min().unwrap_or(0);
    let high = crypto.iter().map(|(o, d)| o + d.len()).max().unwrap_or(0);
    let most = header_len(high, high - low);
    for _ in 0..rng.gen_range(ADDED_CRYPTO_FRAMES) {
        if budget < most {
            break;
        }
        let index = rng.gen_range(0..crypto.len());
        let (offset, data) = crypto[index];
        if data.len() <= 1 {
            continue;
        }
        let (a, b) = data.split_at(rng.gen_range(1..data.len()));
        budget += header_len(offset, data.len());
        budget -= header_len(offset, a.len()) + header_len(offset + a.len(), b.len());
        crypto[index] = (offset, a);
        crypto.push((offset + a.len(), b));
    }

    let mut frames: Vec<_> = crypto
        .into_iter()
        .map(|(offset, data)| Frame::Crypto(offset, data))
        .collect();
    let pings = rng.gen_range(PING_FRAMES).min(budget);
    frames.extend((0..pings).map(|_| Frame::Ping));
    budget -= pings;
    // `spreadPadding`: every position takes a uniform share of what is left.
    for _ in 0..frames.len() {
        let run = rng.gen_range(0..=budget);
        if run > 0 {
            frames.push(Frame::Padding(run));
        }
        budget -= run;
    }
    if budget > 0 {
        frames.push(Frame::Padding(budget));
    }
    frames.shuffle(rng);

    let mut out = Vec::with_capacity(room);
    for frame in frames {
        match frame {
            Frame::Crypto(offset, data) => {
                out.push(0x06);
                put_varint(&mut out, offset);
                put_varint(&mut out, data.len());
                out.extend_from_slice(data);
            }
            Frame::Ping => out.push(0x01),
            Frame::Padding(len) => out.resize(out.len() + len, 0),
        }
    }
    debug_assert_eq!(out.len(), room);
    out
}

#[cfg(test)]
mod tests {
    use rand::{RngCore, SeedableRng, rngs::StdRng};

    use super::*;

    fn varint(bytes: &mut &[u8]) -> usize {
        let len = 1 << (bytes[0] >> 6);
        let mut value = usize::from(bytes[0] & 0x3f);
        for byte in &bytes[1..len] {
            value = value << 8 | usize::from(*byte);
        }
        *bytes = &bytes[len..];
        value
    }

    /// Writes the CRYPTO data to its place in `hello` and counts the CRYPTO and PING frames.
    fn read(mut payload: &[u8], hello: &mut [Option<u8>]) -> (usize, usize) {
        let (mut crypto, mut pings) = (0, 0);
        while let Some((&ty, rest)) = payload.split_first() {
            payload = rest;
            match ty {
                0 => {}
                1 => pings += 1,
                6 => {
                    crypto += 1;
                    let (offset, len) = (varint(&mut payload), varint(&mut payload));
                    for (at, byte) in payload[..len].iter().enumerate() {
                        assert_eq!(hello[offset + at].replace(*byte), None, "sent twice");
                    }
                    payload = &payload[len..];
                }
                _ => panic!("unexpected frame {ty}"),
            }
        }
        (crypto, pings)
    }

    #[test]
    fn every_hello_arrives_whole_in_full_packets() {
        let mut rng = StdRng::seed_from_u64(1);
        for len in (1..5000).chain([20_000]) {
            let mut hello = vec![0; len];
            rng.fill_bytes(&mut hello);
            let packets = initial_payloads(&hello, 1215, &mut rng);
            let mut seen = vec![None; len];
            for packet in &packets {
                assert_eq!(packet.len(), 1215);
                read(packet, &mut seen);
            }
            let seen: Vec<u8> = seen.into_iter().map(Option::unwrap).collect();
            assert!(seen == hello);
        }
    }

    #[test]
    fn a_large_hello_puts_its_head_and_tail_first() {
        let mut rng = StdRng::seed_from_u64(2);
        let hello = vec![7; 1900];
        let mut layouts = std::collections::HashSet::new();
        for _ in 0..200 {
            let packets = initial_payloads(&hello, 1215, &mut rng);
            assert_eq!(packets.len(), 2);
            let mut first = vec![None; hello.len()];
            let (crypto, pings) = read(&packets[0], &mut first);
            assert!(crypto > 2 && pings >= 2);
            let head = first.iter().position(Option::is_none).unwrap();
            assert!((55..87).contains(&head));
            assert!(first[hello.len() - 1].is_some());
            // Both packets carry about the same.
            let carried = first.iter().flatten().count();
            assert!((900..1000).contains(&carried), "{carried}");
            layouts.insert(packets);
        }
        assert_eq!(layouts.len(), 200);
    }
}
