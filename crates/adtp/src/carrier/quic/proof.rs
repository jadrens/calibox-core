//! The first destination connection ID of a client, which is random in every QUIC connection.
//!
//! Ours is a block cipher under a key from the PSK, over the time and a random number. Without the
//! PSK it cannot be told from random bytes. With it, every datagram of an opening shows whose it
//! is, whichever arrives first, and how old it is.

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use aes::Aes128;
use aes::cipher::{BlockEncrypt, KeyInit};
use rand::RngCore;

use super::Cid;

const TICKS_PER_SECOND: i64 = 16;
/// The low half: zero bits that make the check, then random ones.
const RANDOM_BITS: u32 = 22;
/// Enough for a strong pseudorandom permutation (Luby and Rackoff).
const ROUNDS: u8 = 4;

/// Wall-clock time in sixteenths of a second.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(super) struct Ticks(pub(super) i64);

impl Ticks {
    pub(super) fn now() -> Self {
        Self::of(
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default(),
        )
    }

    pub(super) const fn of(duration: Duration) -> Self {
        let part = duration.subsec_nanos() as i64 * TICKS_PER_SECOND / 1_000_000_000;
        Self(duration.as_secs() as i64 * TICKS_PER_SECOND + part)
    }

    pub(super) fn seconds(self) -> i64 {
        self.0 / TICKS_PER_SECOND
    }
}

pub(super) struct Proof(Aes128);

impl Proof {
    pub(super) fn new(psk: &[u8; 32]) -> Self {
        let key = blake3::derive_key("calibox adtp-udp-quic first connection id", psk);
        Self(Aes128::new_from_slice(&key[..16]).expect("16-byte key"))
    }

    fn round(&self, round: u8, half: u32) -> u32 {
        let mut block = aes::Block::default();
        block[0] = round;
        block[1..5].copy_from_slice(&half.to_be_bytes());
        self.0.encrypt_block(&mut block);
        u32::from_be_bytes([block[0], block[1], block[2], block[3]])
    }

    pub(super) fn mint(&self, now: Ticks, rng: &mut impl RngCore) -> Cid {
        let (mut a, mut b) = (now.0 as u32, rng.next_u32() >> (32 - RANDOM_BITS));
        for round in 0..ROUNDS {
            (a, b) = (b, a ^ self.round(round, b));
        }
        Cid::from((u64::from(a) << 32 | u64::from(b)).to_be_bytes())
    }

    /// When a connection ID was minted, or `None` if it was not under this key. Only 32 bits of the
    /// time travel, so the answer is the moment closest to `now`.
    pub(super) fn read(&self, cid: &[u8], now: Ticks) -> Option<Ticks> {
        let raw: [u8; 8] = cid.try_into().ok()?;
        let cid = u64::from_be_bytes(raw);
        let (mut a, mut b) = ((cid >> 32) as u32, cid as u32);
        for round in (0..ROUNDS).rev() {
            (a, b) = (b ^ self.round(round, a), a);
        }
        let age = (now.0 as u32).wrapping_sub(a) as i32;
        (b >> RANDOM_BITS == 0).then_some(Ticks(now.0 - i64::from(age)))
    }
}

#[cfg(test)]
mod tests {
    use rand::SeedableRng;
    use rand::rngs::StdRng;

    use super::*;

    #[test]
    fn only_the_key_tells_when_an_id_was_minted() {
        let mut rng = StdRng::seed_from_u64(41);
        let (ours, other) = (Proof::new(&[1; 32]), Proof::new(&[2; 32]));
        let now = Ticks::of(Duration::from_millis(1_790_000_000_500));
        for age in [-10_000, -1, 0, 1, 100_000] {
            let cid = ours.mint(Ticks(now.0 - age), &mut rng);
            assert_eq!(ours.read(&cid, now), Some(Ticks(now.0 - age)));
        }
        let taken = (0..100_000)
            .filter(|_| {
                let cid = ours.mint(now, &mut rng);
                other.read(&cid, now).is_some()
            })
            .count();
        // One in 1024 passes the check, with a random time.
        assert!((40..200).contains(&taken), "{taken}");
    }

    #[test]
    fn ids_of_one_moment_look_random() {
        const N: usize = 1 << 16;
        let mut rng = StdRng::seed_from_u64(43);
        let proof = Proof::new(&[3; 32]);
        let mut counts = [[0usize; 256]; 8];
        for _ in 0..N {
            for (count, &byte) in counts
                .iter_mut()
                .zip(proof.mint(Ticks(1 << 30), &mut rng).as_slice())
            {
                count[usize::from(byte)] += 1;
            }
        }
        for count in counts.iter().flatten() {
            assert!((N / 256 - 100..N / 256 + 100).contains(count), "{count}");
        }
    }
}
