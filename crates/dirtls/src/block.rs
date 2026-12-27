//! A cipher over a whole block: a change of any bit changes all of it.
//! Four Feistel rounds of HMAC-SHA512.
use hmac::{Hmac, Mac};
use sha2::Sha512;

const ROUNDS: u8 = 4;

fn round(key: &[u8; 32], tweak: &[u8], round: u8, from: &[u8], into: &mut [u8]) {
    let mut mac = Hmac::<Sha512>::new_from_slice(key).expect("HMAC takes any key");
    mac.update(&[round, tweak.len() as u8]);
    mac.update(tweak);
    mac.update(from);
    let mask = mac.finalize().into_bytes();
    assert!(into.len() <= mask.len());
    for (byte, mask) in into.iter_mut().zip(mask) {
        *byte ^= mask;
    }
}

fn run(key: &[u8; 32], tweak: &[u8], data: &mut [u8], rounds: impl Iterator<Item = u8>) {
    let (left, right) = data.split_at_mut(data.len() / 2);
    for i in rounds {
        if i % 2 == 0 {
            round(key, tweak, i, left, right);
        } else {
            round(key, tweak, i, right, left);
        }
    }
}

pub(crate) fn encrypt(key: &[u8; 32], tweak: &[u8], data: &mut [u8]) {
    run(key, tweak, data, 0..ROUNDS);
}

pub(crate) fn decrypt(key: &[u8; 32], tweak: &[u8], data: &mut [u8]) {
    run(key, tweak, data, (0..ROUNDS).rev());
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn any_changed_bit_changes_the_whole_block() {
        for len in [29, 32, 61, 64] {
            let plain: Vec<u8> = (0..len as u8).collect();
            let mut sealed = plain.clone();
            encrypt(&[1; 32], b"tweak", &mut sealed);
            let mut opened = sealed.clone();
            decrypt(&[1; 32], b"tweak", &mut opened);
            assert_eq!(opened, plain);
            for bit in 0..len * 8 {
                let mut changed = sealed.clone();
                changed[bit / 8] ^= 1 << (bit % 8);
                decrypt(&[1; 32], b"tweak", &mut changed);
                let same = changed.iter().zip(&plain).filter(|(a, b)| a == b).count();
                assert!(same < 6, "bit {bit} of {len} left {same} bytes");
            }
            for (key, tweak) in [([2; 32], &b"tweak"[..]), ([1; 32], b"other")] {
                let mut opened = sealed.clone();
                decrypt(&key, tweak, &mut opened);
                assert_ne!(opened, plain);
            }
        }
    }
}
