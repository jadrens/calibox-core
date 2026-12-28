// SPDX-License-Identifier: GPL-3.0-or-later
// Ported from github.com/SUDOKU-ASCII/tsudoku/sudoku/stream.go (GPL-3.0).

use hmac::{Hmac, Mac};
use sha2::Sha256;

type HmacSha256 = Hmac<Sha256>;

pub struct Stream {
    key: [u8; 32],
    ctr: u64,
    buf: [u8; 32],
    off: usize,
}

impl Stream {
    pub fn new(key: &[u8], label: &str) -> Self {
        let mut mac = HmacSha256::new_from_slice(key).expect("HMAC accepts any key size");
        mac.update(label.as_bytes());
        let derived: [u8; 32] = mac.finalize().into_bytes().into();
        Self {
            key: derived,
            ctr: 0,
            buf: [0u8; 32],
            off: 32,
        }
    }

    pub fn next_u32(&mut self) -> u32 {
        if self.off == 32 {
            let mut mac = HmacSha256::new_from_slice(&self.key).expect("32-byte HMAC key");
            mac.update(&self.ctr.to_be_bytes());
            self.ctr += 1;
            self.buf = mac.finalize().into_bytes().into();
            self.off = 0;
        }
        let v = u32::from_be_bytes(self.buf[self.off..self.off + 4].try_into().unwrap());
        self.off += 4;
        v
    }

    pub fn intn(&mut self, n: usize) -> usize {
        debug_assert!(n > 0 && n <= u32::MAX as usize);
        let rem = (1u64 << 32) % (n as u64);
        let limit = (0u64.wrapping_sub(rem)) as u32;
        loop {
            let v = self.next_u32();
            if limit == 0 || v < limit {
                return (v as usize) % n;
            }
        }
    }

    pub fn perm(&mut self, n: usize) -> Vec<usize> {
        let mut p: Vec<usize> = (0..n).collect();
        for i in (1..n).rev() {
            let j = self.intn(i + 1);
            p.swap(i, j);
        }
        p
    }
}
