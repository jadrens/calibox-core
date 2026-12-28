// SPDX-License-Identifier: GPL-3.0-or-later
// Ported from github.com/SUDOKU-ASCII/tsudoku/sudoku/padder.go (GPL-3.0).

#[derive(Clone, Copy, Debug)]
pub struct Padder {
    pub(crate) due: i64,
    pub(crate) u: i64,
    pub(crate) inv: i64,
    pub(crate) rate: i64,
}

impl Padder {
    pub fn new(rate: f64, x: u64) -> Self {
        let clamped = if rate.is_nan() {
            0.0
        } else {
            rate.clamp(0.0, 1.0)
        };
        let rate_fp = (clamped * 65536.0 + 0.5) as i64;
        let inv = if rate_fp > 0 {
            ((1i64 << 32) + rate_fp - 1) / rate_fp
        } else {
            0
        };
        let u = 1 + ((x >> 48) as i64);
        Self {
            due: u * inv,
            u,
            inv,
            rate: rate_fp,
        }
    }

    #[inline]
    pub fn gap(self) -> usize {
        if self.inv == 0 {
            usize::MAX
        } else {
            ((self.due.max(0) + (1i64 << 32) - 1) >> 32) as usize
        }
    }

    #[inline]
    pub fn passed(mut self, n: usize) -> Self {
        self.due -= (n as i64) << 32;
        self
    }

    #[inline]
    pub fn spent(mut self, x: u64) -> Self {
        let u = 1 + ((x >> 48) as i64);
        let next_due = self.due + (((1i64 << 16) + u - self.u) * self.inv);
        let cap_due = ((1i64 << 16) + u) * self.inv;
        self.due = next_due.min(cap_due);
        self.u = u;
        self
    }
}
