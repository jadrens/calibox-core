// SPDX-License-Identifier: GPL-3.0-or-later
// Ported from github.com/SUDOKU-ASCII/tsudoku/sudoku/packed.go (GPL-3.0).

use anyhow::{Result, bail, ensure};
use rand::RngCore;
use rand::rngs::StdRng;

use super::grid::GRID_COUNT;
use super::layout::{Layout, le40, number, ranks};
use super::padder::Padder;
use super::stream::Stream;
use crate::crypto::{below, new_rng};

pub const EPOCH_SYMBOLS: usize = 1 << 14;
const CHUNK: usize = 256;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Dir {
    Up,
    Down,
}

#[derive(Clone, Copy)]
pub struct Keys<'a> {
    pub up: &'a [u8],
    pub down: &'a [u8],
}

impl<'a> Keys<'a> {
    pub fn of(self, dir: Dir) -> &'a [u8] {
        match dir {
            Dir::Up => self.up,
            Dir::Down => self.down,
        }
    }

    pub fn mapping(self, dir: Dir, prefix: &str) -> [u16; GRID_COUNT] {
        let suffix = match dir {
            Dir::Up => " up",
            Dir::Down => " down",
        };
        let label = format!("{prefix}{suffix}");
        let mut grid = [0u16; GRID_COUNT];
        for (i, g) in Stream::new(self.of(dir), &label)
            .perm(GRID_COUNT)
            .into_iter()
            .enumerate()
        {
            grid[i] = g as u16;
        }
        grid
    }

    pub(crate) fn templates(self, dir: Dir, prefix: &str) -> TemplateDraw {
        let label = format!("{prefix} templates");
        TemplateDraw {
            stream: Stream::new(self.up, &label),
            dir,
        }
    }
}

pub(crate) struct TemplateDraw {
    stream: Stream,
    dir: Dir,
}

impl TemplateDraw {
    pub(crate) fn next(&mut self) -> usize {
        let up = self.stream.intn(32);
        let down = (up + 1 + self.stream.intn(31)) % 32;
        match self.dir {
            Dir::Up => up,
            Dir::Down => down,
        }
    }
}

pub struct PackedEncoder {
    grid: [u16; GRID_COUNT],
    ts: TemplateDraw,
    layout: Layout,
    enc: [u16; 256],
    pool: [u16; 768],
    pads: usize,
    left: usize,
    rng: StdRng,
    pd: Padder,
}

impl PackedEncoder {
    pub fn new(keys: Keys<'_>, dir: Dir, layout: Layout, padding_rate: f64) -> Self {
        let mut rng = new_rng();
        let x = rng.next_u64();
        let mut enc = Self {
            grid: keys.mapping(dir, "tsudoku packed"),
            ts: keys.templates(dir, "tsudoku packed"),
            layout,
            enc: [0u16; 256],
            pool: [0u16; 768],
            pads: 0,
            left: 0,
            rng,
            pd: Padder::new(padding_rate, x),
        };
        enc.rotate();
        enc
    }

    fn rotate(&mut self) {
        let t = self.ts.next();
        let sym = self.layout.symbols(t);
        for (b, &g) in self.grid[..256].iter().enumerate() {
            self.enc[b] = sym[g as usize];
        }
        let non_grid = self.layout.non_grid(t);
        self.pool[..non_grid.len()].copy_from_slice(non_grid);
        for (i, &g) in self.grid[256..].iter().enumerate() {
            self.pool[non_grid.len() + i] = sym[g as usize];
        }
        self.pads = non_grid.len() + 32;
        self.left = EPOCH_SYMBOLS;
    }

    pub fn append(&mut self, dst: &mut Vec<u8>, p: &[u8]) {
        self.append_with_tail(dst, p, 0);
    }

    pub fn append_blurred(&mut self, dst: &mut Vec<u8>, p: &[u8]) {
        if p.is_empty() {
            return;
        }
        let x = self.rng.next_u64();
        self.append_with_tail(dst, p, (x >> 56) as usize);
    }

    fn append_with_tail(&mut self, dst: &mut Vec<u8>, mut p: &[u8], tail: usize) {
        let est = p.len() + tail + (((p.len() as i64) * self.pd.rate) >> 16) as usize + 6;
        dst.reserve(est.div_ceil(4) * 5);

        while self.pd.rate == 0 && p.len() >= 4 {
            let k = p.len().min(self.left) & !3;
            if k == 0 {
                break;
            }
            self.layout.encode_whole_groups(dst, &p[..k], &self.enc);
            p = &p[k..];
            self.left -= k;
            if self.left == 0 {
                self.rotate();
            }
        }

        let mut sym = [0u16; CHUNK];
        let mut tail_rem = tail as isize;
        while !p.is_empty() || tail_rem > 0 {
            let limit = CHUNK.min(self.left);
            let mut before = [0u8; CHUNK];
            let mut n;
            let mut m = 0usize;
            let mut at = 0usize;
            loop {
                n = p.len().min(limit - m);
                let k = at + self.pd.gap().min(n - at);
                let align_or_tail = n == p.len()
                    && (!(n + m).is_multiple_of(4) || (tail_rem > 0 && (n + m) < limit));
                if k >= n && !align_or_tail {
                    break;
                }
                if k == n {
                    tail_rem -= 1;
                }
                self.pd = self.pd.passed(k - at);
                at = k;
                let x = self.rng.next_u64();
                self.pd = self.pd.spent(x);
                sym[(k + m) & (CHUNK - 1)] = self.pool[below(x, self.pads)];
                if k < CHUNK {
                    before[k] = before[k].saturating_add(1);
                }
                m += 1;
            }
            self.pd = self.pd.passed(n - at);
            let mut shift = 0usize;
            for (j, &b) in p[..n].iter().enumerate() {
                shift += before[j] as usize;
                sym[(j + shift) & (CHUNK - 1)] = self.enc[b as usize];
            }
            p = &p[n..];
            self.layout.pack_symbols(dst, &sym[..n + m]);
            self.left -= n + m;
            if self.left == 0 {
                self.rotate();
            }
        }
    }
}

pub struct PackedDecoder {
    grid: [u16; GRID_COUNT],
    ts: TemplateDraw,
    layout: Layout,
    dec: [i16; 1024],
    left: usize,
}

impl PackedDecoder {
    pub fn new(keys: Keys<'_>, dir: Dir, layout: Layout) -> Self {
        let mut d = Self {
            grid: keys.mapping(dir, "tsudoku packed"),
            ts: keys.templates(dir, "tsudoku packed"),
            layout,
            dec: [-1i16; 1024],
            left: 0,
        };
        d.rotate();
        d
    }

    fn rotate(&mut self) {
        let t = self.ts.next();
        self.dec.fill(-1);
        let sym = self.layout.symbols(t);
        for (b, &g) in self.grid[..256].iter().enumerate() {
            self.dec[sym[g as usize] as usize] = b as i16;
        }
        self.left = EPOCH_SYMBOLS;
    }

    /// Decodes whole 5-byte groups from `src` (`src.len()` must be a multiple of 5)
    /// into `dst` (which must have capacity `>= src.len() / 5 * 4`).
    pub fn decode(&mut self, dst: &mut [u8], src: &[u8]) -> Result<usize> {
        ensure!(
            src.len().is_multiple_of(5),
            "sudoku: non-group-aligned packed input"
        );
        ensure!(
            dst.len() >= (src.len() / 5) * 4,
            "sudoku: destination buffer too small"
        );
        match self.layout {
            Layout::Dense => Ok(self.decode_dense(dst, src)),
            Layout::LowEntropy => self.decode_low(dst, src),
        }
    }

    fn decode_dense(&mut self, dst: &mut [u8], mut src: &[u8]) -> usize {
        let mut j = 0usize;
        while src.len() >= 5 {
            let x = le40(&src[..5]);
            src = &src[5..];
            for shift in [0, 10, 20, 30] {
                let v = self.dec[((x >> shift) & 1023) as usize];
                if v >= 0 {
                    dst[j] = v as u8;
                    j += 1;
                }
            }
            self.left -= 4;
            if self.left == 0 {
                self.rotate();
            }
        }
        j
    }

    fn decode_low(&mut self, dst: &mut [u8], mut src: &[u8]) -> Result<usize> {
        let mut j = 0usize;
        while src.len() >= 5 {
            let (v, digits) = number(&src[..5]);
            let Some((s0, s1, s2, s3)) = ranks(v, digits) else {
                bail!("sudoku: malformed group");
            };
            src = &src[5..];
            for s in [s0, s1, s2, s3] {
                let val = self.dec[s & 1023];
                if val >= 0 {
                    dst[j] = val as u8;
                    j += 1;
                }
            }
            self.left -= 4;
            if self.left == 0 {
                self.rotate();
            }
        }
        Ok(j)
    }
}
