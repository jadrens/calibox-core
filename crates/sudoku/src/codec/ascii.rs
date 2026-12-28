// SPDX-License-Identifier: GPL-3.0-or-later
// Ported from github.com/SUDOKU-ASCII/tsudoku/sudoku/ascii.go (GPL-3.0).

use std::collections::HashMap;
use std::sync::OnceLock;

use anyhow::{Result, bail};
use rand::RngCore;
use rand::rngs::StdRng;

use super::grid::{GRID_COUNT, Grid, grids};
use super::layout::Layout;
use super::padder::Padder;
use super::stream::Stream;
use crate::crypto::{below, new_rng};

const IS_PAD: u8 = 64;
const NOT_HINT: u8 = 0xff;
const PUZZLE_COUNT: usize = 25728;

struct HintSet {
    hint: [u8; 64],
    pad: [u8; 32],
    of: [u8; 256],
}

#[derive(Clone, Copy, Default)]
struct GridSet([u64; 5]);

impl GridSet {
    #[inline]
    fn and(self, other: &Self) -> Self {
        Self([
            self.0[0] & other.0[0],
            self.0[1] & other.0[1],
            self.0[2] & other.0[2],
            self.0[3] & other.0[3],
            self.0[4] & other.0[4],
        ])
    }

    #[inline]
    fn count(&self) -> u32 {
        self.0.iter().map(|w| w.count_ones()).sum()
    }
}

struct AsciiStatic {
    hint_sets: [HintSet; 2],
    hint_grids: [GridSet; 64],
    puzzles: Vec<u32>,
    puzzle_start: [u32; GRID_COUNT + 1],
}

static STATIC: OnceLock<AsciiStatic> = OnceLock::new();

fn ascii_static() -> &'static AsciiStatic {
    STATIC.get_or_init(|| {
        let mut hint_sets = [
            HintSet {
                hint: [0; 64],
                pad: [0; 32],
                of: [NOT_HINT; 256],
            },
            HintSet {
                hint: [0; 64],
                pad: [0; 32],
                of: [NOT_HINT; 256],
            },
        ];
        for (l, hs) in hint_sets.iter_mut().enumerate() {
            for i in 0..64usize {
                let cell = (i >> 2) as u8;
                let v = (i & 3) as u8;
                if l == 0 {
                    hs.hint[i] = 0x40 | (v << 4) | cell;
                    hs.pad[i & 31] = 0x20 | ((i & 31) as u8);
                } else {
                    hs.hint[i] = (v << 5) | cell;
                    hs.pad[i & 31] = (0x10u8 << (3 * ((i >> 3) & 1))) | ((i & 7) as u8);
                }
            }
            for (i, &b) in hs.hint.iter().enumerate() {
                hs.of[b as usize] = i as u8;
            }
            for &b in &hs.pad {
                hs.of[b as usize] = IS_PAD;
            }
        }
        hint_sets[0].hint[63] = b'\n';
        hint_sets[0].of[b'\n' as usize] = 63;

        let gs = grids();
        let mut hint_grids = [GridSet::default(); 64];
        for (gi, grid) in gs.iter().enumerate() {
            for (c, &v) in grid.iter().enumerate() {
                hint_grids[(c << 2) | (v as usize)].0[gi >> 6] |= 1u64 << (gi & 63);
            }
        }

        let mut quads_by_class: HashMap<Grid, Vec<u16>> = HashMap::with_capacity(12);
        let mut puzzles = Vec::with_capacity(PUZZLE_COUNT);
        let mut puzzle_start = [0u32; GRID_COUNT + 1];

        for (gi, grid) in gs.iter().enumerate() {
            let mut name = [0u8; 4];
            for (i, &v) in grid[..4].iter().enumerate() {
                name[v as usize] = i as u8;
            }
            let mut key = [0u8; 16];
            for (c, &v) in grid.iter().enumerate() {
                key[c] = name[v as usize];
            }
            let qs = quads_by_class
                .entry(key)
                .or_insert_with(|| quads_of(grid, &hint_grids));
            puzzle_start[gi] = puzzles.len() as u32;
            for &q in qs.iter() {
                let mut p = 0u32;
                for i in 0..4u32 {
                    let c = ((q >> (4 * i)) & 15) as usize;
                    let hv = ((c as u32) << 2) | (grid[c] as u32);
                    p |= hv << (8 * i);
                }
                puzzles.push(p);
            }
        }
        puzzle_start[GRID_COUNT] = puzzles.len() as u32;
        debug_assert_eq!(puzzles.len(), PUZZLE_COUNT);

        AsciiStatic {
            hint_sets,
            hint_grids,
            puzzles,
            puzzle_start,
        }
    })
}

fn quads_of(grid: &Grid, hint_grids: &[GridSet; 64]) -> Vec<u16> {
    let mut qs = Vec::new();
    for a in 0..16u8 {
        for b in (a + 1)..16u8 {
            for c in (b + 1)..16u8 {
                for d in (c + 1)..16u8 {
                    let mut s = hint_grids[((a as usize) << 2) | (grid[a as usize] as usize)];
                    for x in [b, c, d] {
                        s = s.and(&hint_grids[((x as usize) << 2) | (grid[x as usize] as usize)]);
                    }
                    if s.count() == 1 {
                        qs.push(
                            (a as u16) | ((b as u16) << 4) | ((c as u16) << 8) | ((d as u16) << 12),
                        );
                    }
                }
            }
        }
    }
    qs
}

pub fn layout_of(first_byte: u8) -> Layout {
    let st = ascii_static();
    if st.hint_sets[0].of[first_byte as usize] != NOT_HINT {
        Layout::Dense
    } else {
        Layout::LowEntropy
    }
}

#[derive(Clone)]
pub struct AsciiTable {
    grid: [u16; 256],
    byte_of: [i16; GRID_COUNT],
}

impl AsciiTable {
    pub fn new(key: &[u8], label: &str) -> Self {
        let mut grid = [0u16; 256];
        let mut byte_of = [-1i16; GRID_COUNT];
        let perm = Stream::new(key, label).perm(GRID_COUNT);
        for (b, &g) in perm[..256].iter().enumerate() {
            grid[b] = g as u16;
            byte_of[g] = b as i16;
        }
        Self { grid, byte_of }
    }

    pub fn encoder(&self, layout: Layout, padding_rate: f64) -> AsciiEncoder<'_> {
        let mut r = new_rng();
        let x = r.next_u64();
        AsciiEncoder {
            table: self,
            layout,
            lead: layout == Layout::LowEntropy,
            rng: r,
            pad: Padder::new(padding_rate, x),
        }
    }

    pub fn decoder(&self, layout: Layout) -> AsciiDecoder<'_> {
        AsciiDecoder {
            table: self,
            layout,
            set: GridSet::default(),
            hint: 0,
        }
    }
}

pub struct AsciiEncoder<'a> {
    table: &'a AsciiTable,
    layout: Layout,
    lead: bool,
    rng: StdRng,
    pad: Padder,
}

impl AsciiEncoder<'_> {
    pub fn append(&mut self, dst: &mut Vec<u8>, p: &[u8]) {
        let st = ascii_static();
        let hs = match self.layout {
            Layout::Dense => &st.hint_sets[0],
            Layout::LowEntropy => &st.hint_sets[1],
        };
        let start = dst.len();
        for &b in p {
            let g = self.table.grid[b as usize] as usize;
            let mut x = self.rng.next_u64();
            let lo = st.puzzle_start[g] as usize;
            let hi = st.puzzle_start[g + 1] as usize;
            let q = st.puzzles[lo + below(x, hi - lo)];
            let mut h = [
                hs.hint[(q & 63) as usize],
                hs.hint[((q >> 8) & 63) as usize],
                hs.hint[((q >> 16) & 63) as usize],
                hs.hint[((q >> 24) & 63) as usize],
            ];
            for i in (1..=3).rev() {
                let j = ((x & 0xff) as usize) % (i + 1);
                x >>= 8;
                h.swap(i, j);
            }
            for c in h {
                while self.pad.gap() == 0 {
                    let rx = self.rng.next_u64();
                    self.pad = self.pad.spent(rx);
                    dst.push(hs.pad[(rx & 31) as usize]);
                }
                self.pad = self.pad.passed(1);
                dst.push(c);
            }
        }
        if self.lead && dst.len() > start {
            self.lead = false;
            if layout_of(dst[start]) == Layout::Dense {
                let rx = self.rng.next_u64();
                dst.insert(start, hs.pad[(rx & 31) as usize]);
            }
        }
    }
}

pub struct AsciiDecoderState {
    layout: Layout,
    set: GridSet,
    hint: usize,
}

impl AsciiDecoderState {
    pub fn new(layout: Layout) -> Self {
        Self {
            layout,
            set: GridSet::default(),
            hint: 0,
        }
    }

    pub fn decode(
        &mut self,
        table: &AsciiTable,
        dst: &mut [u8],
        src: &[u8],
    ) -> Result<(usize, usize)> {
        let mut dec = AsciiDecoder {
            table,
            layout: self.layout,
            set: self.set,
            hint: self.hint,
        };
        let res = dec.decode(dst, src);
        self.set = dec.set;
        self.hint = dec.hint;
        res
    }
}

pub struct AsciiDecoder<'a> {
    table: &'a AsciiTable,
    layout: Layout,
    set: GridSet,
    hint: usize,
}

impl AsciiDecoder<'_> {
    pub fn decode(&mut self, dst: &mut [u8], src: &[u8]) -> Result<(usize, usize)> {
        let st = ascii_static();
        let of = match self.layout {
            Layout::Dense => &st.hint_sets[0].of,
            Layout::LowEntropy => &st.hint_sets[1].of,
        };
        let mut n = 0usize;
        let mut used = 0usize;
        while used < src.len() && n < dst.len() {
            let c = of[src[used] as usize];
            used += 1;
            if c == IS_PAD {
                continue;
            }
            if c == NOT_HINT {
                bail!("sudoku: malformed ASCII stream");
            }
            let h = &st.hint_grids[(c & 63) as usize];
            if self.hint == 0 {
                self.set = *h;
            } else {
                self.set = self.set.and(h);
            }
            self.hint += 1;
            if self.hint < 4 {
                continue;
            }
            self.hint = 0;
            let mut found: Option<usize> = None;
            for (wi, &w) in self.set.0.iter().enumerate() {
                if w != 0 {
                    if found.is_some() || (w & (w - 1)) != 0 {
                        bail!("sudoku: malformed ASCII stream");
                    }
                    found = Some((wi << 6) | (w.trailing_zeros() as usize));
                }
            }
            let Some(g) = found else {
                bail!("sudoku: malformed ASCII stream");
            };
            let byte_val = self.table.byte_of[g];
            if byte_val < 0 {
                bail!("sudoku: malformed ASCII stream");
            }
            dst[n] = byte_val as u8;
            n += 1;
        }
        Ok((n, used))
    }
}
