// SPDX-License-Identifier: GPL-3.0-or-later
// Ported from github.com/SUDOKU-ASCII/tsudoku/sudoku/layout.go and packed.go (GPL-3.0).

use std::sync::OnceLock;

use super::grid::{GRID_COUNT, Grid, grids};

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Layout {
    #[default]
    Dense,
    LowEntropy,
}

pub const TEMPLATES: [[u8; 5]; 32] = [
    [0, 1, 4, 10, 15],
    [0, 1, 4, 11, 14],
    [0, 1, 5, 10, 15],
    [0, 1, 5, 11, 14],
    [0, 4, 5, 10, 15],
    [0, 4, 5, 11, 14],
    [0, 5, 10, 11, 14],
    [0, 5, 10, 11, 15],
    [0, 5, 10, 14, 15],
    [0, 5, 11, 14, 15],
    [1, 4, 5, 10, 15],
    [1, 4, 5, 11, 14],
    [1, 4, 10, 11, 14],
    [1, 4, 10, 11, 15],
    [1, 4, 10, 14, 15],
    [1, 4, 11, 14, 15],
    [2, 3, 6, 8, 13],
    [2, 3, 6, 9, 12],
    [2, 3, 7, 8, 13],
    [2, 3, 7, 9, 12],
    [2, 6, 7, 8, 13],
    [2, 6, 7, 9, 12],
    [2, 7, 8, 9, 12],
    [2, 7, 8, 9, 13],
    [2, 7, 8, 12, 13],
    [2, 7, 9, 12, 13],
    [3, 6, 7, 8, 13],
    [3, 6, 7, 9, 12],
    [3, 6, 8, 9, 12],
    [3, 6, 8, 9, 13],
    [3, 6, 8, 12, 13],
    [3, 6, 9, 12, 13],
];

const fn build_alphabet() -> ([u8; 93], [u8; 256], [u16; 93 * 93]) {
    let mut alphabet = [0u8; 93];
    let mut digit = [0xffu8; 256];
    let mut n = 0usize;
    let mut b = 0usize;
    while b < 256 {
        if (b & 0x90) == 0 || (b & 0xf8) == 0x10 || (b & 0xf8) == 0x80 || (0x30 <= b && b <= 0x3c) {
            alphabet[n] = b as u8;
            digit[b] = n as u8;
            n += 1;
        }
        b += 1;
    }
    let mut pairs = [0u16; 93 * 93];
    let mut i = 0usize;
    while i < 93 * 93 {
        pairs[i] = (alphabet[i / 93] as u16) | ((alphabet[i % 93] as u16) << 8);
        i += 1;
    }
    (alphabet, digit, pairs)
}

const ALPHA_TABLES: ([u8; 93], [u8; 256], [u16; 93 * 93]) = build_alphabet();
pub const ALPHABET: [u8; 93] = ALPHA_TABLES.0;
const DIGIT: [u8; 256] = ALPHA_TABLES.1;
static PAIRS: [u16; 93 * 93] = ALPHA_TABLES.2;

const INV_93_P3: u64 = u64::MAX / (93 * 93 * 93) + 1;
const INV_288_P3: u64 = u64::MAX / (288 * 288 * 288) + 1;

pub struct TemplateTables {
    pub projected: [[u16; GRID_COUNT]; 32],
    pub non_grid: [[u16; 736]; 32],
    pub grid_of: [[u16; 1024]; 32],
    pub rank_of: [[u16; GRID_COUNT]; 32],
    pub ranked: [[u16; 1024]; 32],
}

static TABLES: OnceLock<Box<TemplateTables>> = OnceLock::new();

pub fn template_tables() -> &'static TemplateTables {
    TABLES.get_or_init(|| {
        let gs = grids();
        let mut t = Box::new(TemplateTables {
            projected: [[0u16; GRID_COUNT]; 32],
            non_grid: [[0u16; 736]; 32],
            grid_of: [[GRID_COUNT as u16; 1024]; 32],
            rank_of: [[0u16; GRID_COUNT]; 32],
            ranked: [[GRID_COUNT as u16; 1024]; 32],
        });
        for (ti, tmpl) in TEMPLATES.iter().enumerate() {
            for (gi, g) in gs.iter().enumerate() {
                let w = project(g, tmpl);
                t.projected[ti][gi] = w;
                t.grid_of[ti][w as usize] = gi as u16;
            }
            let mut ng = 0usize;
            let mut r = 0u16;
            for w in 0..1024usize {
                let gi = t.grid_of[ti][w];
                if gi == GRID_COUNT as u16 {
                    t.non_grid[ti][ng] = w as u16;
                    ng += 1;
                } else {
                    t.rank_of[ti][gi as usize] = r;
                    t.ranked[ti][r as usize] = gi;
                    r += 1;
                }
            }
            debug_assert_eq!(ng, 736);
            debug_assert_eq!(r, GRID_COUNT as u16);
        }
        t
    })
}

#[inline]
pub fn project(g: &Grid, t: &[u8; 5]) -> u16 {
    (g[t[0] as usize] as u16)
        | ((g[t[1] as usize] as u16) << 2)
        | ((g[t[2] as usize] as u16) << 4)
        | ((g[t[3] as usize] as u16) << 6)
        | ((g[t[4] as usize] as u16) << 8)
}

impl Layout {
    #[inline]
    pub fn symbols(self, t: usize) -> &'static [u16; GRID_COUNT] {
        let tabs = template_tables();
        match self {
            Self::Dense => &tabs.projected[t],
            Self::LowEntropy => &tabs.rank_of[t],
        }
    }

    #[inline]
    pub fn grids(self, t: usize) -> &'static [u16; 1024] {
        let tabs = template_tables();
        match self {
            Self::Dense => &tabs.grid_of[t],
            Self::LowEntropy => &tabs.ranked[t],
        }
    }

    #[inline]
    pub fn non_grid(self, t: usize) -> &'static [u16] {
        let tabs = template_tables();
        match self {
            Self::Dense => &tabs.non_grid[t],
            Self::LowEntropy => &[],
        }
    }

    #[inline]
    pub fn encode_whole_groups(self, dst: &mut Vec<u8>, mut p: &[u8], sym: &[u16; 256]) {
        match self {
            Self::Dense => {
                while p.len() >= 4 {
                    let g = group(sym, &p[..4]);
                    dst.extend_from_slice(&g.to_le_bytes()[..5]);
                    p = &p[4..];
                }
            }
            Self::LowEntropy => {
                while p.len() >= 4 {
                    let g = base93(group(sym, &p[..4]));
                    dst.extend_from_slice(&g.to_le_bytes()[..5]);
                    p = &p[4..];
                }
            }
        }
    }

    #[inline]
    pub fn pack_symbols(self, dst: &mut Vec<u8>, mut sym: &[u16]) {
        debug_assert_eq!(sym.len() % 4, 0);
        match self {
            Self::Dense => {
                while sym.len() >= 4 {
                    let g = group_of(&sym[..4]);
                    dst.extend_from_slice(&g.to_le_bytes()[..5]);
                    sym = &sym[4..];
                }
            }
            Self::LowEntropy => {
                while sym.len() >= 4 {
                    let g = base93(group_of(&sym[..4]));
                    dst.extend_from_slice(&g.to_le_bytes()[..5]);
                    sym = &sym[4..];
                }
            }
        }
    }
}

#[inline]
pub fn group(sym: &[u16; 256], p: &[u8]) -> u64 {
    (sym[p[0] as usize] as u64)
        | ((sym[p[1] as usize] as u64) << 10)
        | ((sym[p[2] as usize] as u64) << 20)
        | ((sym[p[3] as usize] as u64) << 30)
}

#[inline]
pub fn group_via(grid: &[u16; GRID_COUNT], sym: &[u16; GRID_COUNT], p: &[u8]) -> u64 {
    (sym[grid[p[0] as usize] as usize] as u64)
        | ((sym[grid[p[1] as usize] as usize] as u64) << 10)
        | ((sym[grid[p[2] as usize] as usize] as u64) << 20)
        | ((sym[grid[p[3] as usize] as usize] as u64) << 30)
}

#[inline]
pub fn group_of(sym: &[u16]) -> u64 {
    (sym[0] as u64) | ((sym[1] as u64) << 10) | ((sym[2] as u64) << 20) | ((sym[3] as u64) << 30)
}

#[inline]
pub fn le40(b: &[u8]) -> u64 {
    let lo = u32::from_le_bytes([b[0], b[1], b[2], b[3]]) as u64;
    lo | ((b[4] as u64) << 32)
}

#[inline]
fn mul64(a: u64, b: u64) -> (u64, u64) {
    let prod = (a as u128) * (b as u128);
    ((prod >> 64) as u64, prod as u64)
}

#[inline]
pub fn base93(g: u64) -> u64 {
    let v = (((g & 1023) * 288 + ((g >> 10) & 1023)) * (288 * 288))
        + (((g >> 20) & 1023) * 288)
        + (g >> 30);
    let (d01, f) = mul64(v, INV_93_P3);
    let (d2, f) = mul64(f, 93);
    let (d34, _) = mul64(f, 93 * 93);
    (PAIRS[d01 as usize] as u64)
        | ((ALPHABET[d2 as usize] as u64) << 16)
        | ((PAIRS[d34 as usize] as u64) << 24)
}

#[inline]
pub fn number(b: &[u8]) -> (u64, u8) {
    let d0 = DIGIT[b[0] as usize];
    let d1 = DIGIT[b[1] as usize];
    let d2 = DIGIT[b[2] as usize];
    let d3 = DIGIT[b[3] as usize];
    let d4 = DIGIT[b[4] as usize];
    let v = ((d0 as u64) * 93 + (d1 as u64)) * (93 * 93 * 93)
        + ((((d2 as u32) * 93 + (d3 as u32)) * 93 + (d4 as u32)) as u64);
    (v, d0 | d1 | d2 | d3 | d4)
}

#[inline]
pub fn ranks(v: u64, digits: u8) -> Option<(usize, usize, usize, usize)> {
    let (r0, f) = mul64(v, INV_288_P3);
    if digits >= 0x80 || r0 >= 288 {
        return None;
    }
    let (r1, f) = mul64(f, 288);
    let (r2, f) = mul64(f, 288);
    let (r3, _) = mul64(f, 288);
    Some((r0 as usize, r1 as usize, r2 as usize, r3 as usize))
}
