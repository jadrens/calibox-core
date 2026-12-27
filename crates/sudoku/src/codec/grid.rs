// SPDX-License-Identifier: GPL-3.0-or-later
// Ported from github.com/SUDOKU-ASCII/tsudoku/sudoku/grid.go (GPL-3.0).

use std::sync::OnceLock;

pub const GRID_COUNT: usize = 288;
pub type Grid = [u8; 16];

static GRIDS: OnceLock<[Grid; GRID_COUNT]> = OnceLock::new();

pub fn grids() -> &'static [Grid; GRID_COUNT] {
    GRIDS.get_or_init(enumerate_grids)
}

fn enumerate_grids() -> [Grid; GRID_COUNT] {
    let mut out = [[0u8; 16]; GRID_COUNT];
    let mut count = 0usize;
    let mut cur = [0u8; 16];
    fill(&mut cur, 0, &mut out, &mut count);
    debug_assert_eq!(count, GRID_COUNT);
    out
}

fn fill(g: &mut Grid, i: usize, out: &mut [Grid; GRID_COUNT], count: &mut usize) {
    if i == 16 {
        out[*count] = *g;
        *count += 1;
        return;
    }
    for v in 0..4u8 {
        if fits(g, i, v) {
            g[i] = v;
            fill(g, i + 1, out, count);
        }
    }
}

fn fits(g: &Grid, i: usize, v: u8) -> bool {
    let (r, c) = (i / 4, i % 4);
    for (k, &gv) in g[..i].iter().enumerate() {
        let (kr, kc) = (k / 4, k % 4);
        if gv == v && (kr == r || kc == c || (kr / 2 == r / 2 && kc / 2 == c / 2)) {
            return false;
        }
    }
    true
}
