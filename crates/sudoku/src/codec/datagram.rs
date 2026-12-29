// SPDX-License-Identifier: GPL-3.0-or-later
// Ported from github.com/SUDOKU-ASCII/tsudoku/sudoku/datagram.go (GPL-3.0).

use std::sync::Arc;

use anyhow::{Result, bail, ensure};
use rand::RngCore;
use rand::rngs::StdRng;

use super::grid::GRID_COUNT;
use super::layout::{Layout, base93, group_via, le40, number, ranks};
use super::packed::{Dir, Keys};
use super::padder::Padder;
use crate::crypto::{below, new_rng};

#[derive(Clone)]
pub struct Datagrams {
    grid: [u16; GRID_COUNT],
    byte_of: [i16; GRID_COUNT + 1],
    base: usize,
    sel: [usize; 256],
    layout: Layout,
}

impl Datagrams {
    pub fn new(keys: Keys<'_>, dir: Dir, layout: Layout) -> Self {
        let grid = keys.mapping(dir, "tsudoku datagram");
        let mut byte_of = [-1i16; GRID_COUNT + 1];
        for (b, &g) in grid[..256].iter().enumerate() {
            byte_of[g as usize] = b as i16;
        }
        let mut ts = keys.templates(dir, "tsudoku datagram");
        let base = ts.next();
        let mut sel = [0usize; 256];
        for slot in &mut sel {
            *slot = ts.next();
        }
        Self {
            grid,
            byte_of,
            base,
            sel,
            layout,
        }
    }

    pub fn encoder(self: &Arc<Self>, padding_rate: f64) -> DatagramEncoder {
        let mut rng = new_rng();
        let x = rng.next_u64();
        DatagramEncoder {
            tables: Arc::clone(self),
            rng,
            pd: Padder::new(padding_rate, x),
        }
    }

    pub fn decode(&self, dst: &mut [u8], src: &[u8]) -> Result<usize> {
        if src.is_empty() || !src.len().is_multiple_of(5) {
            bail!("sudoku: bad datagram");
        }
        ensure!(
            dst.len() + 1 >= (src.len() / 5) * 4,
            "sudoku: datagram output buffer too small"
        );
        let (s0, s1, s2, s3) = match self.layout {
            Layout::Dense => {
                let x = le40(&src[..5]);
                (
                    (x & 1023) as usize,
                    ((x >> 10) & 1023) as usize,
                    ((x >> 20) & 1023) as usize,
                    ((x >> 30) & 1023) as usize,
                )
            }
            Layout::LowEntropy => {
                let (v, digits) = number(&src[..5]);
                let Some(rs) = ranks(v, digits) else {
                    bail!("sudoku: bad datagram");
                };
                rs
            }
        };
        let base_grid = self.layout.grids(self.base)[s0 & 1023] as usize;
        let sel = self.byte_of[base_grid];
        if sel < 0 {
            bail!("sudoku: bad datagram");
        }
        let tab = self.layout.grids(self.sel[sel as usize]);
        let mut j = 0usize;
        for s in [s1, s2, s3] {
            let v = self.byte_of[tab[s & 1023] as usize];
            if v >= 0 {
                dst[j] = v as u8;
                j += 1;
            }
        }
        let mut rest = &src[5..];
        match self.layout {
            Layout::Dense => {
                while rest.len() >= 5 {
                    let x = le40(&rest[..5]);
                    rest = &rest[5..];
                    for shift in [0, 10, 20, 30] {
                        let v = self.byte_of[tab[((x >> shift) & 1023) as usize] as usize];
                        if v >= 0 {
                            dst[j] = v as u8;
                            j += 1;
                        }
                    }
                }
            }
            Layout::LowEntropy => {
                while rest.len() >= 5 {
                    let (v, digits) = number(&rest[..5]);
                    let Some((r0, r1, r2, r3)) = ranks(v, digits) else {
                        bail!("sudoku: bad datagram");
                    };
                    rest = &rest[5..];
                    for r in [r0, r1, r2, r3] {
                        let val = self.byte_of[tab[r & 1023] as usize];
                        if val >= 0 {
                            dst[j] = val as u8;
                            j += 1;
                        }
                    }
                }
            }
        }
        Ok(j)
    }
}

pub struct DatagramEncoder {
    tables: Arc<Datagrams>,
    rng: StdRng,
    pd: Padder,
}

impl DatagramEncoder {
    pub fn append(&mut self, dst: &mut Vec<u8>, mut p: &[u8]) {
        let d = &*self.tables;
        let l = d.layout;
        let x = self.rng.next_u64();
        let sel_byte = (x & 0xff) as usize;
        let t = d.sel[sel_byte];
        let proj = l.symbols(t);
        let grid = &d.grid;
        let pads = l.non_grid(t);

        let est = 7 + p.len() + (((p.len() as i64) * self.pd.rate) >> 16) as usize;
        dst.reserve(est.div_ceil(4) * 5);

        let mut acc = l.symbols(d.base)[grid[sel_byte] as usize] as u64;
        let mut m = 1usize;

        loop {
            let k = self.pd.gap().min(p.len());
            self.pd = self.pd.passed(k);
            let mut q = &p[..k];
            p = &p[k..];

            while m != 0 && !q.is_empty() {
                acc |= (proj[grid[q[0] as usize] as usize] as u64) << (10 * m);
                q = &q[1..];
                m += 1;
                if m == 4 {
                    let out = if l == Layout::Dense { acc } else { base93(acc) };
                    dst.extend_from_slice(&out.to_le_bytes()[..5]);
                    acc = 0;
                    m = 0;
                }
            }
            while q.len() >= 4 {
                let g = group_via(grid, proj, &q[..4]);
                let out = if l == Layout::Dense { g } else { base93(g) };
                dst.extend_from_slice(&out.to_le_bytes()[..5]);
                q = &q[4..];
            }
            for &b in q {
                acc |= (proj[grid[b as usize] as usize] as u64) << (10 * m);
                m += 1;
            }
            if p.is_empty() && m == 0 {
                break;
            }

            let rx = self.rng.next_u64();
            self.pd = self.pd.spent(rx);
            let idx = below(rx, pads.len() + 32);
            let s = if idx < pads.len() {
                pads[idx]
            } else {
                proj[grid[256 + idx - pads.len()] as usize]
            };
            acc |= (s as u64) << (10 * m);
            m += 1;
            if m == 4 {
                let out = if l == Layout::Dense { acc } else { base93(acc) };
                dst.extend_from_slice(&out.to_le_bytes()[..5]);
                acc = 0;
                m = 0;
            }
        }
    }
}
