// SPDX-License-Identifier: GPL-3.0-or-later
// Ported from github.com/SUDOKU-ASCII/tsudoku/session/packet.go (GPL-3.0).

use std::collections::HashMap;
use std::sync::Arc;

use parking_lot::Mutex;

use crate::codec::{DatagramEncoder, Datagrams, Dir, Keys, Layout};

pub const MAX_PACKET: usize = 1400;
const MAX_FRAGS: usize = 15;
const MAX_PENDING: usize = 32;

struct TxState {
    enc: DatagramEncoder,
    id: u16,
    plain: Vec<u8>,
}

struct PartialMsg {
    parts: [Vec<u8>; MAX_FRAGS],
    have: u16,
    count: usize,
}

impl PartialMsg {
    fn new(count: usize) -> Self {
        Self {
            parts: std::array::from_fn(|_| Vec::new()),
            have: 0,
            count,
        }
    }
}

struct RxState {
    dec: Option<Arc<Datagrams>>,
    pending: HashMap<u16, PartialMsg>,
    secret: Option<[u8; 32]>,
}

pub struct Packets {
    room: usize,
    tx: Mutex<TxState>,
    rx: Mutex<RxState>,
}

impl Packets {
    pub fn new_client(c2s: &[u8; 32], layout: Layout, rate: f64) -> Self {
        let clamped = if rate.is_nan() {
            0.0
        } else {
            rate.clamp(0.0, 1.0)
        };
        let tx_tables = Arc::new(Datagrams::new(
            Keys {
                up: c2s,
                down: &[0u8; 32],
            },
            Dir::Up,
            layout,
        ));
        let room = (((MAX_PACKET / 5 * 4 - 7) as f64) / (1.0 + clamped)) as usize;
        Self {
            room: room.max(16),
            tx: Mutex::new(TxState {
                enc: tx_tables.encoder(clamped),
                id: 0,
                plain: Vec::with_capacity(MAX_PACKET),
            }),
            rx: Mutex::new(RxState {
                dec: None,
                pending: HashMap::new(),
                secret: None,
            }),
        }
    }

    pub fn activate_client_rx(
        &self,
        c2s: &[u8; 32],
        s2c: &[u8; 32],
        export: [u8; 32],
        layout: Layout,
    ) {
        let dec = Arc::new(Datagrams::new(
            Keys { up: c2s, down: s2c },
            Dir::Down,
            layout,
        ));
        let mut rx = self.rx.lock();
        rx.dec = Some(dec);
        rx.secret = Some(export);
    }

    pub fn new_server(
        c2s: &[u8; 32],
        s2c: &[u8; 32],
        export: [u8; 32],
        layout: Layout,
        rate: f64,
    ) -> Self {
        let clamped = if rate.is_nan() {
            0.0
        } else {
            rate.clamp(0.0, 1.0)
        };
        let keys = Keys { up: c2s, down: s2c };
        let tx_tables = Arc::new(Datagrams::new(keys, Dir::Down, layout));
        let rx_tables = Arc::new(Datagrams::new(keys, Dir::Up, layout));
        let room = (((MAX_PACKET / 5 * 4 - 7) as f64) / (1.0 + clamped)) as usize;
        Self {
            room: room.max(16),
            tx: Mutex::new(TxState {
                enc: tx_tables.encoder(clamped),
                id: 0,
                plain: Vec::with_capacity(MAX_PACKET),
            }),
            rx: Mutex::new(RxState {
                dec: Some(rx_tables),
                pending: HashMap::new(),
                secret: Some(export),
            }),
        }
    }

    pub fn secret(&self) -> Option<[u8; 32]> {
        self.rx.lock().secret
    }

    pub fn encode(&self, msg: &[u8]) -> Vec<Vec<u8>> {
        if msg.is_empty() {
            return Vec::new();
        }
        let mut tx = self.tx.lock();
        let TxState { enc, id, plain } = &mut *tx;
        let mut out = Vec::new();
        if msg.len() < self.room {
            plain.clear();
            plain.push(0);
            plain.extend_from_slice(msg);
            let mut wire = Vec::new();
            enc.append(&mut wire, plain);
            out.push(wire);
            return out;
        }
        let max_piece = self.room.saturating_sub(3);
        if max_piece == 0 {
            return out;
        }
        let n = msg.len().div_ceil(max_piece);
        if n > MAX_FRAGS {
            return out;
        }
        let piece = msg.len().div_ceil(n);
        *id = id.wrapping_add(1);
        let msg_id = *id;
        out.reserve(n);
        for i in 0..n {
            let start = i * piece;
            let end = ((i + 1) * piece).min(msg.len());
            plain.clear();
            plain.push(((n << 4) | i) as u8);
            plain.extend_from_slice(&msg_id.to_be_bytes());
            plain.extend_from_slice(&msg[start..end]);
            let mut wire = Vec::new();
            enc.append(&mut wire, plain);
            out.push(wire);
        }
        out
    }

    pub fn decode(&self, pkt: &[u8]) -> Option<Vec<u8>> {
        if pkt.is_empty() || !pkt.len().is_multiple_of(5) || pkt.len() > 65_535 {
            return None;
        }
        let mut rx = self.rx.lock();
        let dec = rx.dec.as_ref()?.clone();
        let mut plain = vec![0u8; (pkt.len() / 5) * 4];
        let n = dec.decode(&mut plain, pkt).ok()?;
        if n == 0 {
            return None;
        }
        let b = &plain[..n];
        if b[0] == 0 {
            if b.len() <= 1 {
                return None;
            }
            return Some(b[1..].to_vec());
        }
        let count = (b[0] >> 4) as usize;
        let idx = (b[0] & 15) as usize;
        if !(2..=MAX_FRAGS).contains(&count) || idx >= count || b.len() < 3 {
            return None;
        }
        let id = u16::from_be_bytes([b[1], b[2]]);
        let reset_entry = rx.pending.get(&id).is_none_or(|m| m.count != count);
        if reset_entry {
            rx.pending.remove(&id.wrapping_sub(MAX_PENDING as u16));
            if rx.pending.len() >= MAX_PENDING {
                rx.pending.clear();
            }
            rx.pending.insert(id, PartialMsg::new(count));
        }
        let entry = rx.pending.get_mut(&id)?;
        let bit = 1u16 << idx;
        if (entry.have & bit) != 0 {
            return None;
        }
        entry.parts[idx].clear();
        entry.parts[idx].extend_from_slice(&b[3..]);
        entry.have |= bit;
        if entry.have != ((1u16 << count) - 1) {
            return None;
        }
        let completed = rx.pending.remove(&id)?;
        let total_len: usize = completed.parts[..count].iter().map(Vec::len).sum();
        if total_len == 0 {
            return None;
        }
        let mut full = Vec::with_capacity(total_len);
        for part in &completed.parts[..count] {
            full.extend_from_slice(part);
        }
        Some(full)
    }
}
