// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

//! Packet sizing, drop-window evasion, and self-calibration.
//!
//! Translates `AFK-in-RL/tsubasa`'s `sizing` and `internal/calib` packages.
//! All sizing arithmetic operates on wire bytes (the UDP payload length):
//!
//! - IPv4 total length = `wire + IPV4_UDP_HDR` (20 IPv4 + 8 UDP)
//! - UDP length        = `wire + 8`

use std::collections::{BTreeMap, HashMap};
use std::fmt;
use std::str::FromStr;

use anyhow::{Result, bail, ensure};
use serde::Deserialize;

/// Largest IPv4 UDP payload that fits in one IP packet (`65535 - 20 - 8`).
pub const MAX_UDP_PAYLOAD: usize = 65507;

/// Default wire UDP payload MTU ceiling.
pub const DEFAULT_MTU: usize = 1452;

/// Combined IPv4 (20) + UDP (8) header length.
pub const IPV4_UDP_HDR: usize = 28;

/// Selects how an in-window or oversized frame is reshaped.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Policy {
    /// Pad up out of the window when there is room below the MTU; otherwise split down.
    #[default]
    Auto,
    /// Always lift an in-window frame above the window (errors if the window reaches MTU).
    #[serde(alias = "padup")]
    PadUp,
    /// Always fragment an in-window or oversized frame into legal chunks.
    Split,
}

impl FromStr for Policy {
    type Err = anyhow::Error;

    fn from_str(s: &str) -> Result<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "auto" => Ok(Self::Auto),
            "pad-up" | "padup" => Ok(Self::PadUp),
            "split" => Ok(Self::Split),
            other => bail!("sizing: unknown policy {other:?}"),
        }
    }
}

impl fmt::Display for Policy {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let name = match self {
            Self::Auto => "auto",
            Self::PadUp => "pad-up",
            Self::Split => "split",
        };
        f.write_str(name)
    }
}

/// Inclusive forbidden range on the wire UDP-payload length.
///
/// A zero window (`lo == 0 && hi == 0`) or any `lo > hi` means no window.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Window {
    pub lo: usize,
    pub hi: usize,
}

impl Window {
    /// Returns whether this window actively forbids a non-empty wire range.
    pub fn is_active(&self) -> bool {
        self.hi >= self.lo && self.hi > 0
    }

    /// Returns whether `wire` falls inside this active forbidden window.
    pub fn contains(&self, wire: usize) -> bool {
        self.is_active() && wire >= self.lo && wire <= self.hi
    }
}

/// Parsed `-window` / config window specification.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WindowSpec {
    Auto,
    None,
    Fixed(Window),
}

/// Parses a drop-window specification.
///
/// Accepts `"auto"`, `"none"` / `"off"` / `"0"`, or `"LO-HI"` specified as
/// IPv4 total packet lengths (converted to wire UDP payload bytes by
/// subtracting [`IPV4_UDP_HDR`]).
pub fn parse_window(raw: &str) -> Result<WindowSpec> {
    let s = raw.trim().to_ascii_lowercase();
    match s.as_str() {
        "" | "auto" => return Ok(WindowSpec::Auto),
        "none" | "off" | "0" => return Ok(WindowSpec::None),
        _ => {}
    }
    let Some((lo_s, hi_s)) = s.split_once('-') else {
        bail!("sizing: invalid window {raw:?} (expected auto, none, or LO-HI)");
    };
    let lo_ip: usize = lo_s
        .trim()
        .parse()
        .map_err(|_| anyhow::anyhow!("sizing: invalid window lower bound in {raw:?}"))?;
    let hi_ip: usize = hi_s
        .trim()
        .parse()
        .map_err(|_| anyhow::anyhow!("sizing: invalid window upper bound in {raw:?}"))?;
    ensure!(
        lo_ip >= IPV4_UDP_HDR,
        "sizing: window lower bound {lo_ip} must be >= IPv4+UDP header ({IPV4_UDP_HDR})"
    );
    ensure!(
        hi_ip >= lo_ip,
        "sizing: window upper bound {hi_ip} must be >= lower bound {lo_ip}"
    );
    let max_ip = MAX_UDP_PAYLOAD + IPV4_UDP_HDR;
    ensure!(
        hi_ip <= max_ip,
        "sizing: window upper bound {hi_ip} exceeds max IPv4 packet size {max_ip}"
    );
    Ok(WindowSpec::Fixed(Window {
        lo: lo_ip - IPV4_UDP_HDR,
        hi: hi_ip - IPV4_UDP_HDR,
    }))
}

/// One datagram to emit carrying `app[off..off+len]`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Chunk {
    pub off: usize,
    pub len: usize,
    pub frag: bool,
    pub pad_to: usize,
}

/// Immutable sizing configuration.
#[derive(Clone, Copy, Debug)]
pub struct Params {
    /// Crypto + outer header bytes added on top of the inner frame.
    pub overhead: usize,
    /// Inner header bytes for a standalone DATA frame.
    pub data_hdr: usize,
    /// Inner header bytes for a FRAG frame.
    pub frag_hdr: usize,
    /// Largest UDP payload allowed on the wire.
    pub max_wire: usize,
    /// Forbidden wire-payload window.
    pub win: Window,
    /// Reshaping policy when a frame falls inside the window.
    pub policy: Policy,
}

impl Params {
    /// Checks that these parameters admit at least one legal datagram size.
    pub fn validate(&self) -> Result<()> {
        ensure!(
            self.max_wire <= MAX_UDP_PAYLOAD,
            "sizing: max_wire {} exceeds max IPv4 UDP payload {MAX_UDP_PAYLOAD}",
            self.max_wire
        );
        let min_frag = self.overhead.saturating_add(self.frag_hdr);
        ensure!(
            self.max_wire > min_frag,
            "sizing: max_wire {} too small for overhead {} + frag_hdr {}",
            self.max_wire,
            self.overhead,
            self.frag_hdr
        );
        if self.win.is_active() && self.win.lo <= min_frag && self.win.hi >= self.max_wire {
            bail!(
                "sizing: window [{},{}] swallows every legal size up to max_wire {}",
                self.win.lo,
                self.win.hi,
                self.max_wire
            );
        }
        Ok(())
    }

    /// Returns the on-wire UDP-payload length for an inner plaintext length.
    pub fn wire(&self, plaintext: usize) -> usize {
        self.overhead + plaintext
    }

    /// Returns the target padded wire length (`win.hi + 1`) when `wire_len`
    /// falls inside an active drop window, padding stays within `max_wire`,
    /// and `policy` is not [`Policy::Split`].
    pub fn pad_wire_len(&self, wire_len: usize) -> Option<usize> {
        if self.policy == Policy::Split || !self.win.contains(wire_len) {
            return None;
        }
        let target = self.win.hi.checked_add(1)?;
        if target <= self.max_wire {
            Some(target)
        } else {
            None
        }
    }

    /// Returns the effective maximum wire payload length.
    ///
    /// When the window is active and either `policy == Policy::Split` or the
    /// window reaches `max_wire`, datagrams must stay below `win.lo`.
    pub fn effective_max_wire(&self) -> usize {
        if self.win.is_active() && (self.policy == Policy::Split || self.win.hi >= self.max_wire) {
            self.win.lo.saturating_sub(1)
        } else {
            self.max_wire
        }
    }

    /// Computes the datagrams needed to carry `app` bytes of payload.
    pub fn plan(&self, app: usize) -> Result<Vec<Chunk>> {
        let plain = self.data_hdr.saturating_add(app);
        let wire = self.wire(plain);
        if wire <= self.max_wire && !self.win.contains(wire) {
            return Ok(vec![Chunk {
                off: 0,
                len: app,
                frag: false,
                pad_to: plain,
            }]);
        }

        let pad_target_wire = self.win.hi.checked_add(1);
        let can_pad_up =
            self.win.is_active() && pad_target_wire.is_some_and(|target| target <= self.max_wire);

        if self.win.contains(wire) && wire <= self.max_wire {
            match self.policy {
                Policy::Split => return self.split(app),
                Policy::PadUp if !can_pad_up => {
                    bail!(
                        "sizing: pad-up impossible, window [{},{}] reaches max_wire {}",
                        self.win.lo,
                        self.win.hi,
                        self.max_wire
                    );
                }
                Policy::Auto | Policy::PadUp if can_pad_up => {
                    let target = pad_target_wire.unwrap_or(wire);
                    let pad_plain = target.saturating_sub(self.overhead).max(plain);
                    return Ok(vec![Chunk {
                        off: 0,
                        len: app,
                        frag: false,
                        pad_to: pad_plain,
                    }]);
                }
                Policy::Auto | Policy::PadUp => return self.split(app),
            }
        }

        self.split(app)
    }

    fn split(&self, app: usize) -> Result<Vec<Chunk>> {
        let target = if self.win.is_active() && self.win.hi < self.max_wire {
            self.max_wire
        } else if self.win.is_active() {
            self.win.lo.saturating_sub(1)
        } else {
            self.max_wire
        };
        let min_hdr = self.overhead.saturating_add(self.frag_hdr);
        ensure!(
            target > min_hdr,
            "sizing: no legal chunk size (target={target} overhead={} frag_hdr={})",
            self.overhead,
            self.frag_hdr
        );
        let per_chunk = target - min_hdr;

        let mut chunks = Vec::new();
        let mut off = 0;
        while off < app {
            let n = per_chunk.min(app - off);
            let plain = self.frag_hdr + n;
            chunks.push(Chunk {
                off,
                len: n,
                frag: true,
                pad_to: self.frag_pad_to(plain),
            });
            off += n;
        }
        if chunks.is_empty() {
            chunks.push(Chunk {
                off: 0,
                len: 0,
                frag: true,
                pad_to: self.frag_pad_to(self.frag_hdr),
            });
        }
        Ok(chunks)
    }

    fn frag_pad_to(&self, plain: usize) -> usize {
        if self.win.contains(self.wire(plain))
            && let Some(target) = self.win.hi.checked_add(1)
            && target <= self.max_wire
        {
            let up = target.saturating_sub(self.overhead);
            if up > plain {
                return up;
            }
        }
        plain
    }
}

/// One probe entry in a `PROBEREQ` frame.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ProbeSpec {
    pub size: u16,
    pub count: u8,
}

const DEFAULT_COARSE_SIZES: &[usize] = &[
    64, 128, 256, 320, 384, 448, 512, 576, 704, 896, 1152, 1400,
];
const DEFAULT_MIN_WIRE: usize = 48;
const DEFAULT_REPEAT: u8 = 3;
const ASK_ATTEMPTS: u32 = 8;
const ASK_ROUNDS: u32 = 24;
const DROP_DOUBT: f64 = 1e-6;
const MAX_ASK: usize = 16;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ConfirmTarget {
    Coarse(usize),
    LowerEdge,
    UpperEdge,
    PmtuCeiling,
    PmtuFloor,
    PmtuBisect,
}

#[derive(Clone, Debug)]
struct ConfirmState {
    target: ConfirmTarget,
    size: usize,
    lost: usize,
    canary_sent: usize,
    canary_got: usize,
    count: u8,
    empty: u32,
    rounds: u32,
}

#[derive(Clone, Debug)]
enum Phase {
    Coarse { empty: u32 },
    Confirm(ConfirmState),
    Done,
}

/// Step-driven self-calibration state machine (coarse sweep, binary-search
/// edge refinement, and optional path-MTU discovery).
pub struct Calibrator {
    min_wire: usize,
    max_wire: usize,
    discover_pmtu: bool,
    repeat: u8,
    coarse_sizes: Vec<usize>,
    round: u32,
    active_round: Option<u32>,
    active_specs: Vec<ProbeSpec>,
    arrivals: HashMap<u16, usize>,
    phase: Phase,
    win: Window,
    pmtu: usize,
    canary: Option<usize>,
    passed: BTreeMap<usize, bool>,
    coarse_pending: Vec<usize>,
    lo_edge: usize,
    hi_idx: Option<usize>,
    edge_lo: usize,
    edge_hi: usize,
}

impl Calibrator {
    /// Creates a new calibrator targeting `target_mtu` wire bytes.
    pub fn new(target_mtu: usize, discover_pmtu: bool) -> Self {
        let max_wire = if target_mtu == 0 {
            DEFAULT_MTU
        } else {
            target_mtu.min(MAX_UDP_PAYLOAD)
        };
        let min_wire = DEFAULT_MIN_WIRE.min(max_wire);
        let mut coarse_sizes: Vec<usize> = DEFAULT_COARSE_SIZES
            .iter()
            .copied()
            .map(|sz| sz.clamp(min_wire, max_wire))
            .collect();
        coarse_sizes.sort_unstable();
        coarse_sizes.dedup();
        if coarse_sizes.is_empty() {
            coarse_sizes.push(min_wire);
        }

        Self {
            min_wire,
            max_wire,
            discover_pmtu,
            repeat: DEFAULT_REPEAT,
            coarse_sizes,
            round: 0,
            active_round: None,
            active_specs: Vec::new(),
            arrivals: HashMap::new(),
            phase: Phase::Coarse { empty: 0 },
            win: Window::default(),
            pmtu: max_wire,
            canary: None,
            passed: BTreeMap::new(),
            coarse_pending: Vec::new(),
            lo_edge: 0,
            hi_idx: None,
            edge_lo: 0,
            edge_hi: 0,
        }
    }

    /// Returns the next probe round `(round_id, specs)` for `PROBEREQ`, or
    /// `None` once calibration has finished.
    pub fn next_batch(&mut self) -> Option<(u32, Vec<ProbeSpec>)> {
        if let Some(round) = self.active_round {
            return Some((round, self.active_specs.clone()));
        }
        let specs = match &self.phase {
            Phase::Coarse { .. } => {
                let mut s: Vec<ProbeSpec> = self
                    .coarse_sizes
                    .iter()
                    .map(|&sz| ProbeSpec {
                        size: sz as u16,
                        count: self.repeat,
                    })
                    .collect();
                if let Some(canary) = self.canary
                    && !self.coarse_sizes.contains(&canary)
                {
                    s.push(ProbeSpec {
                        size: canary as u16,
                        count: self.repeat,
                    });
                }
                s
            }
            Phase::Confirm(st) => {
                let mut s = vec![ProbeSpec {
                    size: st.size as u16,
                    count: st.count,
                }];
                if let Some(canary) = self.canary
                    && canary != st.size
                {
                    s.push(ProbeSpec {
                        size: canary as u16,
                        count: st.count,
                    });
                }
                s
            }
            Phase::Done => return None,
        };
        self.round = self.round.wrapping_add(1).max(1);
        let round = self.round;
        self.active_round = Some(round);
        self.active_specs = specs.clone();
        self.arrivals.clear();
        Some((round, specs))
    }

    /// Records an arriving `PROBE` datagram for `round` and wire `size`.
    pub fn record_probe(&mut self, round: u32, size: u16) {
        if self.active_round == Some(round) {
            *self.arrivals.entry(size).or_insert(0) += 1;
        }
    }

    /// Closes `round` and advances the calibration state machine.
    ///
    /// Returns `true` when calibration has finished.
    pub fn finish_round(&mut self, round: u32) -> bool {
        if self.active_round != Some(round) {
            return matches!(self.phase, Phase::Done);
        }
        self.active_round = None;
        self.active_specs.clear();
        let arrivals = std::mem::take(&mut self.arrivals);

        match self.phase.clone() {
            Phase::Coarse { mut empty } => {
                let mut any_pass = false;
                for &sz in &self.coarse_sizes {
                    if arrivals.get(&(sz as u16)).copied().unwrap_or(0) > 0 {
                        self.passed.insert(sz, true);
                        any_pass = true;
                    }
                }
                if !any_pass {
                    empty += 1;
                    if empty >= ASK_ATTEMPTS {
                        self.phase = Phase::Done;
                        return true;
                    }
                    self.phase = Phase::Coarse { empty };
                    return false;
                }
                self.canary = self
                    .coarse_sizes
                    .iter()
                    .copied()
                    .find(|sz| self.passed.get(sz).copied().unwrap_or(false));
                self.coarse_pending = self
                    .coarse_sizes
                    .iter()
                    .copied()
                    .filter(|sz| !self.passed.get(sz).copied().unwrap_or(false))
                    .collect();
                if let Some(next_sz) = self.pop_coarse_pending() {
                    self.start_confirm(ConfirmTarget::Coarse(next_sz), next_sz);
                } else {
                    self.enter_detect();
                }
            }
            Phase::Confirm(mut st) => {
                st.rounds += 1;
                let size_got = arrivals.get(&(st.size as u16)).copied().unwrap_or(0);
                let canary = self.canary.unwrap_or(0);
                let canary_arr = if canary != 0 {
                    arrivals.get(&(canary as u16)).copied().unwrap_or(0)
                } else {
                    0
                };

                if size_got > 0 {
                    self.on_probe_result(st.target, false);
                } else if canary != 0 && st.size != canary && canary_arr > 0 {
                    st.empty = 0;
                    st.lost += st.count as usize;
                    st.canary_sent += st.count as usize;
                    st.canary_got += canary_arr.min(st.count as usize);
                    let loss = (st.canary_sent - st.canary_got + 1) as f64
                        / (st.canary_sent + 2) as f64;
                    let need = (DROP_DOUBT.ln() / loss.ln()).ceil().max(1.0) as usize;
                    if st.lost >= need {
                        self.on_probe_result(st.target, true);
                    } else {
                        st.count = need
                            .saturating_sub(st.lost)
                            .max(self.repeat as usize)
                            .min(MAX_ASK) as u8;
                        if st.rounds >= ASK_ROUNDS {
                            self.on_inconclusive(st.target);
                        } else {
                            self.phase = Phase::Confirm(st);
                        }
                    }
                } else {
                    st.empty += 1;
                    if st.empty >= ASK_ATTEMPTS || st.rounds >= ASK_ROUNDS {
                        self.on_inconclusive(st.target);
                    } else {
                        self.phase = Phase::Confirm(st);
                    }
                }
            }
            Phase::Done => return true,
        }

        matches!(self.phase, Phase::Done)
    }

    /// Returns the discovered wire drop window and discovered PMTU.
    pub fn result(&self) -> (Window, usize) {
        (self.win, self.pmtu)
    }

    fn pop_coarse_pending(&mut self) -> Option<usize> {
        if self.coarse_pending.is_empty() {
            None
        } else {
            Some(self.coarse_pending.remove(0))
        }
    }

    fn start_confirm(&mut self, target: ConfirmTarget, size: usize) {
        self.phase = Phase::Confirm(ConfirmState {
            target,
            size,
            lost: 0,
            canary_sent: 0,
            canary_got: 0,
            count: self.repeat,
            empty: 0,
            rounds: 0,
        });
    }

    fn on_inconclusive(&mut self, target: ConfirmTarget) {
        match target {
            ConfirmTarget::Coarse(_) | ConfirmTarget::LowerEdge | ConfirmTarget::UpperEdge => {
                self.win = Window::default();
            }
            ConfirmTarget::PmtuCeiling | ConfirmTarget::PmtuFloor | ConfirmTarget::PmtuBisect => {}
        }
        self.phase = Phase::Done;
    }

    fn on_probe_result(&mut self, target: ConfirmTarget, dropped: bool) {
        match target {
            ConfirmTarget::Coarse(sz) => {
                self.passed.insert(sz, !dropped);
                if let Some(next_sz) = self.pop_coarse_pending() {
                    self.start_confirm(ConfirmTarget::Coarse(next_sz), next_sz);
                } else {
                    self.enter_detect();
                }
            }
            ConfirmTarget::LowerEdge => {
                let mid = (self.edge_lo + self.edge_hi) / 2;
                if dropped {
                    self.edge_hi = mid;
                } else {
                    self.edge_lo = mid;
                }
                self.step_lower_edge();
            }
            ConfirmTarget::UpperEdge => {
                let mid = (self.edge_lo + self.edge_hi) / 2;
                if dropped {
                    self.edge_lo = mid;
                } else {
                    self.edge_hi = mid;
                }
                self.step_upper_edge();
            }
            ConfirmTarget::PmtuCeiling => {
                if !dropped {
                    self.pmtu = self.max_wire;
                    self.phase = Phase::Done;
                    return;
                }
                let mut floor = self.min_wire;
                if self.win.is_active() {
                    floor = floor.max(self.win.hi.saturating_add(1));
                }
                if floor >= self.max_wire {
                    self.pmtu = self.max_wire;
                    self.phase = Phase::Done;
                    return;
                }
                self.edge_lo = floor;
                self.start_confirm(ConfirmTarget::PmtuFloor, floor);
            }
            ConfirmTarget::PmtuFloor => {
                if dropped {
                    self.pmtu = self.max_wire;
                    self.phase = Phase::Done;
                    return;
                }
                self.edge_hi = self.max_wire;
                self.step_pmtu_bisect();
            }
            ConfirmTarget::PmtuBisect => {
                let mid = (self.edge_lo + self.edge_hi) / 2;
                if dropped {
                    self.edge_hi = mid;
                } else {
                    self.edge_lo = mid;
                }
                self.step_pmtu_bisect();
            }
        }
    }

    fn enter_detect(&mut self) {
        let n = self.coarse_sizes.len();
        let mut lo_idx = None;
        for i in 0..n.saturating_sub(1) {
            let a = self
                .passed
                .get(&self.coarse_sizes[i])
                .copied()
                .unwrap_or(false);
            let b = self
                .passed
                .get(&self.coarse_sizes[i + 1])
                .copied()
                .unwrap_or(false);
            if a && !b {
                lo_idx = Some(i);
                break;
            }
        }
        let Some(lo_idx) = lo_idx else {
            self.finish_window(Window::default());
            return;
        };
        let mut hi_idx = None;
        for j in (lo_idx + 1)..n.saturating_sub(1) {
            let a = self
                .passed
                .get(&self.coarse_sizes[j])
                .copied()
                .unwrap_or(false);
            let b = self
                .passed
                .get(&self.coarse_sizes[j + 1])
                .copied()
                .unwrap_or(false);
            if !a && b {
                hi_idx = Some(j);
                break;
            }
        }
        self.hi_idx = hi_idx;
        self.edge_lo = self.coarse_sizes[lo_idx].max(self.min_wire);
        self.edge_hi = self.coarse_sizes[lo_idx + 1];
        self.step_lower_edge();
    }

    fn step_lower_edge(&mut self) {
        if self.edge_hi.saturating_sub(self.edge_lo) > 1 {
            let mid = (self.edge_lo + self.edge_hi) / 2;
            self.start_confirm(ConfirmTarget::LowerEdge, mid);
            return;
        }
        self.lo_edge = self.edge_hi;
        if let Some(hi_idx) = self.hi_idx {
            self.edge_lo = self.coarse_sizes[hi_idx];
            self.edge_hi = self.coarse_sizes[hi_idx + 1];
            self.step_upper_edge();
        } else {
            let hi_edge = self.max_wire.max(self.lo_edge);
            self.finish_window(Window {
                lo: self.lo_edge,
                hi: hi_edge,
            });
        }
    }

    fn step_upper_edge(&mut self) {
        if self.edge_hi.saturating_sub(self.edge_lo) > 1 {
            let mid = (self.edge_lo + self.edge_hi) / 2;
            self.start_confirm(ConfirmTarget::UpperEdge, mid);
            return;
        }
        let hi_edge = self.edge_lo.max(self.lo_edge);
        self.finish_window(Window {
            lo: self.lo_edge,
            hi: hi_edge,
        });
    }

    fn finish_window(&mut self, win: Window) {
        self.win = if win.is_active() {
            win
        } else {
            Window::default()
        };
        if self.discover_pmtu {
            self.start_confirm(ConfirmTarget::PmtuCeiling, self.max_wire);
        } else {
            self.pmtu = self.max_wire;
            self.phase = Phase::Done;
        }
    }

    fn step_pmtu_bisect(&mut self) {
        if self.edge_hi.saturating_sub(self.edge_lo) > 1 {
            let mid = (self.edge_lo + self.edge_hi) / 2;
            self.start_confirm(ConfirmTarget::PmtuBisect, mid);
        } else {
            self.pmtu = self.edge_lo;
            self.phase = Phase::Done;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_window_variants() {
        assert_eq!(parse_window("auto").unwrap(), WindowSpec::Auto);
        assert_eq!(parse_window("  AUTO ").unwrap(), WindowSpec::Auto);
        assert_eq!(parse_window("none").unwrap(), WindowSpec::None);
        assert_eq!(parse_window("off").unwrap(), WindowSpec::None);
        assert_eq!(parse_window("0").unwrap(), WindowSpec::None);
        assert_eq!(
            parse_window("340-560").unwrap(),
            WindowSpec::Fixed(Window { lo: 312, hi: 532 })
        );
        assert!(parse_window("20-100").is_err());
        assert!(parse_window("500-400").is_err());
        assert!(parse_window("100-70000").is_err());
        assert!(parse_window("bogus").is_err());
    }

    #[test]
    fn params_plan_auto_padup_split() {
        let base = Params {
            overhead: 32,
            data_hdr: 8,
            frag_hdr: 12,
            max_wire: 1452,
            win: Window { lo: 312, hi: 532 },
            policy: Policy::Auto,
        };
        base.validate().unwrap();

        // Below window: single DATA chunk unchanged.
        let small = base.plan(100).unwrap();
        assert_eq!(
            small,
            vec![Chunk {
                off: 0,
                len: 100,
                frag: false,
                pad_to: 108,
            }]
        );

        // Inside window under Auto: pads up to wire 533 (plain = 533 - 32 = 501).
        let mid = base.plan(400).unwrap();
        assert_eq!(
            mid,
            vec![Chunk {
                off: 0,
                len: 400,
                frag: false,
                pad_to: 501,
            }]
        );
        assert_eq!(base.wire(mid[0].pad_to), 533);

        // Inside window under PadUp: same pad-up.
        let mut padup = base;
        padup.policy = Policy::PadUp;
        assert_eq!(padup.plan(400).unwrap(), mid);

        // Inside window reaching MTU under PadUp: error.
        let mut high_padup = padup;
        high_padup.win = Window { lo: 312, hi: 1452 };
        assert!(high_padup.plan(400).is_err());

        // Inside window under Split: fragments below win.lo? No, hi < max_wire
        // packs above the window just like sizing.go, and each chunk dodges the window.
        let mut split = base;
        split.policy = Policy::Split;
        let chunks = split.plan(400).unwrap();
        assert_eq!(chunks.len(), 1);
        assert!(chunks[0].frag);
        assert_eq!(split.wire(chunks[0].pad_to), 533);

        // Window touching MTU under Auto/Split: splits below win.lo.
        let mut reach = base;
        reach.win = Window { lo: 312, hi: 1452 };
        let chunks = reach.plan(400).unwrap();
        assert_eq!(chunks.len(), 2);
        for c in &chunks {
            assert!(c.frag);
            assert!(reach.wire(c.pad_to) < 312);
        }

        // Empty payload still dodges a window covering the headers.
        let mut cover_empty = base;
        cover_empty.win = Window { lo: 32, hi: 64 };
        let empty = cover_empty.plan(0).unwrap();
        assert_eq!(empty.len(), 1);
        assert_eq!(cover_empty.wire(empty[0].pad_to), 65);
    }

    #[test]
    fn pad_wire_len_and_effective_max_wire() {
        let mut p = Params {
            overhead: 32,
            data_hdr: 8,
            frag_hdr: 12,
            max_wire: 1452,
            win: Window { lo: 312, hi: 532 },
            policy: Policy::Auto,
        };
        assert_eq!(p.pad_wire_len(311), None);
        assert_eq!(p.pad_wire_len(312), Some(533));
        assert_eq!(p.pad_wire_len(532), Some(533));
        assert_eq!(p.pad_wire_len(533), None);
        assert_eq!(p.effective_max_wire(), 1452);

        p.policy = Policy::Split;
        assert_eq!(p.pad_wire_len(400), None);
        assert_eq!(p.effective_max_wire(), 311);

        p.policy = Policy::Auto;
        p.win = Window { lo: 312, hi: 1452 };
        assert_eq!(p.pad_wire_len(400), None);
        assert_eq!(p.effective_max_wire(), 311);
    }

    #[test]
    fn calibrator_detects_drop_window_and_pmtu() {
        let mut cal = Calibrator::new(1452, true);
        let drop_lo = 312u16;
        let drop_hi = 532u16;
        let path_mtu = 1380u16;

        let mut rounds = 0;
        while let Some((round, specs)) = cal.next_batch() {
            rounds += 1;
            assert!(rounds < 200, "calibration failed to converge");
            for spec in specs {
                let drops = (spec.size >= drop_lo && spec.size <= drop_hi) || spec.size > path_mtu;
                if !drops {
                    for _ in 0..spec.count {
                        cal.record_probe(round, spec.size);
                    }
                }
            }
            if cal.finish_round(round) {
                break;
            }
        }
        let (win, pmtu) = cal.result();
        assert_eq!(
            win,
            Window {
                lo: drop_lo as usize,
                hi: drop_hi as usize,
            }
        );
        assert_eq!(pmtu, path_mtu as usize);
    }
}
