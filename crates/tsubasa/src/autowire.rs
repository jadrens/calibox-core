// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

//! Adaptive `transport: auto` UDP <-> FakeTCP wire judge matching `relay/autowire.go`.

use std::time::Duration;

use crate::cc::FIRST_WINDOW;

pub const AUTO_EVERY: Duration = Duration::from_secs(2);
pub const AUTO_TICKS: usize = 4;
pub const AUTO_BACK: usize = 2;
pub const AUTO_PAST: usize = 64;
pub const AUTO_PROBE: usize = 2;
pub const AUTO_FIRST: usize = 1 + AUTO_TICKS;
pub const AUTO_MOST: usize = 64;

const FIRST_FLIGHT: f64 = (FIRST_WINDOW * 1400) as f64;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AutoPhase {
    Steady,
    Probing,
    Trial,
    Confirm,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AutoAct {
    None,
    StartProbe,
    StopProbe,
    ToFakeTcp,
    ToUdp,
}

#[derive(Clone, Copy, Debug, Default)]
pub struct AutoTick {
    pub bytes: u64,
    pub rtt: Duration,
    pub asked: bool,
}

#[derive(Clone, Copy, Debug, Default)]
pub struct AutoIn {
    pub bytes: u64,
    pub streams: u64,
    pub took: Duration,
    pub rtt: Duration,
    pub lossy: bool,
    pub silent: bool,
    pub back: bool,
    pub probe_up: bool,
}

/// Pure state machine judging whether FakeTCP or UDP delivers clearly higher throughput
/// or lower latency, with 4-tick trials and 2-tick return confirmation.
#[derive(Debug)]
pub struct AutoWire {
    fake: bool,
    phase: AutoPhase,
    age: usize,
    past: Vec<AutoTick>,
    tried: Vec<AutoTick>,
    dead: bool,
    wait: usize,
    rest: usize,
    last_bytes: u64,
    last_streams: u64,
    counted: bool,
}

impl Default for AutoWire {
    fn default() -> Self {
        Self::new()
    }
}

impl AutoWire {
    pub fn new() -> Self {
        Self {
            fake: false,
            phase: AutoPhase::Steady,
            age: 0,
            past: Vec::new(),
            tried: Vec::new(),
            dead: false,
            wait: AUTO_FIRST,
            rest: 0,
            last_bytes: 0,
            last_streams: 0,
            counted: false,
        }
    }

    /// Initializes the judge when the initial UDP handshake failed and the session started on FakeTCP.
    pub fn new_started_on_faketcp() -> Self {
        let mut aw = Self::new();
        aw.fake = true;
        aw.dead = true;
        aw
    }

    pub fn is_faketcp(&self) -> bool {
        self.fake
    }

    pub fn phase(&self) -> AutoPhase {
        self.phase
    }

    pub fn is_dead_fallback(&self) -> bool {
        self.dead
    }

    /// Records an idle period of duration `d` during which no traffic crossed.
    pub fn pause(&mut self, d: Duration) {
        let n = (d.as_nanos() / AUTO_EVERY.as_nanos()) as usize;
        self.rest = self.rest.saturating_sub(n);
        let zeros = n.clamp(1, AUTO_PAST);
        self.past
            .extend(std::iter::repeat_n(AutoTick::default(), zeros));
        if self.past.len() > AUTO_PAST {
            let drain = self.past.len() - AUTO_PAST;
            self.past.drain(..drain);
        }
        self.counted = false;
    }

    /// Steps the judge by one tick (`AUTO_EVERY`) and returns the action to take.
    pub fn step(&mut self, input: AutoIn) -> AutoAct {
        let fresh = !self.counted;
        let took = if input.took.is_zero() {
            AUTO_EVERY
        } else {
            input.took
        };
        let took_s = took.as_secs_f64().max(1e-6);
        let delta_bytes = input.bytes.saturating_sub(self.last_bytes);
        let delta_streams = input.streams.saturating_sub(self.last_streams);
        let scaled_bytes = ((delta_bytes as f64) * AUTO_EVERY.as_secs_f64() / took_s) as u64;
        let asked = (delta_streams as f64) * input.rtt.as_secs_f64() / took_s > FIRST_FLIGHT;
        let tick = AutoTick {
            bytes: scaled_bytes,
            rtt: input.rtt,
            asked,
        };
        self.last_bytes = input.bytes;
        self.last_streams = input.streams;
        self.counted = true;

        if self.rest > 0 {
            self.rest -= 1;
        }
        if self.phase != AutoPhase::Trial && !fresh {
            self.past.push(tick);
            if self.past.len() > AUTO_PAST {
                self.past.remove(0);
            }
        }

        match self.phase {
            AutoPhase::Steady => {
                if input.silent {
                    // Immediate probe/failover when active wire stops answering.
                } else if self.fake && self.dead {
                    if !input.back {
                        return AutoAct::None;
                    }
                    self.dead = false;
                    self.past.clear();
                    self.rest = AUTO_FIRST;
                    return self.move_wire();
                } else if self.rest > 0 || !carrying(&self.past) {
                    return AutoAct::None;
                } else if !self.fake && !input.lossy {
                    let own = transfer_tail(&self.past);
                    if own.len() < AUTO_TICKS {
                        return AutoAct::None;
                    }
                    self.past = own;
                }

                self.dead = input.silent;
                if self.fake {
                    return self.begin_trial();
                }
                self.phase = AutoPhase::Probing;
                self.age = 0;
                AutoAct::StartProbe
            }
            AutoPhase::Probing => {
                self.age += 1;
                if self.dead && !input.silent {
                    self.phase = AutoPhase::Steady;
                    AutoAct::StopProbe
                } else if input.probe_up {
                    self.begin_trial()
                } else if self.age >= AUTO_PROBE {
                    self.nothing(false);
                    AutoAct::StopProbe
                } else {
                    AutoAct::None
                }
            }
            AutoPhase::Trial => {
                if fresh {
                    return AutoAct::None;
                }
                let (lo, hi) = span(&self.past);
                if !better(tick, lo, hi) {
                    self.nothing(true);
                    return self.move_wire();
                }
                self.tried.push(tick);
                if self.tried.len() == AUTO_TICKS {
                    self.phase = AutoPhase::Confirm;
                    self.age = 0;
                    return self.move_wire();
                }
                AutoAct::None
            }
            AutoPhase::Confirm => {
                if fresh {
                    return AutoAct::None;
                }
                let (lo, hi) = span(&self.tried);
                self.age += 1;
                let is_worse = worse(tick, lo, hi);
                if is_worse && self.age < AUTO_BACK {
                    return AutoAct::None;
                }
                self.phase = AutoPhase::Steady;
                self.rest = AUTO_MOST * AUTO_FIRST;
                if is_worse {
                    self.past = std::mem::take(&mut self.tried);
                    return self.move_wire();
                }
                self.tried.clear();
                AutoAct::None
            }
        }
    }

    fn begin_trial(&mut self) -> AutoAct {
        self.phase = AutoPhase::Trial;
        self.tried.clear();
        if self.dead {
            self.phase = AutoPhase::Steady;
            self.past.clear();
            self.rest = AUTO_FIRST;
            self.wait = 2 * AUTO_FIRST;
        }
        self.move_wire()
    }

    fn move_wire(&mut self) -> AutoAct {
        self.fake = !self.fake;
        self.counted = false;
        if self.fake {
            AutoAct::ToFakeTcp
        } else {
            AutoAct::ToUdp
        }
    }

    fn nothing(&mut self, had_trial: bool) {
        self.phase = AutoPhase::Steady;
        self.tried.clear();
        if self.dead {
            return;
        }
        if had_trial {
            self.rest = AUTO_MOST * AUTO_FIRST;
        } else {
            self.rest = self.wait;
            self.wait = (2 * self.wait).min(AUTO_MOST * AUTO_FIRST);
        }
    }
}

fn span(ts: &[AutoTick]) -> (AutoTick, AutoTick) {
    let mut lo = AutoTick {
        bytes: ts.first().map_or(0, |t| t.bytes),
        rtt: Duration::ZERO,
        asked: false,
    };
    let mut hi = AutoTick::default();
    for &t in ts {
        lo.bytes = lo.bytes.min(t.bytes);
        hi.bytes = hi.bytes.max(t.bytes);
        if !t.rtt.is_zero() {
            if lo.rtt.is_zero() || t.rtt < lo.rtt {
                lo.rtt = t.rtt;
            }
            hi.rtt = hi.rtt.max(t.rtt);
        }
    }
    (lo, hi)
}

fn better(t: AutoTick, lo: AutoTick, hi: AutoTick) -> bool {
    if t.bytes > hi.bytes {
        return true;
    }
    t.bytes >= lo.bytes
        && !t.rtt.is_zero()
        && !lo.rtt.is_zero()
        && (t.rtt + hi.rtt.saturating_sub(lo.rtt)) < lo.rtt
}

fn worse(t: AutoTick, lo: AutoTick, hi: AutoTick) -> bool {
    t.bytes < lo.bytes
        || (t.bytes <= hi.bytes && !t.rtt.is_zero() && !hi.rtt.is_zero() && t.rtt > hi.rtt)
}

fn transfer_tail(ts: &[AutoTick]) -> Vec<AutoTick> {
    let mut i = ts.len();
    while i > 0 && ts[i - 1].asked {
        i -= 1;
    }
    ts[i..].to_vec()
}

fn carrying(ts: &[AutoTick]) -> bool {
    ts.len() >= AUTO_TICKS && ts[ts.len() - AUTO_TICKS..].iter().all(|t| t.bytes > 0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn autowire_switches_to_faketcp_only_after_trial_and_confirm() {
        let mut aw = AutoWire::new();
        let rtt = Duration::from_millis(50);
        let mut total = 0u64;

        // First tick initializes baseline (`fresh`), next 4 ticks carry lossy UDP at 100 KB/tick.
        for i in 0..=AUTO_TICKS {
            total += 100_000;
            let act = aw.step(AutoIn {
                bytes: total,
                streams: total,
                rtt,
                lossy: true,
                ..Default::default()
            });
            if i < AUTO_TICKS {
                assert_eq!(act, AutoAct::None);
            } else {
                assert_eq!(act, AutoAct::StartProbe);
            }
        }
        assert_eq!(aw.phase(), AutoPhase::Probing);

        // Probe succeeds -> switches to FakeTCP trial.
        total += 100_000;
        assert_eq!(
            aw.step(AutoIn {
                bytes: total,
                streams: total,
                rtt,
                lossy: true,
                probe_up: true,
                ..Default::default()
            }),
            AutoAct::ToFakeTcp
        );
        assert!(aw.is_faketcp());
        assert_eq!(aw.phase(), AutoPhase::Trial);

        // Fresh tick on FakeTCP + 4 clearly better ticks (500 KB/tick) -> moves back to UDP to confirm!
        total += 500_000;
        assert_eq!(
            aw.step(AutoIn {
                bytes: total,
                streams: total,
                rtt,
                probe_up: true,
                ..Default::default()
            }),
            AutoAct::None
        );
        for i in 1..=AUTO_TICKS {
            total += 500_000;
            let act = aw.step(AutoIn {
                bytes: total,
                streams: total,
                rtt,
                probe_up: true,
                ..Default::default()
            });
            if i < AUTO_TICKS {
                assert_eq!(act, AutoAct::None);
            } else {
                assert_eq!(act, AutoAct::ToUdp);
            }
        }
        assert_eq!(aw.phase(), AutoPhase::Confirm);
        assert!(!aw.is_faketcp());

        // Fresh tick back on UDP + 2 ticks where UDP drops back to 100 KB/tick -> confirms FakeTCP!
        total += 100_000;
        assert_eq!(
            aw.step(AutoIn {
                bytes: total,
                streams: total,
                rtt,
                ..Default::default()
            }),
            AutoAct::None
        );
        total += 100_000;
        assert_eq!(
            aw.step(AutoIn {
                bytes: total,
                streams: total,
                rtt,
                ..Default::default()
            }),
            AutoAct::None
        );
        total += 100_000;
        assert_eq!(
            aw.step(AutoIn {
                bytes: total,
                streams: total,
                rtt,
                ..Default::default()
            }),
            AutoAct::ToFakeTcp
        );
        assert!(aw.is_faketcp());
        assert_eq!(aw.phase(), AutoPhase::Steady);
    }

    #[test]
    fn autowire_silent_udp_fails_over_and_returns_when_udp_recovers() {
        let mut aw = AutoWire::new();
        assert_eq!(
            aw.step(AutoIn {
                silent: true,
                ..Default::default()
            }),
            AutoAct::StartProbe
        );
        assert_eq!(
            aw.step(AutoIn {
                silent: true,
                probe_up: true,
                ..Default::default()
            }),
            AutoAct::ToFakeTcp
        );
        assert!(aw.is_faketcp());
        assert_eq!(aw.phase(), AutoPhase::Steady);

        // As soon as UDP answers in the background (`back = true`), switches straight back to UDP.
        assert_eq!(
            aw.step(AutoIn {
                back: true,
                ..Default::default()
            }),
            AutoAct::ToUdp
        );
        assert!(!aw.is_faketcp());
    }
}
