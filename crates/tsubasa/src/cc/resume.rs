// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

//! Careful Resume (RFC 9959): safely starting near a remembered path rate.

use std::time::{Duration, Instant};

use crate::cc::rate::{BBR_HIGH_GAIN, BbrMode, MaxFilter, PhaseFate, Rate};

/// What an earlier session measured of a path.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct Resume {
    /// Delivered bytes per second.
    pub bandwidth: f64,
    /// Shortest observed round trip.
    pub min_rtt: Duration,
    /// Random loss fraction in `0.0..=1.0`; `0.0` when not measured.
    pub loss: f64,
    /// Overall loss fraction observed towards the end of the earlier session.
    pub seen: f64,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) enum CrState {
    #[default]
    Off,
    Recon,
    Unvalidated,
    Validating,
    Done,
}

#[derive(Clone, Debug, Default)]
pub(crate) struct Careful {
    pub(crate) state: CrState,
    pub(crate) hint: Resume,
    pub(crate) until: Option<Instant>,
    pub(crate) sent: f64,
    pub(crate) fate: PhaseFate,
    pub(crate) max_rtt: Duration,
    pub(crate) outcome: &'static str,
    pub(crate) jumped_at: Option<Instant>,
    pub(crate) seeded: bool,
}

pub(crate) const CR_RTT_LOW: f64 = 0.5;
pub(crate) const CR_RTT_HIGH: f64 = 2.0;
pub(crate) const CR_QUEUE_RTT: f64 = 1.5;
pub(crate) const CR_EXCESS_LOSS: f64 = 0.05;
pub(crate) const CR_PHASE: u8 = 4;
pub(crate) const CR_RETREAT_SHARE: f64 = 0.5;
pub(crate) const CR_CEILING: f64 = 0.9;

impl Rate {
    pub(crate) fn cr_start(&mut self, r: Resume) {
        if r.bandwidth <= 0.0 || r.min_rtt.is_zero() || self.cr.state != CrState::Off {
            return;
        }
        self.cr = Careful {
            state: CrState::Recon,
            hint: r,
            outcome: "waiting",
            ..Careful::default()
        };
    }

    /// Advances Careful Resume before a sender with `waiting` bytes sends them.
    pub(crate) fn cr_check(&mut self, now: Instant, waiting: usize) {
        match self.cr.state {
            CrState::Recon => {
                if self.min_rtt.is_zero() || waiting <= self.init_cwnd {
                    return;
                }
                let lo = self.cr.hint.min_rtt.mul_f64(CR_RTT_LOW);
                let hi = self.cr.hint.min_rtt.mul_f64(CR_RTT_HIGH);
                if self.min_rtt < lo || self.min_rtt > hi {
                    self.cr.state = CrState::Done;
                    self.cr.outcome = "not used: the round trip differs";
                    return;
                }
                let hint = self.cr.hint;
                let min_rtt = self.min_rtt;
                self.jump(hint, min_rtt);
                self.cr.state = CrState::Unvalidated;
                self.cr.until = Some(now + min_rtt);
                self.cr.jumped_at = Some(now);
                self.cr.outcome = "jumped";
            }
            CrState::Unvalidated => {
                if let Some(until) = self.cr.until
                    && now >= until
                {
                    self.cr.state = CrState::Validating;
                    self.cr_judge();
                }
            }
            CrState::Off | CrState::Validating | CrState::Done => {}
        }
    }

    /// Returns the fate bucket a packet sent now is counted in.
    pub(crate) fn send_phase(&self, limited: bool) -> u8 {
        if self.cr.state == CrState::Unvalidated {
            return CR_PHASE;
        }
        self.phase(limited)
    }

    pub(crate) fn cr_fate(&mut self, delivered: f64, lost: f64) {
        self.cr.fate.lost += lost;
        self.cr.fate.delivered += delivered;
        self.cr_judge();
    }

    pub(crate) fn cr_judge(&mut self) {
        if self.cr.state != CrState::Validating {
            return;
        }
        if self.cr.sent == 0.0 {
            if self.cr.seeded && self.fate_runs == 1 {
                self.loss_down = 0.0;
                self.fate_runs = 0;
                self.cr.seeded = false;
            }
            self.retreat(0.0);
            self.cr.state = CrState::Done;
            self.cr.outcome = "not used: nothing sent";
            return;
        }
        let total = self.cr.fate.lost + self.cr.fate.delivered;
        if total < self.cr.sent - 0.5 {
            return;
        }
        let loss = self.cr.fate.lost / total;
        let queue = !self.min_rtt.is_zero()
            && self.cr.max_rtt > self.min_rtt.mul_f64(CR_QUEUE_RTT) + Duration::from_millis(10);
        let usual = self.cr.hint.loss.max(self.cr.hint.seen);
        if loss > usual + CR_EXCESS_LOSS.max(usual / 2.0) || queue {
            let elapsed = match (self.cr.until, self.cr.jumped_at) {
                (Some(u), Some(j)) => u.saturating_duration_since(j).max(self.min_rtt),
                _ => self.min_rtt,
            };
            let secs = elapsed.as_secs_f64();
            let rate = if secs > 0.0 {
                CR_RETREAT_SHARE * self.cr.fate.delivered / secs
            } else {
                0.0
            };
            self.retreat(rate);
            self.cr.outcome = "retreated";
        } else {
            let ceiling = self.cr.hint.bandwidth;
            self.resume_startup(ceiling);
            self.cr.outcome = "validated";
        }
        self.cr.state = CrState::Done;
    }

    pub(crate) fn cr_rtt(&mut self, rtt: Duration) {
        if matches!(self.cr.state, CrState::Unvalidated | CrState::Validating)
            && rtt > self.cr.max_rtt
        {
            self.cr.max_rtt = rtt;
        }
    }

    /// Starts the controller at half the remembered rate, pacing at gain 1 for
    /// the unvalidated round trip.
    fn jump(&mut self, r: Resume, rtt: Duration) {
        self.bw.update(self.round, CR_RETREAT_SHARE * r.bandwidth);
        if self.min_rtt.is_zero() || rtt < self.min_rtt {
            self.min_rtt = rtt;
        }
        if r.loss > 0.0 && self.fate_runs == 0 {
            self.loss_down = r.loss;
            self.fate_runs = 1;
            self.cr.seeded = true;
        }
        self.mode = BbrMode::Startup;
        self.pacing_gain = 1.0;
        self.cwnd_gain = 2.0;
        self.hold = true;
    }

    /// Resumes startup probing upward after a validated jump, stopping at
    /// `CR_CEILING * ceiling`.
    fn resume_startup(&mut self, ceiling: f64) {
        self.mode = BbrMode::Startup;
        self.pacing_gain = BBR_HIGH_GAIN;
        self.cwnd_gain = BBR_HIGH_GAIN;
        self.full_bw = 0.0;
        self.full_bw_rounds = 0;
        self.inflated_round = 0;
        self.hold = false;
        self.ceiling = ceiling;
    }

    /// Drops what the jump assumed and starts over from `rate`.
    fn retreat(&mut self, rate: f64) {
        self.bw = MaxFilter::default();
        if rate > 0.0 {
            self.bw.update(self.round, rate);
        }
        self.enter_startup();
        self.full_bw = 0.0;
        self.full_bw_rounds = 0;
        self.inflated_round = 0;
        self.filled = false;
        self.hold = false;
        self.ceiling = 0.0;
    }
}
