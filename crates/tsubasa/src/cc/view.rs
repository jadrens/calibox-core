// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

//! Snapshot [`View`] of a path's congestion state and sender-feedback methods
//! on [`Estimator`].

use std::time::{Duration, Instant};

use crate::cc::Estimator;
use crate::cc::rate::{BbrMode, STARTUP_QUEUE_RTT};
use crate::cc::resume::{CrState, Resume};

/// The round trip a path is taken to have before one is measured.
pub const INITIAL_RTT: Duration = Duration::from_millis(300);

/// Path state at one moment as seen by callers sending on it.
#[derive(Clone, Debug, Default)]
pub struct View {
    pub srtt: Duration,
    pub rtt_var: Duration,
    pub last_rtt: Duration,
    pub min_rtt: Duration,
    pub queue: Duration,

    pub in_flight: usize,
    pub window: usize,
    pub pacing: f64,
    pub bandwidth: f64,
    pub bdp: usize,
    pub mss: usize,
    pub probe_rtt: bool,

    pub delivered: u64,
    pub fated: u64,
    pub lost: u64,

    pub mode: &'static str,
    pub round: u64,
    pub filled: bool,
    pub sampled: bool,
    pub told: bool,
    pub limited_until: u64,
    pub loss_factor: f64,
    pub loss_below: f64,
    pub loss_at: f64,
    pub loss_known: bool,
    pub overdriven: bool,
    pub knee: f64,
    pub resume: &'static str,
    pub keep: Duration,
}

/// The delivered total past which nothing sent so far is still to come. The peer
/// states `delivered` and may state any number.
fn reach(delivered: u64, inflight: u64, waiting: u64) -> u64 {
    delivered
        .saturating_add(inflight)
        .saturating_add(waiting)
        .saturating_add(1)
}

impl Estimator {
    /// Returns a snapshot of the path's current state.
    pub fn view(&self) -> View {
        let g = self.inner.lock();
        let r = &g.rate;
        View {
            srtt: g.srtt,
            rtt_var: g.rttvar,
            last_rtt: g.last_rtt,
            min_rtt: r.min_rtt,
            queue: g.queue,
            in_flight: g.sum.saturating_sub(g.ack_sum) as usize,
            window: r.cwnd(),
            pacing: r.pacing_rate(g.srtt),
            bandwidth: r.bw.get(),
            bdp: r.bdp(),
            mss: r.mss,
            probe_rtt: r.mode == BbrMode::ProbeRTT,
            delivered: g.last.bytes,
            fated: g.fated,
            lost: g.lost,
            mode: r.mode.as_str(),
            round: r.round,
            filled: r.filled,
            sampled: r.path_sampled,
            told: g.told,
            limited_until: g.limited_until,
            loss_factor: r.loss_factor(),
            loss_below: r.loss_down,
            loss_at: r.loss_up,
            loss_known: r.fate_runs > 0,
            overdriven: r.congested,
            knee: r.knee,
            resume: r.cr.outcome,
            keep: r.keep(),
        }
    }

    /// Tells the estimator that the sender has `waiting` bytes ready to send
    /// (or a negative value when the sender cannot count what waits, e.g. an
    /// unreliable datagram relay). Returns `true` when sends made now are
    /// treated as application-limited.
    pub fn offer(&self, waiting: isize, now: Instant) -> bool {
        let mut g = self.inner.lock();
        g.told = true;
        let inflight = g.sum.saturating_sub(g.ack_sum);
        let last_bytes = g.last.bytes;
        let queue = g.queue;
        let held_at = g.held_at;
        let srtt = g.srtt;

        if waiting < 0 {
            let rtt = if srtt.is_zero() { INITIAL_RTT } else { srtt };
            let held = held_at.is_some_and(|at| now.saturating_duration_since(at) < rtt);
            if held {
                let init = g.rate.init_cwnd;
                g.rate.cr_check(now, init + 1);
            } else if g.rate.cr.state == CrState::Unvalidated {
                g.rate.cr_check(now, 0);
            }
            let queued =
                queue > g.rate.min_rtt.mul_f64(STARTUP_QUEUE_RTT - 1.0) + Duration::from_millis(2);
            if held || queued || g.rate.min_rtt.is_zero() {
                g.limited_until = 0;
            } else {
                g.limited_until = g.limited_until.max(reach(last_bytes, inflight, 0));
            }
            return g.limited_until > 0;
        }

        let waiting_u = waiting as usize;
        g.rate.cr_check(now, waiting_u);
        let bw = g.rate.bw.get();
        let bdp = g.rate.bdp().saturating_add(g.rate.unheard()) as u64;
        let cwnd = g.rate.cwnd();
        let mss = g.rate.mss;
        if (bw > 0.0 && inflight.saturating_add(waiting_u as u64) < bdp)
            || (bw == 0.0 && waiting_u < mss && (inflight as usize) < cwnd)
        {
            g.limited_until = g
                .limited_until
                .max(reach(last_bytes, inflight, waiting_u as u64));
        }
        g.limited_until > 0
    }

    /// Records that the path's rate held a datagram back.
    pub fn held(&self, now: Instant) {
        let mut g = self.inner.lock();
        g.held_at = Some(now);
        g.limited_until = 0;
    }

    /// Records how long the sender went without sending while it had data and
    /// room to send it.
    pub fn gap(&self, d: Duration) {
        self.inner.lock().rate.gap(d);
    }

    /// Records that the sender had room to send and nothing to send.
    pub fn dry(&self) {
        let mut g = self.inner.lock();
        g.limited_until = reach(g.last.bytes, g.sum.saturating_sub(g.ack_sum), 0);
    }

    /// Returns what this path has measured for a subsequent session to resume
    /// from, or `None` until startup has seen the pipe full.
    pub fn retained(&self) -> Option<Resume> {
        let v = self.view();
        if !v.filled || v.bandwidth <= 0.0 || v.min_rtt.is_zero() {
            return None;
        }
        let mut r = Resume {
            bandwidth: v.bandwidth,
            min_rtt: v.min_rtt,
            loss: 0.0,
            seen: 0.0,
        };
        if v.loss_known {
            r.loss = v.loss_below;
        }
        r.seen = self.loss().0;
        Some(r)
    }

    /// Supplies a [`Resume`] hint from an earlier session (used once per path).
    pub fn resume(&self, r: Resume) {
        self.inner.lock().rate.cr_start(r);
    }

    /// Seeds the smoothed RTT before the first report arrives (e.g. from the
    /// handshake RTT).
    pub fn seed(&self, rtt: Duration) {
        let mut g = self.inner.lock();
        if g.srtt.is_zero() && !rtt.is_zero() {
            g.srtt = rtt;
            g.rttvar = rtt / 2;
        }
    }

    /// Current pacing rate in bytes per second.
    pub fn pacing_rate(&self) -> f64 {
        let g = self.inner.lock();
        g.rate.pacing_rate(g.srtt)
    }
}
