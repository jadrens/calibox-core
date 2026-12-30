// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

//! BBR-inspired rate controller with random-loss compensation, limiter-knee
//! detection, HyStart++ one-way queue startup exit, and pacing-gap queue
//! allowance.

use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use crate::cc::chance::{LOSS_ALARM, more_than, too_many};
use crate::cc::resume::{CR_CEILING, Careful};
use crate::cc::view::INITIAL_RTT;

/// How many packets a path is sent before anything is known of it.
pub const FIRST_WINDOW: usize = INIT_CWND_PACKETS;

pub(crate) const BBR_HIGH_GAIN: f64 = 2.885; // 2 / ln 2
pub(crate) const LOSS_ROUND_PACKETS: usize = 32;
pub(crate) const LOSS_ROUNDS_OVER: usize = 2;
pub(crate) const ALIKE_SHARE: f64 = 0.6;
pub(crate) const STARTUP_QUEUE_RTT: f64 = 1.25;
pub(crate) const CSS_GAIN: f64 = 1.0 + (BBR_HIGH_GAIN - 1.0) / 4.0;
pub(crate) const STARTUP_QUEUE_ROUNDS: usize = 3;
pub(crate) const BW_ROUNDS: usize = 10;
pub(crate) const MIN_RTT_WINDOW: Duration = Duration::from_secs(10);
pub(crate) const PROBE_RTT_TIME: Duration = Duration::from_millis(200);
pub(crate) const MIN_CWND_PACKETS: usize = 4;
pub(crate) const INIT_CWND_PACKETS: usize = 32;
pub(crate) const KNEE_PACKETS: f64 = 30.0;
pub(crate) const PHASE_UNCOUNTED: u8 = 3;

pub(crate) const PROBE_BW_GAINS: [f64; 8] = [1.25, 0.75, 1.0, 1.0, 1.0, 1.0, 1.0, 1.0];

#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub(crate) struct PhaseFate {
    pub(crate) delivered: f64,
    pub(crate) lost: f64,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) enum BbrMode {
    #[default]
    Startup,
    Drain,
    ProbeBW,
    ProbeRTT,
}

impl BbrMode {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            BbrMode::Startup => "startup",
            BbrMode::Drain => "drain",
            BbrMode::ProbeBW => "probe-bw",
            BbrMode::ProbeRTT => "probe-rtt",
        }
    }
}

#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct RateSample {
    pub(crate) rate: f64,
    pub(crate) prior_delivered: u64,
    pub(crate) app_limited: bool,
    pub(crate) rtt: Duration,
    /// Round trip as the way out alone would have it: `min_rtt + queue`.
    pub(crate) out: Duration,
    /// Queueing delay on the way out; valid when `out > 0`.
    pub(crate) queue: Duration,
}

#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct CycleFate {
    pub(crate) n: u64,
    pub(crate) id: u8,
    pub(crate) full: bool,
    pub(crate) cruise: Duration,
    pub(crate) fate: [PhaseFate; 3],
}

#[derive(Clone, Copy, Debug, Default)]
struct MaxSlot {
    round: u64,
    v: f64,
    set: bool,
}

/// Keeps the highest value seen over the last [`BW_ROUNDS`] rounds.
#[derive(Clone, Debug, Default)]
pub(crate) struct MaxFilter {
    slots: [MaxSlot; BW_ROUNDS],
    max: f64,
}

impl MaxFilter {
    pub(crate) fn update(&mut self, round: u64, v: f64) {
        let s = &mut self.slots[(round as usize) % BW_ROUNDS];
        if !s.set || s.round != round {
            s.round = round;
            s.v = v;
            s.set = true;
        } else if v > s.v {
            s.v = v;
        }
        let mut m = 0.0_f64;
        for slot in &self.slots {
            if slot.set && round.saturating_sub(slot.round) < BW_ROUNDS as u64 && slot.v > m {
                m = slot.v;
            }
        }
        self.max = m;
    }

    #[inline]
    pub(crate) fn get(&self) -> f64 {
        self.max
    }

    pub(crate) fn reset(&mut self, round: u64, v: f64) {
        *self = Self::default();
        self.update(round, v);
    }
}

/// Simple `Send + Sync` SplitMix64 PRNG matching Go's `math/rand` usage for
/// initial ProbeBW cycle index randomization.
#[derive(Clone, Debug)]
struct Rng {
    state: u64,
}

impl Rng {
    fn from_clock() -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos() as u64;
        let ptr = &nanos as *const u64 as u64;
        Self {
            state: nanos ^ ptr.wrapping_mul(0x9e37_79b9_7f4a_7c15),
        }
    }

    fn next_u64(&mut self) -> u64 {
        self.state = self.state.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.state;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    fn intn(&mut self, n: usize) -> usize {
        (self.next_u64() as usize) % n
    }
}

#[derive(Clone, Debug)]
pub(crate) struct Rate {
    pub(crate) mss: usize,
    pub(crate) init_cwnd: usize,

    pub(crate) mode: BbrMode,
    pub(crate) pacing_gain: f64,
    pub(crate) cwnd_gain: f64,

    pub(crate) bw: MaxFilter,
    pub(crate) min_rtt: Duration,
    pub(crate) min_at: Option<Instant>,

    pub(crate) round: u64,
    next_round_at: u64,
    pub(crate) full_bw: f64,
    pub(crate) full_bw_rounds: usize,
    pub(crate) filled: bool,
    pub(crate) path_sampled: bool,
    pub(crate) cycle_idx: usize,
    pub(crate) cycle_at: Option<Instant>,
    probe_rtt_until: Option<Instant>,
    probe_rtt_from: u64,
    probe_rtt_min: Duration,
    rng: Rng,

    // Startup HyStart++ conservative slow start on one-way queue.
    round_min_rtt: Duration,
    /// How much longer than at its shortest the way back took, at the least, in the
    /// last round and in the one under way.
    back: Duration,
    back_now: Option<Duration>,
    pub(crate) inflated_round: usize,
    pub(crate) hold: bool,
    pub(crate) ceiling: f64,

    // Rate-independent random loss compensation.
    fate: [PhaseFate; 2],
    pub(crate) loss_down: f64,
    pub(crate) loss_up: f64,
    pub(crate) fate_runs: usize,
    cruise_runs: usize,
    pub(crate) congested: bool,

    // Limiter knee detection via same-cycle down/cruise/probe comparison.
    pub(crate) knee: f64,
    knee_step: f64,
    raised: bool,
    knee_wait: usize,
    knee_clean: usize,
    pub(crate) fruitless: usize,
    pub(crate) cycles: u64,
    since: u64,
    pub(crate) skip: bool,
    cyc: [CycleFate; 4],
    sum: [PhaseFate; 3],
    sum_cruise: f64,

    // Startup overrun recovery.
    round_fate: PhaseFate,
    round_at: Option<Instant>,
    last_round: f64,
    prev_round: f64,
    loss_rounds: usize,

    // Startup top fate and random-loss restart (`again_on_line`).
    last_fate: PhaseFate,
    top_fate: PhaseFate,
    start_fate: PhaseFate,
    top_open: bool,
    drained: bool,

    // Careful Resume state (RFC 9959).
    pub(crate) cr: Careful,

    // Pacing-gap queue allowance (`keep`).
    gap_mean: Duration,
    gap_dev: Duration,
    q_round: Duration,
    q_last: Duration,
    q_seen: bool,
    q_probe: Duration,
    pub(crate) queues: bool,
}

impl Rate {
    pub(crate) fn new(mss: usize) -> Self {
        let mut r = Self {
            mss,
            init_cwnd: INIT_CWND_PACKETS * mss,
            mode: BbrMode::Startup,
            pacing_gain: BBR_HIGH_GAIN,
            cwnd_gain: BBR_HIGH_GAIN,
            bw: MaxFilter::default(),
            min_rtt: Duration::ZERO,
            min_at: None,
            round: 0,
            next_round_at: 0,
            full_bw: 0.0,
            full_bw_rounds: 0,
            filled: false,
            path_sampled: false,
            cycle_idx: 0,
            cycle_at: None,
            probe_rtt_until: None,
            probe_rtt_from: 0,
            probe_rtt_min: Duration::ZERO,
            rng: Rng::from_clock(),
            round_min_rtt: Duration::ZERO,
            back: Duration::ZERO,
            back_now: None,
            inflated_round: 0,
            hold: false,
            ceiling: 0.0,
            fate: [PhaseFate::default(); 2],
            loss_down: 0.0,
            loss_up: 0.0,
            fate_runs: 0,
            cruise_runs: 0,
            congested: false,
            knee: 0.0,
            knee_step: 0.0,
            raised: false,
            knee_wait: 0,
            knee_clean: 0,
            fruitless: 0,
            cycles: 0,
            since: 0,
            skip: false,
            cyc: [CycleFate::default(); 4],
            sum: [PhaseFate::default(); 3],
            sum_cruise: 0.0,
            round_fate: PhaseFate::default(),
            round_at: None,
            last_round: 0.0,
            prev_round: 0.0,
            loss_rounds: 0,
            last_fate: PhaseFate::default(),
            top_fate: PhaseFate::default(),
            start_fate: PhaseFate::default(),
            top_open: false,
            drained: false,
            cr: Careful::default(),
            gap_mean: Duration::ZERO,
            gap_dev: Duration::ZERO,
            q_round: Duration::ZERO,
            q_last: Duration::ZERO,
            q_seen: false,
            q_probe: Duration::ZERO,
            queues: false,
        };
        r.enter_startup();
        r
    }

    pub(crate) fn enter_startup(&mut self) {
        self.mode = BbrMode::Startup;
        self.pacing_gain = BBR_HIGH_GAIN;
        self.cwnd_gain = BBR_HIGH_GAIN;
    }

    pub(crate) fn on_ack(
        &mut self,
        now: Instant,
        delivered: u64,
        mut rs: RateSample,
        inflight: usize,
    ) {
        let inflight = inflight.saturating_sub(self.unheard());
        if !rs.out.is_zero() && !rs.rtt.is_zero() {
            // What the way back takes beyond its shortest is no queue of this
            // sender's, and the path is no longer for it: an upload goes there
            // beside the download.
            let back = rs.rtt.saturating_sub(rs.out);
            rs.rtt -= back;
            self.back_now = Some(self.back_now.map_or(back, |b| b.min(back)));
        }
        if !rs.out.is_zero() && (self.round_min_rtt.is_zero() || rs.out < self.round_min_rtt) {
            self.round_min_rtt = rs.out;
        }
        if !rs.out.is_zero() && (!self.q_seen || rs.queue < self.q_round) {
            self.q_round = rs.queue;
            self.q_seen = true;
        }
        if !rs.out.is_zero()
            && self.mode == BbrMode::ProbeBW
            && self.cycle_idx < 2
            && rs.queue > self.q_probe
        {
            self.q_probe = rs.queue;
        }
        if rs.prior_delivered >= self.next_round_at {
            self.round += 1;
            self.next_round_at = delivered;
            self.check_full_pipe(rs);
            self.check_startup_queue(rs.app_limited);
            self.round_min_rtt = Duration::ZERO;
            if let Some(back) = self.back_now.take() {
                self.back = back;
            }
            if self.q_seen {
                self.q_last = self.q_round;
                self.q_seen = false;
            }
            let f = self.round_fate;
            if self.mode == BbrMode::Startup {
                self.top_fate = PhaseFate {
                    delivered: self.last_fate.delivered + f.delivered,
                    lost: self.last_fate.lost + f.lost,
                };
                self.last_fate = f;
                self.start_fate.delivered += f.delivered;
                self.start_fate.lost += f.lost;
            }
            self.prev_round = self.last_round;
            self.last_round = 0.0;
            if let Some(round_at) = self.round_at {
                let d = now.saturating_duration_since(round_at);
                if !d.is_zero() {
                    self.last_round = f.delivered / d.as_secs_f64();
                }
            }
            if f.delivered + f.lost >= (LOSS_ROUND_PACKETS * self.mss) as f64 && self.past_line(f) {
                self.loss_rounds += 1;
            } else {
                self.loss_rounds = 0;
            }
            self.round_fate = PhaseFate::default();
            self.round_at = Some(now);
            self.overrun();
        }
        if rs.rate > 0.0 && (!rs.app_limited || rs.rate > self.bw.get()) {
            let mut rate = rs.rate;
            if self.knee > 0.0 && rate > self.knee {
                rate = self.knee;
            }
            self.bw.update(self.round, rate);
            self.path_sampled = self.path_sampled || !rs.app_limited;
        }
        let stale = !self.min_rtt.is_zero()
            && self
                .min_at
                .is_some_and(|at| now.saturating_duration_since(at) > MIN_RTT_WINDOW);
        if !rs.rtt.is_zero() {
            if self.min_rtt.is_zero()
                || rs.rtt <= self.min_rtt
                || (stale && rs.app_limited && self.mode != BbrMode::ProbeRTT)
            {
                self.min_rtt = rs.rtt;
                self.min_at = Some(now);
            } else if rs.rtt <= self.min_rtt + self.keep() && self.mode != BbrMode::ProbeRTT {
                self.min_at = Some(now);
            }
            if self.mode == BbrMode::ProbeRTT
                && self.probe_rtt_until.is_some()
                && (self.probe_rtt_min.is_zero() || rs.rtt < self.probe_rtt_min)
            {
                self.probe_rtt_min = rs.rtt;
            }
        }
        match self.mode {
            BbrMode::Startup => {
                if self.filled {
                    self.mode = BbrMode::Drain;
                    self.pacing_gain = 1.0 / BBR_HIGH_GAIN;
                    self.cwnd_gain = BBR_HIGH_GAIN;
                    self.drained = false;
                    self.top_open = self.fate_runs == 0
                        && self.top_fate.lost > 0.0
                        && self.inflated_round == 0
                        && self.ceiling == 0.0
                        && !self.hold;
                }
            }
            BbrMode::Drain => {
                if (inflight as f64) <= (self.bdp() as f64) * self.loss_factor() {
                    self.drained = true;
                    if self.top_open {
                        self.pacing_gain = PROBE_BW_GAINS[1];
                    } else {
                        self.enter_probe_bw(now);
                    }
                }
            }
            BbrMode::ProbeBW => {
                self.advance_cycle(now, inflight);
            }
            BbrMode::ProbeRTT => {
                if self.probe_rtt_until.is_none() && inflight <= self.out_window() {
                    self.probe_rtt_until = Some(now + PROBE_RTT_TIME);
                    self.probe_rtt_from = self.round;
                } else if let Some(until) = self.probe_rtt_until
                    && self.round > self.probe_rtt_from
                    && now > until
                {
                    if !self.probe_rtt_min.is_zero() {
                        self.min_rtt = self.probe_rtt_min;
                    }
                    self.min_at = Some(now);
                    if self.filled {
                        self.enter_probe_bw(now);
                    } else {
                        self.enter_startup();
                    }
                }
            }
        }
        if self.mode != BbrMode::ProbeRTT
            && !self.min_rtt.is_zero()
            && self
                .min_at
                .is_some_and(|at| now.saturating_duration_since(at) > MIN_RTT_WINDOW)
        {
            self.mode = BbrMode::ProbeRTT;
            self.pacing_gain = 1.0;
            self.cwnd_gain = 1.0;
            self.probe_rtt_until = None;
            self.probe_rtt_min = Duration::ZERO;
        }
    }

    /// HyStart++ conservative slow start on one-way queueing delay.
    pub(crate) fn check_startup_queue(&mut self, app_limited: bool) {
        if self.mode != BbrMode::Startup
            || self.filled
            || self.hold
            || app_limited
            || self.min_rtt.is_zero()
            || self.round_min_rtt.is_zero()
        {
            return;
        }
        let limit = self.min_rtt.mul_f64(STARTUP_QUEUE_RTT) + Duration::from_millis(2);
        if self.round_min_rtt > limit {
            self.inflated_round += 1;
        } else {
            self.inflated_round = 0;
        }
        if self.inflated_round >= STARTUP_QUEUE_ROUNDS {
            self.filled = true;
        } else if self.inflated_round > 0 {
            self.pacing_gain = CSS_GAIN;
        } else {
            self.pacing_gain = BBR_HIGH_GAIN;
        }
    }

    pub(crate) fn phase(&self, app_limited: bool) -> u8 {
        if app_limited && self.mode != BbrMode::Startup && self.pacing_gain <= 1.0 {
            return 0;
        }
        if self.mode == BbrMode::Drain {
            return if self.drained { 0 } else { PHASE_UNCOUNTED };
        }
        if self.mode != BbrMode::ProbeBW {
            return PHASE_UNCOUNTED;
        }
        if self.pacing_gain < 1.0 {
            0
        } else if self.pacing_gain > 1.0 {
            2
        } else {
            1
        }
    }

    pub(crate) fn fate_of(&mut self, phase: u8, delivered: f64, lost: f64) {
        self.round_fate.lost += lost;
        self.round_fate.delivered += delivered;
        if phase > 1 {
            return;
        }
        let idx = phase as usize;
        self.fate[idx].lost += lost;
        self.fate[idx].delivered += delivered;
        self.fold_fate();
    }

    fn fold_fate(&mut self) {
        const MIN_BYTES: f64 = (64 << 10) as f64;
        let need = if self.fate_runs == 0 {
            (LOSS_ROUND_PACKETS * self.mss) as f64
        } else {
            MIN_BYTES
        };
        let d = self.fate[0];
        if d.delivered + d.lost >= need {
            let ld = d.lost / (d.delivered + d.lost);
            if self.fate_runs == 0 {
                self.loss_down = ld;
            } else {
                self.loss_down += (ld - self.loss_down) / 4.0;
            }
            self.fate_runs += 1;
            self.fate[0] = PhaseFate::default();
            if self.top_open {
                self.top_open = false;
                self.again_on_line(d);
            }
        }
        let u = self.fate[1];
        if u.delivered + u.lost >= MIN_BYTES {
            let lu = u.lost / (u.delivered + u.lost);
            if self.cruise_runs == 0 {
                self.loss_up = lu;
            } else {
                self.loss_up += (lu - self.loss_up) / 4.0;
            }
            self.cruise_runs += 1;
            self.fate[1] = PhaseFate::default();
        }
        self.congested = self.cruise_runs > 0
            && self.fate_runs > 0
            && self.loss_up > self.loss_down + (0.02_f64).max(self.loss_down / 2.0);
    }

    pub(crate) fn cycle_id(&mut self, app_limited: bool) -> u8 {
        if self.mode != BbrMode::ProbeBW {
            return 0;
        }
        let idx = (self.cycles as usize) % 4;
        if app_limited {
            self.cyc[idx].full = false;
            return 0;
        }
        self.cyc[idx].id
    }

    pub(crate) fn cycle_fate_of(&mut self, id: u8, phase: u8, delivered: f64, lost: f64) {
        if id == 0 || phase > 2 {
            return;
        }
        for c in &mut self.cyc {
            if c.id == id {
                c.fate[phase as usize].lost += lost;
                c.fate[phase as usize].delivered += delivered;
                return;
            }
        }
    }

    pub(crate) fn begin_cycle(&mut self, full: bool) {
        self.cycles += 1;
        let skip_period = 1_u64 << self.fruitless.min(3);
        self.skip = !full || (self.fruitless > 0 && !self.cycles.is_multiple_of(skip_period));
        self.q_probe = Duration::ZERO;
        let idx = (self.cycles as usize) % 4;
        self.cyc[idx] = CycleFate {
            n: self.cycles,
            id: (1 + self.cycles % 255) as u8,
            full: !self.skip,
            cruise: Duration::ZERO,
            fate: [PhaseFate::default(); 3],
        };
    }

    /// Compares same-cycle `down`/`cruise`/`probe` loss to distinguish random
    /// loss from a policer/limiter knee.
    pub(crate) fn judge_cycle(&mut self, c: CycleFate) {
        if !c.full || c.n < self.since || self.mode != BbrMode::ProbeBW {
            return;
        }
        self.sum_cruise = self.sum_cruise * 3.0 / 4.0 + c.cruise.as_secs_f64();
        let mut l = [0.0_f64; 3];
        let mut sd = [0.0_f64; 3];
        for k in 0..3 {
            self.sum[k].delivered = self.sum[k].delivered * 3.0 / 4.0 + c.fate[k].delivered;
            self.sum[k].lost = self.sum[k].lost * 3.0 / 4.0 + c.fate[k].lost;
        }
        for k in 0..3 {
            let total = self.sum[k].delivered + self.sum[k].lost;
            let n = total / self.mss as f64;
            if n < KNEE_PACKETS || self.sum_cruise <= 0.0 {
                return;
            }
            l[k] = self.sum[k].lost / total;
            sd[k] = (l[k] * (1.0 - l[k]) / n).sqrt();
        }
        const DOWN: usize = 0;
        const CRUISE: usize = 1;
        const PROBE: usize = 2;
        let gain = PROBE_BW_GAINS[0];
        let over = l[CRUISE] - l[DOWN] > (0.02_f64).max(2.0 * sd[CRUISE].hypot(sd[DOWN]));
        let extra = (gain * (1.0 - l[PROBE]) - (1.0 - l[CRUISE])) / (gain - 1.0);
        let doubt = 2.0 * (gain * sd[PROBE]).hypot(sd[CRUISE]) / (gain - 1.0);
        let room = extra - doubt > (1.0 - l[DOWN]) / 2.0;
        let none = extra + doubt < (1.0 - l[DOWN]) / 2.0;
        let delivered = self.sum[CRUISE].delivered / self.sum_cruise;

        if over && (none || self.raised) {
            if self.raised {
                self.knee_wait = (2 * self.knee_wait.max(1)).min(64);
            }
            self.raised = false;
            self.set_knee(delivered);
        } else if over {
            // Lost at the rate, and the probe's extra not clearly lost: no word yet.
        } else if self.knee > 0.0 && (room || self.raised) {
            self.fruitless = 0;
            if self.raised {
                self.raised = false;
                self.knee_wait = 1;
                if self.knee_step >= gain - 1.0 {
                    self.knee = 0.0;
                    return;
                }
            }
            if !room {
                return;
            }
            self.knee_clean += 1;
            if self.knee_clean < self.knee_wait {
                return;
            }
            self.knee *= 1.0 + self.knee_step;
            self.knee_step = (2.0 * self.knee_step).min(gain - 1.0);
            self.bw.reset(self.round, self.knee);
            self.raised = true;
            self.knee_clean = 0;
            self.reset_cycle_sum();
        } else if none {
            self.fruitless += 1;
            self.knee_clean = 0;
        } else if room {
            self.fruitless = 0;
        }
    }

    fn reset_cycle_sum(&mut self) {
        self.sum = [PhaseFate::default(); 3];
        self.sum_cruise = 0.0;
        self.since = self.cycles + 1;
    }

    fn set_knee(&mut self, v: f64) {
        self.knee = v;
        self.bw.reset(self.round, v);
        self.knee_step = 1.0 / 32.0;
        self.knee_clean = 0;
        self.fruitless = 0;
        self.reset_cycle_sum();
    }

    fn overrun(&mut self) {
        if self.mode != BbrMode::Startup || self.hold || self.loss_rounds < LOSS_ROUNDS_OVER {
            return;
        }
        let hi = self.last_round.max(self.prev_round);
        let lo = self.last_round.min(self.prev_round);
        if lo <= 0.0 || lo < ALIKE_SHARE * hi {
            return;
        }
        if hi < self.bw.get() {
            self.bw.reset(self.round, hi);
        }
        self.filled = true;
    }

    fn past_line(&self, f: PhaseFate) -> bool {
        if self.fate_runs == 0 || self.congested || self.mss == 0 {
            return f.lost > f.delivered;
        }
        let mss = self.mss as f64;
        let n = ((f.delivered + f.lost) / mss + 0.5) as usize;
        let k = (f.lost / mss + 0.5) as usize;
        let edge = 1.0 / (n + 2) as f64;
        let q = self.loss_down.clamp(edge, 1.0 - edge);
        too_many(n, k, q)
    }

    fn again_on_line(&mut self, d: PhaseFate) {
        if self.mode != BbrMode::Drain || self.mss == 0 {
            return;
        }
        let mss = self.mss as f64;
        let count = |f: PhaseFate| -> (usize, usize) {
            (
                ((f.delivered + f.lost) / mss + 0.5) as usize,
                (f.lost / mss + 0.5) as usize,
            )
        };
        let (n, lost) = count(d);
        let (tn, tk) = count(self.top_fate);
        let earlier = PhaseFate {
            delivered: (self.start_fate.delivered - self.top_fate.delivered).max(0.0),
            lost: (self.start_fate.lost - self.top_fate.lost).max(0.0),
        };
        let (en, ek) = count(earlier);
        if more_than(tn, tk, n, lost) < LOSS_ALARM || more_than(tn, tk, en, ek) < LOSS_ALARM {
            let v = self.bw.get();
            if v > 0.0 && (self.bdp_gain(PROBE_BW_GAINS[1]) as f64) >= KNEE_PACKETS * mss {
                self.set_knee(v);
            }
        } else if lost > 0 {
            let denom = (tn + en + n) as f64;
            if denom > 0.0 {
                self.loss_down = (tk + ek + lost) as f64 / denom;
            }
            self.filled = false;
            self.full_bw = 0.0;
            self.full_bw_rounds = 0;
            self.loss_rounds = 0;
            self.inflated_round = 0;
            self.enter_startup();
        }
    }

    /// How much more than the estimated rate to send so that the estimate
    /// arrives: `1 / (1 - p)` for random loss `p`, or `1.0` when loss looks
    /// congestive or is not yet measured.
    pub(crate) fn loss_factor(&self) -> f64 {
        if self.fate_runs < 1 || self.congested || self.loss_down >= 1.0 {
            return 1.0;
        }
        1.0 / (1.0 - self.loss_down)
    }

    fn check_full_pipe(&mut self, rs: RateSample) {
        if self.filled || self.hold || rs.app_limited {
            return;
        }
        let bw = self.bw.get();
        if self.ceiling > 0.0 && bw >= CR_CEILING * self.ceiling {
            self.filled = true;
            return;
        }
        if bw >= self.full_bw * 1.25 {
            self.full_bw = bw;
            self.full_bw_rounds = 0;
            return;
        }
        self.full_bw_rounds += 1;
        if self.full_bw_rounds >= 3 {
            self.filled = true;
        }
    }

    fn enter_probe_bw(&mut self, now: Instant) {
        self.mode = BbrMode::ProbeBW;
        self.cwnd_gain = 2.0;
        self.cycle_idx = 2 + self.rng.intn(6);
        self.begin_cycle(false);
        self.pacing_gain = PROBE_BW_GAINS[self.cycle_idx];
        self.cycle_at = Some(now);
    }

    fn advance_cycle(&mut self, now: Instant, inflight: usize) {
        let cycle_elapsed = self
            .cycle_at
            .map(|at| now.saturating_duration_since(at))
            .unwrap_or_default();
        let elapsed = cycle_elapsed > self.min_rtt;
        if (self.pacing_gain - 1.25).abs() < f64::EPSILON {
            if !elapsed || inflight < self.bdp_gain(1.25) {
                return;
            }
        } else if (self.pacing_gain - 0.75).abs() < f64::EPSILON {
            if !elapsed && inflight > self.bdp() {
                return;
            }
        } else if !elapsed {
            return;
        }
        if (self.pacing_gain - 1.0).abs() < f64::EPSILON {
            self.cyc[(self.cycles as usize) % 4].cruise += cycle_elapsed;
        }
        self.cycle_idx = (self.cycle_idx + 1) % PROBE_BW_GAINS.len();
        match self.cycle_idx {
            0 => self.begin_cycle(true),
            2 => {
                let prev = self.cyc[(self.cycles.wrapping_sub(1) as usize) % 4];
                self.judge_cycle(prev);
                if !self.skip {
                    self.queues = self.q_probe > self.keep();
                    self.q_probe = Duration::ZERO;
                }
            }
            _ => {}
        }
        self.pacing_gain = PROBE_BW_GAINS[self.cycle_idx];
        if self.skip && self.cycle_idx < 2 {
            self.pacing_gain = 1.0;
        }
        self.cycle_at = Some(now);
    }

    #[inline]
    pub(crate) fn bdp(&self) -> usize {
        self.bdp_gain(1.0)
    }

    pub(crate) fn bdp_gain(&self, g: f64) -> usize {
        let bw = self.bw.get();
        if bw == 0.0 || self.min_rtt.is_zero() {
            return self.init_cwnd;
        }
        let v = g * bw * self.min_rtt.as_secs_f64();
        if v <= 0.0 || !v.is_finite() {
            0
        } else {
            v as usize
        }
    }

    /// How many bytes may be in flight: on the way out, and arrived with word of
    /// it still to come.
    pub(crate) fn cwnd(&self) -> usize {
        self.out_window().saturating_add(self.unheard())
    }

    /// How much has arrived by the time that word of it, at its quickest, would be
    /// here, and waits on the way back behind what else goes there. Counted as on
    /// the way out, it would fill the window of a download beside an upload.
    ///
    /// No more than twice what the last round brought: `bw` is the most of many rounds,
    /// and by it alone a path that suddenly delivers little, with its reports late, was
    /// sent ever more, up to a hundred times what it takes.
    pub(crate) fn unheard(&self) -> usize {
        let rate = (self.bw.get() * self.loss_factor()).min(2.0 * self.last_round);
        (rate * self.back.as_secs_f64()) as usize
    }

    /// How many bytes may be on the way out.
    fn out_window(&self) -> usize {
        if self.mode == BbrMode::ProbeRTT {
            return (MIN_CWND_PACKETS * self.mss).max(self.bdp_gain(0.5));
        }
        let mut w = (self.bdp_gain(self.cwnd_gain) as f64 * self.loss_factor()) as usize;
        w = w.saturating_add(3 * self.mss);
        if self.bw.get() == 0.0 || (!self.path_sampled && w < self.init_cwnd) {
            w = self.init_cwnd;
        }
        w.max(MIN_CWND_PACKETS * self.mss)
    }

    /// The queue the path is to hold on the way out while cruising so it does
    /// not stall waiting for sender gaps.
    #[inline]
    pub(crate) fn keep(&self) -> Duration {
        self.gap_mean + self.gap_dev.mul_f64(2.0)
    }

    /// Records how long the sender went without sending while it had something
    /// to send.
    pub(crate) fn gap(&mut self, d: Duration) {
        if self.gap_mean.is_zero() {
            self.gap_mean = d;
            self.gap_dev = d / 2;
            return;
        }
        let abs_diff = self.gap_mean.abs_diff(d);
        self.gap_dev = if abs_diff >= self.gap_dev {
            self.gap_dev + (abs_diff - self.gap_dev) / 4
        } else {
            self.gap_dev - (self.gap_dev - abs_diff) / 4
        };
        self.gap_mean = if d >= self.gap_mean {
            self.gap_mean + (d - self.gap_mean) / 8
        } else {
            self.gap_mean - (self.gap_mean - d) / 8
        };
    }

    pub(crate) fn gain(&self) -> f64 {
        let mut g = self.pacing_gain;
        if self.mode == BbrMode::ProbeBW
            && (g - 1.0).abs() < f64::EPSILON
            && !self.min_rtt.is_zero()
            && self.queues
            && self.knee == 0.0
        {
            let diff = self.keep().as_secs_f64() - self.q_last.as_secs_f64();
            g += (diff / self.min_rtt.as_secs_f64()).clamp(0.0, PROBE_BW_GAINS[0] - 1.0);
        }
        g
    }

    pub(crate) fn pacing_rate(&self, srtt: Duration) -> f64 {
        let srtt = if srtt.is_zero() { INITIAL_RTT } else { srtt };
        let srtt_s = srtt.as_secs_f64();
        let mut floor = (MIN_CWND_PACKETS * self.mss) as f64 / srtt_s;
        let initial = self.pacing_gain * (self.init_cwnd as f64) / srtt_s;
        let bw = self.bw.get();
        if bw > 0.0 {
            if !self.filled {
                floor = floor.max(initial);
            }
            (self.gain() * bw * self.loss_factor()).max(floor)
        } else {
            initial.max(floor)
        }
    }
}
