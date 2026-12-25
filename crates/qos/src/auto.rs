//! Passive bandwidth estimate.
//!
//! There is nothing to measure against but the traffic itself, so the link stays unshaped
//! until several classes compete and the total stops growing. That plateau is taken as the
//! capacity. Shaping slightly below it moves the queue from the network into the shaper,
//! where weights can act. Regular probes above the estimate notice when it was too low.

use std::time::Duration;
use tokio::time::Instant;

pub(crate) const WINDOW: Duration = Duration::from_millis(400);
const PLATEAU: usize = 3;
const FLOOR: f64 = 64.0 * 1024.0;
const HEADROOM: f64 = 0.95;
const PROBE_GAIN: f64 = 1.25;
const PROBE_MIN: Duration = Duration::from_secs(5);
const PROBE_MAX: Duration = Duration::from_secs(40);

/// What one measurement window saw.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Sample {
    /// Bytes per second.
    pub rate: f64,
    /// Some flow had to wait for its share.
    pub blocked: bool,
    /// More than one class sent traffic.
    pub contended: bool,
}

#[derive(Debug)]
enum Phase {
    /// Unshaped, collecting rates until they level off.
    Search { recent: [f64; PLATEAU], seen: usize },
    Shape {
        estimate: f64,
        probe_at: Instant,
        idle: usize,
    },
    /// Shaped above the estimate. The first window only lets senders ramp up.
    Probe { estimate: f64, warm: bool },
}

const SEARCH: Phase = Phase::Search {
    recent: [0.0; PLATEAU],
    seen: 0,
};

#[derive(Debug)]
pub(crate) struct Auto {
    phase: Phase,
    /// Slowly forgotten maximum, to tell a full link from light steady traffic.
    peak: f64,
    probe_every: Duration,
}

impl Auto {
    pub fn new() -> Self {
        Self {
            phase: SEARCH,
            peak: 0.0,
            probe_every: PROBE_MIN,
        }
    }

    /// The rate to shape to, or `None` to leave the link alone.
    pub fn cap(&self) -> Option<f64> {
        match self.phase {
            Phase::Search { .. } => None,
            Phase::Shape { estimate, .. } => Some((estimate * HEADROOM).max(FLOOR)),
            Phase::Probe { estimate, .. } => Some((estimate * PROBE_GAIN).max(FLOOR)),
        }
    }

    /// The traffic paused: whatever was learned about contention is stale.
    pub fn idle(&mut self) {
        self.phase = SEARCH;
    }

    pub fn sample(&mut self, now: Instant, sample: Sample) {
        let Sample {
            rate,
            blocked,
            contended,
        } = sample;
        self.peak = rate.max(self.peak * 0.98);
        let shape = |estimate, wait| Phase::Shape {
            estimate,
            probe_at: now + wait,
            idle: 0,
        };
        match &mut self.phase {
            Phase::Search { recent, seen } => {
                if !contended {
                    *seen = 0;
                    return;
                }
                recent[*seen % PLATEAU] = rate;
                *seen += 1;
                let high = recent.iter().copied().fold(0.0, f64::max);
                let low = recent.iter().copied().fold(f64::INFINITY, f64::min);
                if *seen >= PLATEAU && low >= high * 0.85 && high >= self.peak * 0.5 && low > FLOOR
                {
                    self.phase = shape(
                        recent.iter().sum::<f64>() / PLATEAU as f64,
                        self.probe_every,
                    );
                }
            }
            Phase::Shape {
                estimate,
                probe_at,
                idle,
            } => {
                if !blocked || !contended {
                    *idle += 1;
                    if *idle >= PLATEAU {
                        self.phase = SEARCH;
                    }
                    return;
                }
                *idle = 0;
                if rate < *estimate * HEADROOM * 0.85 {
                    // Flows are waiting, yet less arrives than allowed: the link got slower.
                    self.phase = shape(rate, self.probe_every);
                } else if now >= *probe_at {
                    self.phase = Phase::Probe {
                        estimate: *estimate,
                        warm: false,
                    };
                }
            }
            Phase::Probe { estimate, warm } => {
                if !*warm {
                    *warm = true;
                } else if rate > *estimate * 1.08 {
                    self.probe_every = PROBE_MIN;
                    self.phase = SEARCH;
                } else {
                    self.probe_every = (self.probe_every * 2).min(PROBE_MAX);
                    self.phase = shape(rate.max(*estimate * 0.5), self.probe_every);
                }
            }
        }
    }
}
