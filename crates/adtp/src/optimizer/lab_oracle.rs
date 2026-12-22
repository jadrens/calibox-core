//! Evaluation-only hook for `adtp_lab`: clairvoyant pacing over a known bottleneck schedule.

use crate::clock::Instant;
use std::cell::RefCell;

#[derive(Clone, Debug)]
pub struct Oracle {
    pub epoch: Instant,
    /// `(start_s, bottleneck bytes/s, base rtt s)` for client->server and server->client.
    pub up: Vec<(f64, f64, f64)>,
    pub down: Vec<(f64, f64, f64)>,
    pub gain: f64,
    /// When `true`, cap rate by a causal slow-start envelope (IW 24 KiB, doubling per RTT).
    pub slow_start: bool,
}

thread_local! {
    pub static ORACLE: RefCell<Option<Oracle>> = const { RefCell::new(None) };
}

pub fn rate(is_client: bool, now: Instant) -> Option<(f64, f64)> {
    ORACLE.with(|o| {
        let o = o.borrow();
        let o = o.as_ref()?;
        let t = now.saturating_duration_since(o.epoch).as_secs_f64();
        let s = if is_client { &o.up } else { &o.down };
        let mut cur = s[0];
        for e in s {
            if e.0 <= t {
                cur = *e;
            }
        }
        let mut r = cur.1 * o.gain;
        if o.slow_start {
            let rtt = cur.2.max(0.005);
            r = r.min(24_576.0 / rtt * 2f64.powf((t / rtt - 1.0).clamp(0.0, 40.0)));
        }
        Some((r, cur.2))
    })
}
