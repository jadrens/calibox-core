// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

//! Token-bucket pacer for spacing datagram sends to a target byte rate.

use std::time::{Duration, Instant};

/// How much sending time the token bucket may hold. Held in time rather than
/// bytes so it stays small on both slow and fast links (2 ms matches quic-go's
/// `minPacingDelay + TimerGranularity`).
pub const BURST_ALLOWANCE: Duration = Duration::from_millis(2);

/// Default upper bound on burst bytes when `max_burst <= 0.0`.
pub const DEFAULT_MAX_BURST: f64 = 64.0 * 1024.0;

/// Non-blocking result of asking [`Pacer::prepare`] for permission to send.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PacerDecision {
    /// Datagram admitted immediately; tokens have already been deducted.
    Send,
    /// Caller should wait for the returned duration and then call
    /// [`Pacer::commit_wait`].
    Wait(Duration),
    /// Waiting would exceed `max_wait`; shed the datagram to avoid unbounded
    /// queueing.
    Drop,
}

/// Applies an optional configured rate cap (`bytes/sec`) to a measured pacing
/// rate (`bytes/sec`). Non-positive `rate` means unlimited unless `cap` is set.
#[inline]
pub fn max_rate(rate: f64, cap: Option<f64>) -> f64 {
    match cap {
        Some(limit) if limit > 0.0 => {
            if rate > 0.0 {
                rate.min(limit)
            } else {
                limit
            }
        }
        _ => rate,
    }
}

/// Token bucket that spaces a send stream out to a target byte rate.
///
/// Not internally synchronized: use one `Pacer` per send task/thread.
pub struct Pacer {
    tokens: f64,
    max_burst: f64,
    last: Instant,
    held: bool,
}

impl Pacer {
    /// Creates a pacer allowing bursts of [`BURST_ALLOWANCE`] at the paced
    /// rate, capped at `max_burst` bytes (`<= 0.0` defaults to 64 KiB).
    pub fn new(max_burst: f64) -> Self {
        let max_burst = if max_burst <= 0.0 {
            DEFAULT_MAX_BURST
        } else {
            max_burst
        };
        Self {
            tokens: 0.0,
            max_burst,
            last: Instant::now(),
            held: false,
        }
    }

    /// Reports whether the datagram last passed to `pace` / `prepare` was held
    /// back (waited for its turn or was shed).
    #[inline]
    pub fn held(&self) -> bool {
        self.held
    }

    /// Admits one datagram of `n` bytes at `rate` bytes/sec, blocking up to
    /// `max_wait` via `std::thread::sleep`. Returns `true` if the datagram
    /// should be dropped rather than queued.
    pub fn pace(&mut self, rate: f64, n: usize, max_wait: Duration) -> bool {
        match self.prepare(rate, n, max_wait, Instant::now()) {
            PacerDecision::Send => false,
            PacerDecision::Drop => true,
            PacerDecision::Wait(wait) => {
                std::thread::sleep(wait);
                self.commit_wait(rate, n, Instant::now());
                false
            }
        }
    }

    /// Non-blocking decision step for async callers.
    ///
    /// On [`PacerDecision::Send`], tokens are already deducted. On
    /// [`PacerDecision::Wait`], the caller should sleep for `wait` and then
    /// invoke [`Pacer::commit_wait`] with the wake timestamp so any sleep
    /// overrun (up to [`BURST_ALLOWANCE`]) is credited fairly.
    pub fn prepare(
        &mut self,
        rate: f64,
        n: usize,
        max_wait: Duration,
        now: Instant,
    ) -> PacerDecision {
        self.held = false;
        if rate <= 0.0 {
            return PacerDecision::Send;
        }
        let elapsed = now.saturating_duration_since(self.last);
        self.tokens += rate * elapsed.as_secs_f64();
        let mut depth = rate * BURST_ALLOWANCE.as_secs_f64();
        if depth > self.max_burst {
            depth = self.max_burst;
        }
        let need = n as f64;
        if depth < need {
            // A bucket shallower than the datagram in hand admits it only after
            // a wait, however long the sender was silent before.
            depth = need;
        }
        if self.tokens > depth {
            self.tokens = depth;
        }
        self.last = now;
        if self.tokens >= need {
            self.tokens -= need;
            return PacerDecision::Send;
        }
        self.held = true;
        let wait_secs = (need - self.tokens) / rate;
        let wait = if wait_secs <= 0.0 || !wait_secs.is_finite() {
            Duration::ZERO
        } else {
            Duration::from_secs_f64(wait_secs)
        };
        if wait > max_wait {
            return PacerDecision::Drop;
        }
        PacerDecision::Wait(wait)
    }

    /// Completes a [`PacerDecision::Wait`] after sleeping until `now`.
    pub fn commit_wait(&mut self, rate: f64, n: usize, now: Instant) {
        let elapsed = now.saturating_duration_since(self.last);
        self.tokens += rate * elapsed.as_secs_f64() - n as f64;
        self.last = now;
    }

    /// Deducts `n` more bytes from what may be sent, for bytes sent beyond what
    /// `pace` admitted.
    #[inline]
    pub fn spend(&mut self, n: usize) {
        self.tokens -= n as f64;
    }
}

impl Default for Pacer {
    fn default() -> Self {
        Self::new(0.0)
    }
}
