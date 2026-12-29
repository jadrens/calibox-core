use std::sync::{Arc, Mutex};
use std::time::Duration;

use crate::clock::Instant;

/// Userspace timer-wheel coalescing horizon (1 ms, matching Tokio's timer tick).
/// Packets whose virtual departure time is within 1 ms of `now` depart immediately while
/// preserving exact long-term average pacing rate via `next_send_time` debt accounting.
const PACER_TIMER_GRANULARITY: Duration = Duration::from_millis(1);

/// Earliest Departure Time (EDT) pacer preventing micro-bursts.
#[derive(Clone, Debug)]
pub struct EdtPacer {
    next_send_time: Instant,
    max_burst_bytes: u64,
}

impl EdtPacer {
    pub fn new(max_burst_bytes: u64) -> Self {
        Self {
            next_send_time: Instant::now(),
            max_burst_bytes: max_burst_bytes.max(1500),
        }
    }

    /// Peek how long until the next paced packet may depart without modifying pacer state.
    /// Returns `Duration::ZERO` when `next_send_time` is within `PACER_TIMER_GRANULARITY` (1 ms)
    /// so sub-millisecond sleeps never trigger 1–2 ms Tokio timer-wheel overshoot stalls.
    #[inline]
    pub fn peek_wait(&self, now: Instant) -> Duration {
        let wait = self.next_send_time.saturating_duration_since(now);
        if wait < PACER_TIMER_GRANULARITY {
            Duration::ZERO
        } else {
            wait
        }
    }

    /// Number of `wire_pkt_bytes` packets that may depart within the 500 us pacer horizon
    /// (up to 16), allowing GSO/`sendmmsg` batching well below 500 MB/s.
    #[inline]
    pub fn ready_batch_packets(
        &self,
        wire_pkt_bytes: u64,
        pacing_rate_bps: u64,
        now: Instant,
    ) -> usize {
        if pacing_rate_bps >= 500_000_000 {
            return 16;
        }
        let rate = pacing_rate_bps.max(16_384);
        let eff_burst = (rate / 500).clamp(4_500, self.max_burst_bytes);
        let max_credit_ns = ((u128::from(eff_burst) * 1_000_000_000) / u128::from(rate))
            .min(u128::from(u64::MAX)) as u64;
        let earliest = now
            .checked_sub(Duration::from_nanos(max_credit_ns))
            .unwrap_or(now);
        let eff_next = self.next_send_time.max(earliest);
        let horizon = now + Duration::from_micros(500);
        if eff_next >= horizon {
            return 0;
        }
        let avail_ns = horizon.saturating_duration_since(eff_next).as_nanos();
        let avail_bytes = ((avail_ns * u128::from(rate)) / 1_000_000_000) as u64;
        (1 + (avail_bytes / wire_pkt_bytes.max(1)) as usize).min(16)
    }

    /// Charge `bytes` sent at `pacing_rate_bps` to the virtual departure clock without blocking.
    /// Burst credit scales with rate (~2 ms of wire bytes, clamped to `[4.5 KiB, max_burst_bytes]`)
    /// so shallow ISP token-bucket policers (e.g. 20 Mbps / 32 KiB) stay well below bucket overflow
    /// while absorbing 1 ms OS/Tokio wakeup jitter without discarding pacing credit.
    #[inline]
    pub fn charge(&mut self, bytes: u64, pacing_rate_bps: u64, now: Instant) {
        let rate = pacing_rate_bps.max(16_384);
        let eff_burst = (rate / 500).clamp(4_500, self.max_burst_bytes);
        let max_credit_ns = ((u128::from(eff_burst) * 1_000_000_000) / u128::from(rate))
            .min(u128::from(u64::MAX)) as u64;
        let earliest = now
            .checked_sub(Duration::from_nanos(max_credit_ns))
            .unwrap_or(now);
        if self.next_send_time < earliest {
            self.next_send_time = earliest;
        }
        let tx_ns = ((u128::from(bytes) * 1_000_000_000) / u128::from(rate))
            .min(u128::from(u64::MAX)) as u64;
        self.next_send_time += Duration::from_nanos(tx_ns);
    }

    /// Return the duration to wait before sending a packet of `bytes` at `pacing_rate_bps`,
    /// advancing the virtual departure clock.
    pub fn schedule(&mut self, bytes: u64, pacing_rate_bps: u64, now: Instant) -> Duration {
        let rate = pacing_rate_bps.max(16_384);
        let eff_burst = (rate / 500).clamp(4_500, self.max_burst_bytes);
        let max_credit_ns = ((u128::from(eff_burst) * 1_000_000_000) / u128::from(rate))
            .min(u128::from(u64::MAX)) as u64;
        let earliest = now
            .checked_sub(Duration::from_nanos(max_credit_ns))
            .unwrap_or(now);
        if self.next_send_time < earliest {
            self.next_send_time = earliest;
        }
        let wait = self.next_send_time.saturating_duration_since(now);
        let tx_ns = ((u128::from(bytes) * 1_000_000_000) / u128::from(rate))
            .min(u128::from(u64::MAX)) as u64;
        self.next_send_time += Duration::from_nanos(tx_ns);
        wait
    }
}

/// Configured ceiling (`max-rate-bps`) shared by every connection of one pool or listener.
#[derive(Debug)]
pub struct RateCap {
    rate: u64,
    clock: Mutex<EdtPacer>,
}

impl RateCap {
    /// `None` when `rate` is 0, the unlimited default.
    pub fn new(rate: u64) -> Option<Arc<Self>> {
        (rate > 0).then(|| {
            Arc::new(Self {
                rate,
                clock: Mutex::new(EdtPacer::new(24 * 1024)),
            })
        })
    }
}

/// A connection's own pacer behind the shared ceiling, if one is configured.
#[derive(Clone, Debug)]
pub struct CappedPacer {
    own: EdtPacer,
    cap: Option<Arc<RateCap>>,
}

impl CappedPacer {
    pub fn new(max_burst_bytes: u64, cap: Option<Arc<RateCap>>) -> Self {
        Self {
            own: EdtPacer::new(max_burst_bytes),
            cap,
        }
    }

    /// The controller's rate, held to the ceiling.
    #[inline]
    pub fn rate(&self, wanted: u64) -> u64 {
        self.cap.as_ref().map_or(wanted, |c| wanted.min(c.rate))
    }

    #[inline]
    pub fn peek_wait(&self, now: Instant) -> Duration {
        let own = self.own.peek_wait(now);
        match &self.cap {
            Some(c) => own.max(c.clock.lock().unwrap().peek_wait(now)),
            None => own,
        }
    }

    #[inline]
    pub fn ready_batch_packets(
        &self,
        wire_pkt_bytes: u64,
        pacing_rate_bps: u64,
        now: Instant,
    ) -> usize {
        let own = self
            .own
            .ready_batch_packets(wire_pkt_bytes, pacing_rate_bps, now);
        match &self.cap {
            Some(c) => own.min(c.clock.lock().unwrap().ready_batch_packets(
                wire_pkt_bytes,
                c.rate,
                now,
            )),
            None => own,
        }
    }

    #[inline]
    pub fn charge(&mut self, bytes: u64, pacing_rate_bps: u64, now: Instant) {
        self.charge_with_headers(bytes, 0, pacing_rate_bps, now);
    }

    /// The ceiling is for all that goes over the wire, `pacing_rate_bps` for `bytes` only.
    #[inline]
    pub fn charge_with_headers(
        &mut self,
        bytes: u64,
        headers: u64,
        pacing_rate_bps: u64,
        now: Instant,
    ) {
        self.own.charge(bytes, pacing_rate_bps, now);
        if let Some(c) = &self.cap {
            c.clock.lock().unwrap().charge(bytes + headers, c.rate, now);
        }
    }
}
