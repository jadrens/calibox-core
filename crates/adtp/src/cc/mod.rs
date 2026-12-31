//! ADTP v1 Congestion Control (Retransmit Mode: `Bbr3`, `Copa`, `BrutalGuarded`, `Brutal`),
//! EDT Pacer, and Lossless Hot-Switching (`CcStateSnapshot`).

mod bbr3;
mod brutal;
mod copa;
mod pacer;
#[cfg(test)]
mod tests;

use std::time::Duration;

use crate::clock::Instant;

use crate::arq::DeliveryRateSample;
use crate::config::{CcAlgo, Startup, StartupOverrides};

pub use bbr3::Bbr3;
pub use brutal::BrutalCc;
pub use copa::Copa;
pub use pacer::{CappedPacer, EdtPacer, RateCap};

/// Default initial congestion window (24 KiB ≈ 17 MSS: 1.6x Linux TCP IW10 for fast WAN
/// ramp-up while fitting cleanly inside 32 KiB shallow ISP token-bucket policers on RTT 1).
pub const INITIAL_CWND_BYTES: u64 = 24 * 1024;
/// Minimum congestion window (4 MSS ~ 6 KiB).
pub const MIN_CWND_BYTES: u64 = 6 * 1024;
/// Maximum congestion window (32 MiB).
pub const MAX_CWND_BYTES: u64 = 32 * 1024 * 1024;

/// Unified CC state snapshot for lossless algorithm hot-switching (ADTP v1 §8.2).
#[derive(Clone, Copy, Debug)]
pub struct CcStateSnapshot {
    pub cwnd_bytes: u64,
    pub pacing_rate_bps: u64,
    pub min_rtt_us: u64,
    pub srtt_us: u64,
    pub est_btl_bw_bps: u64,
    pub bytes_in_flight: u64,
    pub last_switch_instant: Instant,
}

impl Default for CcStateSnapshot {
    fn default() -> Self {
        Self {
            cwnd_bytes: INITIAL_CWND_BYTES,
            pacing_rate_bps: 64 * 1024 * 1024, // 64 MB/s initial pacing before first RTT sample
            min_rtt_us: 100_000,
            srtt_us: 100_000,
            est_btl_bw_bps: 16 * 1024 * 1024,
            bytes_in_flight: 0,
            last_switch_instant: Instant::now(),
        }
    }
}

/// Peak physical delivery measured over a full bulk RTT.
#[derive(Clone, Copy, Debug)]
pub struct RetxPath {
    pub(crate) reverse: bool,
    pub(crate) rate: u64,
    pub(crate) rtt_us: u64,
    pub(crate) observed: Instant,
}

/// Pluggable congestion control trait.
pub trait CongestionController: Send + Sync {
    fn algo(&self) -> CcAlgo;
    fn resume(&mut self, _path: RetxPath) -> bool {
        false
    }
    fn is_resuming(&self) -> bool {
        false
    }
    fn cancel_resume(&mut self) {}
    fn confirmed_decline(&self) -> bool {
        false
    }
    fn learned_path(&self) -> Option<RetxPath> {
        None
    }
    fn set_startup(&mut self, startup: Startup) {
        self.configure_startup(startup, StartupOverrides::default());
    }
    fn configure_startup(&mut self, _startup: Startup, _overrides: StartupOverrides) {}
    fn set_ml_startup(&mut self, _enabled: bool) {}
    fn startup_profile(&self) -> &'static str {
        "base"
    }
    fn state_name(&self) -> &'static str {
        "CC"
    }
    fn est_bw_bps(&self) -> u64 {
        self.pacing_rate_bps()
    }
    fn est_loss_rate(&self) -> Option<f64> {
        None
    }
    fn cwnd_bytes(&self) -> u64;
    fn pacing_rate_bps(&self) -> u64;
    fn on_packet_sent(&mut self, bytes: u64, now: Instant);
    /// Notify the controller that the sender just reached `bytes_in_flight >= cwnd_bytes`.
    fn note_cwnd_limited(&mut self, _now: Instant) {}
    /// How long the peer held back the ACK that is about to be processed.
    fn note_ack_delay(&mut self, _delay: Duration) {}
    /// By how much round trips vary without a queue.
    fn note_jitter(&mut self, _jitter: Duration) {}
    /// Feed a packet-level delivery rate sample from `ArqSender` (IETF
    /// `draft-cheng-iccrg-delivery-rate-estimation`). Default no-op for controllers
    /// that do not consume per-ACK delivery rate samples.
    fn on_rate_sample(&mut self, _sample: DeliveryRateSample) {}
    /// `phys_acked_bytes`: physically received bytes.
    /// `fec_recovered_bytes`: bytes recovered by FEC (counted as link loss for CC).
    /// `lost_bytes`: bytes declared lost by ARQ.
    #[allow(clippy::too_many_arguments)]
    fn on_ack(
        &mut self,
        phys_acked_bytes: u64,
        fec_recovered_bytes: u64,
        lost_bytes: u64,
        srtt_us: u64,
        min_rtt_us: u64,
        queueing_delay_us: u64,
        now: Instant,
    );
    fn snapshot(&self, bytes_in_flight: u64, last_switch: Instant) -> CcStateSnapshot;
    /// Apply first-RTT post-switch pacing rate clamp `[0.75x, 1.25x]`.
    fn set_switch_clamp(&mut self, base_rate_bps: u64, until: Instant);
}

#[inline]
pub(super) fn apply_clamp(rate: u64, clamp: Option<(u64, Instant)>, now: Instant) -> u64 {
    if let Some((base, until)) = clamp
        && now < until
    {
        let lo = ((u128::from(base) * 3) / 4).min(u128::from(u64::MAX)) as u64;
        let hi = ((u128::from(base) * 5) / 4).min(u128::from(u64::MAX)) as u64;
        let lo = lo.max(16_384);
        let hi = hi.max(lo);
        return rate.clamp(lo, hi);
    }
    rate.max(16_384)
}

#[derive(Clone, Debug, Default)]
pub(crate) struct InitialTrain {
    first_ack: Option<Instant>,
    pub(super) bytes: u64,
    pub(crate) limit: Option<u64>,
    /// Over what time the ACKs behind `limit` came.
    took: Duration,
}

impl InitialTrain {
    // ACK dispersion inside the initial burst gives an early pacing ceiling.
    // Ignore compressed ACKs, sparse transfers and later flights. This hint
    // never raises the pacing rate or enters the bandwidth max filter.
    // `arrival` is when the acknowledged packet reached the peer, give or take a constant:
    // the time the peer held its ACK back says nothing about the bottleneck.
    pub(crate) fn observe(&mut self, acked: u64, arrival: Instant, min_rtt_us: u64, initial: u64) {
        if acked == 0 || self.bytes >= initial / 2 {
            return;
        }
        let Some(start) = self.first_ack else {
            self.first_ack = Some(arrival);
            return;
        };
        let elapsed = arrival.saturating_duration_since(start).as_micros();
        if elapsed >= u128::from(min_rtt_us / 2) {
            return;
        }
        self.bytes = self.bytes.saturating_add(acked);
        if elapsed >= 400 && ((initial / 2).min(8_000)..=initial).contains(&self.bytes) {
            let est =
                (u128::from(self.bytes) * 1_035_000 / elapsed).min(u128::from(u64::MAX)) as u64;
            self.limit = Some(est);
            self.took = Duration::from_micros(elapsed as u64);
        }
    }

    /// Where round trips vary as much as the train took, it shows that and not the bottleneck.
    pub(super) fn note_jitter(&mut self, jitter: Duration) {
        if jitter > self.took / 4 {
            self.limit = None;
        }
    }
}

/// Construct a concrete `CongestionController` from a `CcStateSnapshot`.
pub fn build_cc(
    algo: CcAlgo,
    snap: &CcStateSnapshot,
    brutal_rate_bps: u64,
    guard_delay_ms: u16,
) -> Box<dyn CongestionController> {
    match algo {
        CcAlgo::Auto | CcAlgo::Bbr3 => Box::new(Bbr3::from_snapshot(snap)),
        CcAlgo::Copa => Box::new(Copa::from_snapshot(snap)),
        CcAlgo::BrutalGuarded => Box::new(BrutalCc::from_snapshot(
            snap,
            true,
            brutal_rate_bps,
            guard_delay_ms,
        )),
        CcAlgo::Brutal => Box::new(BrutalCc::from_snapshot(
            snap,
            false,
            brutal_rate_bps,
            guard_delay_ms,
        )),
    }
}

/// Perform lossless CC hot-switch using `CcStateSnapshot` with `[0.75x, 1.25x]` first-RTT clamp.
pub fn hot_switch_cc(
    current: &dyn CongestionController,
    new_algo: CcAlgo,
    bytes_in_flight: u64,
    brutal_rate_bps: u64,
    guard_delay_ms: u16,
    now: Instant,
) -> Box<dyn CongestionController> {
    let snap = current.snapshot(bytes_in_flight, now);
    let mut next = build_cc(new_algo, &snap, brutal_rate_bps, guard_delay_ms);
    let clamp_until = now + Duration::from_micros(snap.srtt_us.clamp(20_000, 500_000));
    next.set_switch_clamp(snap.pacing_rate_bps, clamp_until);
    next
}
