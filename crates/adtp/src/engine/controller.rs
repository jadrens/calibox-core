use std::time::Duration;

use crate::cc::{CcStateSnapshot, CongestionController, build_cc};
use crate::clock::Instant;
use crate::config::{CcAlgo, FecPolicy};
use crate::fec::{FecDecoder, FecEncoder, RepairLimit, datagram_redundancy};
use crate::rate::RateController;
use crate::stripe::{StripeReceiver, StripeSender};

/// Mode-Dedicated Controller (Compile-Time Isolation of FEC vs Retransmit).
pub(super) enum ModeController {
    /// Default FEC Mode (`cid & 1 == 0`): lost packets are replaced by repairs.
    Fec {
        rate: Box<RateController>,
        /// See `config::ClientConfig::dial`.
        dial: i8,
        fec_enc: Box<FecEncoder>,
        fec_dec: Box<FecDecoder>,
        /// Streams go in stripes, `fec_enc` and `fec_dec` are for datagrams.
        stripes_tx: Box<StripeSender>,
        stripes_rx: Box<StripeReceiver>,
        fec_policy: FecPolicy,
        fec_max_window: u8,
        repair_limit: RepairLimit,
        last_redundancy_bps: u16,
    },
    /// Explicit Retransmit Mode (`cid & 1 == 1`): zero FEC memory allocation; RACK-TLP + BBRv3/Copa.
    Retransmit {
        cc: Box<dyn CongestionController>,
        cc_algo: CcAlgo,
    },
}

/// How often repairs may fail to do at once: 1 % in the middle, ten times that or a tenth per 25
/// steps of `dial`.
fn dial_risk(dial: i8) -> f64 {
    10f64.powf(f64::from(dial) / 25.0 - 2.0).min(0.5)
}

impl ModeController {
    /// The chance to need another round trip for the end of what is sent.
    pub(super) fn tail_risk(&self) -> f64 {
        match self {
            Self::Fec { dial, .. } => dial_risk(*dial),
            Self::Retransmit { .. } => 0.5,
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn new_fec(
        dial: i8,
        fec_policy: FecPolicy,
        fec_max_window: u8,
        fec_fixed_redundancy_bps: u16,
        simd: crate::config::SimdMode,
        rx_buffer: usize,
        now: Instant,
    ) -> Self {
        let init_bps = if fec_policy == FecPolicy::Fixed {
            fec_fixed_redundancy_bps
        } else {
            0
        };
        let mut fec_enc = Box::new(FecEncoder::new(fec_max_window, init_bps, simd));
        fec_enc.set_span(Duration::from_millis(150));
        let fec_dec = Box::new(FecDecoder::new(simd));
        Self::Fec {
            rate: Box::new(RateController::new(now)),
            dial,
            fec_enc,
            fec_dec,
            stripes_tx: Box::new(StripeSender::new(simd)),
            stripes_rx: Box::new(StripeReceiver::new(simd, rx_buffer)),
            fec_policy,
            fec_max_window,
            repair_limit: RepairLimit::new(now),
            last_redundancy_bps: init_bps,
        }
    }

    pub(super) fn new_retransmit(
        cc_algo: CcAlgo,
        up_bps: u64,
        guard_delay_ms: u16,
        ml_startup: bool,
    ) -> Self {
        let resolved = match cc_algo {
            CcAlgo::Auto => CcAlgo::Bbr3,
            other => other,
        };
        let snap = CcStateSnapshot::default();
        let mut cc = build_cc(resolved, &snap, up_bps, guard_delay_ms);
        cc.set_ml_startup(ml_startup);
        Self::Retransmit {
            cc,
            cc_algo: resolved,
        }
    }

    /// Adapt the repairs for datagrams to the loss and to how often they are sent.
    pub(super) fn update_redundancy(&mut self) {
        if let Self::Fec {
            rate,
            dial,
            fec_enc,
            fec_policy: FecPolicy::Auto,
            fec_max_window,
            repair_limit,
            last_redundancy_bps,
            ..
        } = self
        {
            let risk = dial_risk(*dial);
            let bps = datagram_redundancy(
                rate.loss(),
                fec_enc.gap(),
                risk,
                rate.min_rtt(),
                *fec_max_window,
            )
            .min(repair_limit.get());
            if bps != *last_redundancy_bps {
                *last_redundancy_bps = bps;
                fec_enc.set_redundancy(bps);
            }
        }
    }

    #[inline]
    pub(super) fn cwnd_bytes(&self) -> u64 {
        match self {
            ModeController::Fec { rate, .. } => rate.cwnd(),
            ModeController::Retransmit { cc, .. } => cc.cwnd_bytes(),
        }
    }

    #[inline]
    pub(super) fn pacing_rate_bps(&self) -> u64 {
        match self {
            ModeController::Fec { rate, .. } => rate.pacing_rate(),
            ModeController::Retransmit { cc, .. } => cc.pacing_rate_bps(),
        }
    }
}

/// Two consecutive active windows guard against receive batching and idle gaps.
#[derive(Default)]
pub(super) struct RxSampler {
    start: Option<Instant>,
    bytes: u64,
    previous: Option<u64>,
    peak: Option<(u64, Instant)>,
    ping_sent: bool,
    pub(super) tx_started: bool,
}

impl RxSampler {
    pub(super) fn record(&mut self, bytes: usize, now: Instant) -> bool {
        if bytes == 0 {
            return false;
        }
        let elapsed = now.saturating_duration_since(*self.start.get_or_insert(now));
        self.bytes += bytes as u64;
        let probe = !self.ping_sent && self.bytes >= 16 * 1024;
        self.ping_sent |= probe;
        if elapsed >= Duration::from_millis(20) {
            if elapsed <= Duration::from_millis(80) && self.bytes >= 32 * 1024 {
                let rate = self.bytes * 1_000_000 / elapsed.as_micros() as u64;
                if let Some(prev) = self.previous.replace(rate) {
                    let sustained = prev.min(rate);
                    if self.peak.is_none_or(|(old, _)| sustained > old) {
                        self.peak = Some((sustained, now));
                    }
                }
            } else {
                self.previous = None;
            }
            self.bytes = 0;
            self.start = Some(now);
        }
        probe
    }

    pub(super) fn hint(&self, rtt: &crate::arq::RttEstimator) -> Option<crate::cc::RetxPath> {
        let (rate, observed) = self.peak?;
        if !rtt.has_sample() || !(2_000..=500_000).contains(&rtt.min_rtt_us) {
            return None;
        }
        Some(crate::cc::RetxPath {
            reverse: true,
            rate,
            observed,
            rtt_us: rtt.min_rtt_us,
        })
    }
}

#[cfg(test)]
mod rx_sampler_tests {
    use super::*;

    #[test]
    fn requires_real_rtt_and_two_consecutive_windows() {
        let mut rx = RxSampler::default();
        let mut rtt = crate::arq::RttEstimator::default();
        let start = Instant::now();
        let at = |ms| start + Duration::from_millis(ms);
        assert!(rx.record(64 * 1024, start));
        assert!(!rx.record(32 * 1024, at(20)));
        assert!(rx.peak.is_none());
        rx.record(200_000, at(150));
        rx.record(100_000, at(170));
        assert!(rx.peak.is_none());
        rx.record(80_000, at(190));
        assert!(rx.hint(&rtt).is_none());
        rtt.update(40_000, 0);
        let hint = rx.hint(&rtt).unwrap();
        assert_eq!(hint.rate, 4_000_000);
        assert_eq!(hint.rtt_us, 40_000);
        assert!(hint.reverse);
    }
}
