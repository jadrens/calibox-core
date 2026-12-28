use std::time::Duration;

use crate::clock::Instant;

use crate::cc::{CcStateSnapshot, CongestionController, build_cc};
use crate::config::{CcAlgo, FecPolicy};
use crate::fec::{FecDecoder, FecEncoder};
use crate::optimizer::UtilityOptimizer;

/// Mode-Dedicated Controller (Compile-Time Isolation of FEC vs Retransmit).
pub(super) enum ModeController {
    /// Default FEC Mode (`cid & 1 == 0`): zero BBR; driven purely by 2D `UtilityOptimizer`.
    Fec {
        optimizer: Box<UtilityOptimizer>,
        fec_enc: Box<FecEncoder>,
        fec_dec: Box<FecDecoder>,
        fec_policy: FecPolicy,
        fec_max_window: u8,
        fec_fixed_redundancy_bps: u16,
        last_redundancy_bps: u16,
        last_source_at: Option<Instant>,
        last_delivery_at: Option<Instant>,
        rtt_window_start: Instant,
        interval_goodput_bytes: u64,
        interval_delivery_bytes: u64,
        interval_max_sampler_bps: u64,
        interval_has_non_app_limited: bool,
        interval_hit_cwnd: bool,
        interval_hit_pacer: bool,
        interval_hit_fc: bool,
        interval_saw_app_starved: bool,
        interval_sent_bytes: u64,
        interval_phys_recv: u64,
        interval_phys_lost: u64,
        interval_burst_sum: f64,
        interval_burst_cnt: u64,
        interval_rank_deficit: u16,
        last_unrec_count: u64,
        tx_src_pkts: u64,
        tx_src_bytes: u64,
        selective_fec_budget_bytes: i64,
    },
    /// Explicit Retransmit Mode (`cid & 1 == 1`): zero FEC memory allocation; RACK-TLP + BBRv3/Copa.
    Retransmit {
        cc: Box<dyn CongestionController>,
        cc_algo: CcAlgo,
    },
}

impl ModeController {
    #[allow(clippy::too_many_arguments)]
    pub(super) fn new_fec(
        dial: i8,
        mss: usize,
        fec_policy: FecPolicy,
        fec_max_window: u8,
        fec_fixed_redundancy_bps: u16,
        recovery: (crate::config::RecoveryPolicy, f64, bool),
        simd: crate::config::SimdMode,
        now: Instant,
    ) -> Self {
        let init_bps = if fec_policy == FecPolicy::Fixed {
            fec_fixed_redundancy_bps
        } else {
            0 // Mandatory zero-loss start: 0% redundancy until loss is observed
        };
        let mut fec_enc = Box::new(FecEncoder::new(fec_max_window, init_bps, simd));
        fec_enc.set_span(Duration::from_millis(150));
        let fec_dec = Box::new(FecDecoder::new(simd));
        let mut optimizer = Box::new(UtilityOptimizer::new(dial, mss, fec_max_window.min(48)));
        optimizer.set_recovery(recovery.0, recovery.1, recovery.2);
        Self::Fec {
            optimizer,
            fec_enc,
            fec_dec,
            fec_policy,
            fec_max_window,
            fec_fixed_redundancy_bps,
            last_redundancy_bps: init_bps,
            last_source_at: None,
            last_delivery_at: None,
            rtt_window_start: now,
            interval_goodput_bytes: 0,
            interval_delivery_bytes: 0,
            interval_max_sampler_bps: 0,
            interval_has_non_app_limited: false,
            interval_hit_cwnd: false,
            interval_hit_pacer: false,
            interval_hit_fc: false,
            interval_saw_app_starved: false,
            interval_sent_bytes: 0,
            interval_phys_recv: 0,
            interval_phys_lost: 0,
            interval_burst_sum: 0.0,
            interval_burst_cnt: 0,
            interval_rank_deficit: 0,
            last_unrec_count: 0,
            tx_src_pkts: 0,
            tx_src_bytes: 0,
            selective_fec_budget_bytes: 3_000,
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

    #[inline]
    pub(super) fn cwnd_bytes(&self) -> u64 {
        match self {
            ModeController::Fec { optimizer, .. } => optimizer.decision().cwnd_bytes as u64,
            ModeController::Retransmit { cc, .. } => cc.cwnd_bytes(),
        }
    }

    #[inline]
    pub(super) fn pacing_rate_bps(&self) -> u64 {
        match self {
            ModeController::Fec { optimizer, .. } => optimizer.decision().pacing_rate_bps as u64,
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
