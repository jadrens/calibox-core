use crate::clock::Instant;

use crate::config::CcAlgo;

use super::{
    CcStateSnapshot, CongestionController, INITIAL_CWND_BYTES, MAX_CWND_BYTES, apply_clamp,
};

/// Brutal & BrutalGuarded congestion controller (ADTP v1 §8.1).
pub struct BrutalCc {
    guarded: bool,
    target_rate_bps: u64,
    guard_delay_us: u64,
    cwnd: u64,
    pacing_rate: u64,
    min_rtt_us: u64,
    srtt_us: u64,
    clamp: Option<(u64, Instant)>,
}

impl BrutalCc {
    pub fn from_snapshot(
        snap: &CcStateSnapshot,
        guarded: bool,
        target_rate_bps: u64,
        guard_delay_ms: u16,
    ) -> Self {
        let rate = target_rate_bps.max(64 * 1024);
        let bdp = ((u128::from(rate) * u128::from(snap.srtt_us.max(10_000))) / 1_000_000)
            .min(u128::from(u64::MAX)) as u64;
        Self {
            guarded,
            target_rate_bps: rate,
            guard_delay_us: u64::from(guard_delay_ms.max(1)) * 1_000,
            cwnd: bdp
                .saturating_mul(2)
                .clamp(INITIAL_CWND_BYTES, MAX_CWND_BYTES),
            pacing_rate: rate,
            min_rtt_us: snap.min_rtt_us.max(1_000),
            srtt_us: snap.srtt_us.max(1_000),
            clamp: None,
        }
    }

    pub fn update_target(&mut self, target_rate_bps: u64, guard_delay_ms: u16) {
        self.target_rate_bps = target_rate_bps.max(64 * 1024);
        self.guard_delay_us = u64::from(guard_delay_ms.max(1)) * 1_000;
    }
}

impl CongestionController for BrutalCc {
    fn algo(&self) -> CcAlgo {
        if self.guarded {
            CcAlgo::BrutalGuarded
        } else {
            CcAlgo::Brutal
        }
    }

    fn state_name(&self) -> &'static str {
        if self.guarded {
            "BrutalGuarded"
        } else {
            "Brutal"
        }
    }

    fn est_bw_bps(&self) -> u64 {
        self.target_rate_bps
    }

    fn cwnd_bytes(&self) -> u64 {
        self.cwnd
    }

    fn pacing_rate_bps(&self) -> u64 {
        self.pacing_rate
    }

    fn on_packet_sent(&mut self, _bytes: u64, _now: Instant) {}

    fn on_ack(
        &mut self,
        phys_acked_bytes: u64,
        fec_recovered_bytes: u64,
        lost_bytes: u64,
        srtt_us: u64,
        min_rtt_us: u64,
        queueing_delay_us: u64,
        now: Instant,
    ) {
        self.srtt_us = srtt_us.max(1_000);
        self.min_rtt_us = min_rtt_us.max(1_000);

        // Loss compensation up to 1.25x target rate.
        let total = phys_acked_bytes
            .saturating_add(fec_recovered_bytes)
            .saturating_add(lost_bytes);
        let ack_ratio = if total > 0 {
            ((phys_acked_bytes as f64) / (total as f64)).clamp(0.8, 1.0)
        } else {
            1.0
        };
        let mut compensated = ((self.target_rate_bps as f64) / ack_ratio) as u64;
        let cap = ((u128::from(self.target_rate_bps) * 5) / 4).min(u128::from(u64::MAX)) as u64;
        compensated = compensated.min(cap);

        // Guardrail for `BrutalGuarded`: proportional backoff when d_q > guard_delay_us.
        if self.guarded && queueing_delay_us > self.guard_delay_us {
            let ratio = (self.guard_delay_us as f64) / (queueing_delay_us as f64);
            compensated = ((compensated as f64) * ratio.clamp(0.35, 1.0)) as u64;
        }

        self.pacing_rate = apply_clamp(compensated, self.clamp, now);
        let bdp = ((u128::from(self.pacing_rate) * u128::from(self.srtt_us)) / 1_000_000)
            .min(u128::from(u64::MAX)) as u64;
        self.cwnd = bdp
            .saturating_mul(2)
            .clamp(INITIAL_CWND_BYTES, MAX_CWND_BYTES);
    }

    fn snapshot(&self, bytes_in_flight: u64, last_switch: Instant) -> CcStateSnapshot {
        CcStateSnapshot {
            cwnd_bytes: self.cwnd,
            pacing_rate_bps: self.pacing_rate,
            min_rtt_us: self.min_rtt_us,
            srtt_us: self.srtt_us,
            est_btl_bw_bps: self.target_rate_bps,
            bytes_in_flight,
            last_switch_instant: last_switch,
        }
    }

    fn set_switch_clamp(&mut self, base_rate_bps: u64, until: Instant) {
        self.clamp = Some((base_rate_bps, until));
    }
}
