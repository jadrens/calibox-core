use crate::clock::Instant;

use crate::config::CcAlgo;

use super::{
    CcStateSnapshot, CongestionController, INITIAL_CWND_BYTES, MAX_CWND_BYTES, MIN_CWND_BYTES,
    apply_clamp,
};

/// Copa delay-based congestion controller (ADTP v1 §8.1).
pub struct Copa {
    cwnd: u64,
    pacing_rate: u64,
    delta: f64,
    velocity: f64,
    min_rtt_us: u64,
    srtt_us: u64,
    btl_bw: u64,
    clamp: Option<(u64, Instant)>,
}

impl Copa {
    pub fn from_snapshot(snap: &CcStateSnapshot) -> Self {
        Self {
            cwnd: snap.cwnd_bytes.clamp(MIN_CWND_BYTES, MAX_CWND_BYTES),
            pacing_rate: snap.pacing_rate_bps.max(64 * 1024),
            delta: 0.5,
            velocity: 1.0,
            min_rtt_us: snap.min_rtt_us.max(1_000),
            srtt_us: snap.srtt_us.max(1_000),
            btl_bw: snap.est_btl_bw_bps.max(64 * 1024),
            clamp: None,
        }
    }
}

impl CongestionController for Copa {
    fn algo(&self) -> CcAlgo {
        CcAlgo::Copa
    }

    fn state_name(&self) -> &'static str {
        "Copa"
    }

    fn est_bw_bps(&self) -> u64 {
        self.btl_bw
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
        _fec_recovered_bytes: u64,
        lost_bytes: u64,
        srtt_us: u64,
        min_rtt_us: u64,
        queueing_delay_us: u64,
        now: Instant,
    ) {
        self.srtt_us = srtt_us.max(1_000);
        self.min_rtt_us = min_rtt_us.max(1_000);
        let mss = 1350.0f64;

        // Competitive mode: if loss occurs, halve delta down to 0.05; recover gently when queue is empty.
        let smoothed_dq_us = self.srtt_us.saturating_sub(self.min_rtt_us);
        let eff_dq_us = (smoothed_dq_us
            .saturating_mul(3)
            .saturating_add(queueing_delay_us))
            / 4;
        if lost_bytes > 0 {
            self.delta = (self.delta * 0.5).max(0.05);
        } else if eff_dq_us < 5_000 {
            self.delta = (self.delta + 0.01).min(0.5);
        }

        let dq_s = (eff_dq_us.max(1_000) as f64) / 1_000_000.0;
        let target_rate = mss / (self.delta * dq_s);
        let current_rate = (self.cwnd as f64) / ((self.srtt_us as f64) / 1_000_000.0);

        if current_rate <= target_rate {
            self.velocity = (self.velocity * 1.25).min(32.0);
            let inc = (self.velocity * mss / (self.delta * (self.cwnd as f64 / mss).max(1.0)))
                * (phys_acked_bytes as f64 / mss).max(1.0);
            self.cwnd = ((self.cwnd as f64) + inc)
                .clamp(INITIAL_CWND_BYTES as f64, MAX_CWND_BYTES as f64)
                as u64;
        } else {
            self.velocity = 1.0;
            let dec = (mss / (self.delta * (self.cwnd as f64 / mss).max(1.0)))
                * (phys_acked_bytes as f64 / mss).max(0.5);
            self.cwnd = ((self.cwnd as f64) - dec)
                .clamp(MIN_CWND_BYTES as f64, MAX_CWND_BYTES as f64) as u64;
        }

        let raw_rate = ((u128::from(self.cwnd) * 1_000_000) / u128::from(self.srtt_us))
            .min(u128::from(u64::MAX)) as u64;
        self.btl_bw = self.btl_bw.max(raw_rate);
        self.pacing_rate = apply_clamp(raw_rate, self.clamp, now);
    }

    fn snapshot(&self, bytes_in_flight: u64, last_switch: Instant) -> CcStateSnapshot {
        CcStateSnapshot {
            cwnd_bytes: self.cwnd,
            pacing_rate_bps: self.pacing_rate,
            min_rtt_us: self.min_rtt_us,
            srtt_us: self.srtt_us,
            est_btl_bw_bps: self.btl_bw,
            bytes_in_flight,
            last_switch_instant: last_switch,
        }
    }

    fn set_switch_clamp(&mut self, base_rate_bps: u64, until: Instant) {
        self.clamp = Some((base_rate_bps, until));
    }
}
