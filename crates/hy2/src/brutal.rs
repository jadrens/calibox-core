//! HY2 rate negotiation. Each Quinn connection owns its own negotiated rate.
use anyhow::{Result, ensure};
use http::HeaderMap;
use quinn::congestion::{Controller, ControllerFactory, ControllerMetrics};
use quinn_proto::RttEstimator;
use std::{
    any::Any,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};

pub const RX: &str = "hysteria-cc-rx";
pub const MIN_RATE: u64 = 65_536;

pub fn check_rate(bytes_per_sec: u64) -> Result<u64> {
    ensure!(
        bytes_per_sec >= MIN_RATE,
        "Brutal rate must be at least {MIN_RATE} bytes/s"
    );
    Ok(bytes_per_sec)
}

// Hysteria 2 defines kbps/mbps/gbps/tbps in SI base 1000; the wire (`Hysteria-CC-RX`) and Quinn use bytes/s.
#[cfg(test)]
pub fn bandwidth(input: &str) -> Result<u64> {
    check_rate(calibox_transport::units::parse_bit_rate(input)?)
}

#[derive(Clone, Copy)]
pub struct Policy {
    pub up: u64,
    pub down: u64,
    pub force: bool,
    pub compensate: bool,
}

impl Policy {
    fn rate(&self, peer: u64) -> u64 {
        if self.force {
            self.up
        } else {
            self.up.min(peer)
        }
    }

    pub fn negotiate(self, conn: &quinn::Connection, headers: &HeaderMap) -> Result<()> {
        let peer = headers
            .get(RX)
            .and_then(|h| h.to_str().ok())
            .and_then(|s| s.parse().ok())
            .unwrap_or(0);
        // Quinn exposes a snapshot via clone_box. Only the rate is shared with the live path.
        let controller = conn
            .congestion_state()
            .into_any()
            .downcast::<Brutal>()
            .map_err(|_| anyhow::anyhow!("HY2 controller mismatch"))?;
        controller.rate.store(self.rate(peer), Ordering::Relaxed);
        Ok(())
    }
}

impl ControllerFactory for Policy {
    fn build(self: Arc<Self>, now: Instant, mtu: u16) -> Box<dyn Controller> {
        let initial_rate = if self.force { self.up } else { 0 };
        Box::new(Brutal {
            rate: Arc::new(AtomicU64::new(initial_rate)),
            fallback: Arc::new(crate::congestion::ProfileFactory(
                crate::congestion::BbrProfile::Standard,
                None,
            ))
            .build(now, mtu),
            mtu: mtu.into(),
            rtt: Duration::ZERO,
            samples: self.compensate.then(|| Samples::new(now)),
        })
    }
}

#[derive(Clone, Copy, Default)]
struct Bucket {
    second: u64,
    acked: u64,
    lost: u64,
}

#[derive(Clone)]
struct Samples {
    start: Instant,
    recent: [Bucket; 5],
    factor: f64,
}

impl Samples {
    fn new(start: Instant) -> Self {
        Self {
            start,
            recent: [Bucket::default(); 5],
            factor: 1.0,
        }
    }

    fn record(&mut self, now: Instant, acked: u64, lost: u64) {
        let second = now.saturating_duration_since(self.start).as_secs();
        let slot = &mut self.recent[second as usize % 5];
        if slot.second != second {
            *slot = Bucket {
                second,
                ..Bucket::default()
            };
        }
        slot.acked += acked;
        slot.lost += lost;
        let mut delivered = 0;
        let mut total = 0;
        for b in self
            .recent
            .iter()
            .filter(|b| second.saturating_sub(b.second) < 5)
        {
            delivered += b.acked;
            total += b.acked + b.lost;
        }
        self.factor = if total < 50 {
            1.0
        } else {
            // Compensate up to 60% packet loss (1 / (1 - 0.60) = 2.5x).
            (total as f64 / delivered as f64).min(2.5)
        };
    }
}

struct Brutal {
    rate: Arc<AtomicU64>,
    fallback: Box<dyn Controller>,
    mtu: u64,
    rtt: Duration,
    samples: Option<Samples>,
}

impl Brutal {
    fn active_rate(&self) -> Option<u64> {
        let rate = self.rate.load(Ordering::Relaxed);
        (rate != 0).then(|| (rate as f64 * self.samples.as_ref().map_or(1.0, |s| s.factor)) as u64)
    }
}

impl Controller for Brutal {
    fn on_sent_with_in_flight(
        &mut self,
        now: Instant,
        bytes: u64,
        number: u64,
        flight: u64,
        limited: bool,
    ) -> u64 {
        if self.active_rate().is_some() {
            return 0;
        }
        self.fallback
            .on_sent_with_in_flight(now, bytes, number, flight, limited)
    }
    fn on_sent_not_ack_eliciting(
        &mut self,
        now: Instant,
        bytes: u64,
        packet_number: u64,
        in_flight: u64,
    ) {
        if self.active_rate().is_none() {
            self.fallback
                .on_sent_not_ack_eliciting(now, bytes, packet_number, in_flight);
        }
    }
    fn on_rtt_sample(&mut self, now: Instant, rtt: Duration, limited: bool) {
        if self.active_rate().is_none() {
            self.fallback.on_rtt_sample(now, rtt, limited);
        }
    }
    fn on_ack_with_token(
        &mut self,
        now: Instant,
        sent: Instant,
        bytes: u64,
        limited: bool,
        rtt: &RttEstimator,
        token: u64,
    ) {
        self.rtt = rtt.get();
        if self.active_rate().is_none() {
            self.fallback
                .on_ack_with_token(now, sent, bytes, limited, rtt, token);
        } else if let Some(samples) = &mut self.samples {
            samples.record(now, 1, 0);
        }
    }
    fn on_end_acks(&mut self, now: Instant, flight: u64, limited: bool, largest: Option<u64>) {
        if self.active_rate().is_none() {
            self.fallback.on_end_acks(now, flight, limited, largest);
        }
    }
    fn on_packets_lost(&mut self, now: Instant, packets: u64, bytes: u64) {
        if self.active_rate().is_none() {
            self.fallback.on_packets_lost(now, packets, bytes);
        } else if let Some(samples) = &mut self.samples {
            samples.record(now, 0, packets);
        }
    }
    fn on_packet_lost_with_token(&mut self, now: Instant, bytes: u64, token: u64) {
        if self.active_rate().is_none() {
            self.fallback.on_packet_lost_with_token(now, bytes, token);
        }
    }
    fn on_mtu_probe_lost_with_token(&mut self, now: Instant, bytes: u64, token: u64) {
        if self.active_rate().is_none() {
            self.fallback
                .on_mtu_probe_lost_with_token(now, bytes, token);
        }
    }
    fn on_congestion_event_end(&mut self, now: Instant, prior_in_flight: u64) {
        self.fallback.on_congestion_event_end(now, prior_in_flight);
    }
    fn on_congestion_event(&mut self, now: Instant, sent: Instant, persistent: bool, lost: u64) {
        if self.active_rate().is_none() {
            self.fallback
                .on_congestion_event(now, sent, persistent, lost);
        }
    }
    fn on_mtu_update(&mut self, mtu: u16) {
        self.mtu = mtu.into();
        self.fallback.on_mtu_update(mtu);
    }
    fn window(&self) -> u64 {
        let Some(rate) = self.active_rate() else {
            return self.fallback.window();
        };
        // Admit one Quinn pacer burst even when the measured RTT is sub-millisecond.
        let bdp = (2.0 * rate as f64 * self.rtt.as_secs_f64()) as u64;
        bdp.max(rate / 250).max(4 * self.mtu)
    }
    fn pacing_rate(&self) -> Option<u64> {
        self.active_rate().or_else(|| self.fallback.pacing_rate())
    }
    fn metrics(&self) -> ControllerMetrics {
        let Some(rate) = self.active_rate() else {
            return self.fallback.metrics();
        };
        let mut metrics = ControllerMetrics::default();
        metrics.congestion_window = self.window();
        metrics.pacing_rate = Some(rate.saturating_mul(8));
        metrics
    }
    fn initial_window(&self) -> u64 {
        self.fallback.initial_window()
    }
    fn into_any(self: Box<Self>) -> Box<dyn Any> {
        self
    }
    fn clone_box(&self) -> Box<dyn Controller> {
        Box::new(Self {
            rate: self.rate.clone(),
            fallback: self.fallback.clone_box(),
            mtu: self.mtu,
            rtt: self.rtt,
            samples: self.samples.clone(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn rate_units_and_limits() {
        assert_eq!(bandwidth("100 Mbps").unwrap(), 12_500_000);
        assert_eq!(bandwidth("64 mbps").unwrap(), 8_000_000);
        assert_eq!(bandwidth("1 gbps").unwrap(), 125_000_000);
        assert_eq!(bandwidth("525 kbps").unwrap(), 65_625);
        assert_eq!(bandwidth("0.5 mibps").unwrap(), 65_536);
        assert_eq!(bandwidth("512 kibps").unwrap(), 65_536);
        assert_eq!(bandwidth("12.5 MB/s").unwrap(), 12_500_000);
        for text in [
            "",
            "0",
            "0.5 Mbps",
            "511 kbps",
            "524 kbps",
            "1.2.3 Mbps",
            "-1 Gbps",
            "999999999 Tbps",
            "NaN",
            "1 G",
        ] {
            assert!(bandwidth(text).is_err(), "{text}");
        }
        let quic: crate::options::Quic = serde_json::from_value(serde_json::json!({
            "congestion": "brutal",
            "brutal": { "up": "100 Mbps", "down": 8_000_000 }
        }))
        .unwrap();
        let policy = quic.brutal().unwrap().unwrap();
        assert_eq!((policy.up, policy.down), (12_500_000, 8_000_000));

        let bad_zero: crate::options::Quic = serde_json::from_value(serde_json::json!({
            "congestion": "brutal",
            "brutal": { "up": "0 Mbps", "down": "10 Mbps" }
        }))
        .unwrap();
        assert!(bad_zero.brutal().is_err());
    }
    #[test]
    fn negotiated_rate_is_per_connection() {
        let now = Instant::now();
        let policy = Arc::new(Policy {
            up: 500000,
            down: 800000,
            force: false,
            compensate: true,
        });
        let a = policy.clone().build(now, 1200);
        let b = policy.clone().build(now, 1200);
        let state = a.clone_box().into_any().downcast::<Brutal>().ok().unwrap();
        state.rate.store(policy.rate(200000), Ordering::Relaxed);
        assert_eq!(a.pacing_rate(), Some(200000));
        assert_eq!(
            b.into_any()
                .downcast::<Brutal>()
                .ok()
                .unwrap()
                .active_rate(),
            None
        );
        assert_eq!(policy.rate(0), 0);
        assert_eq!(policy.rate(700000), 500000);
        assert_eq!(
            Policy {
                force: true,
                ..*policy
            }
            .rate(0),
            500000
        );
        let forced = Arc::new(Policy {
            force: true,
            ..*policy
        })
        .build(now, 1200);
        assert_eq!(forced.pacing_rate(), Some(500000));
    }
    #[test]
    fn compensation_is_bounded_and_expires() {
        let start = Instant::now();
        let mut samples = Samples::new(start);
        samples.record(start, 20, 29);
        assert_eq!(samples.factor, 1.0);
        // 60% loss (20 acked / 50 total) -> 2.5x compensation.
        samples.record(start, 0, 1);
        assert_eq!(samples.factor, 2.5);
        // >60% loss remains capped at 2.5x.
        samples.record(start, 0, 20);
        assert_eq!(samples.factor, 2.5);
        samples.record(start + Duration::from_secs(5), 1, 0);
        assert_eq!(samples.factor, 1.0);
    }
}
