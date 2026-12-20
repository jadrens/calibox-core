//! ADTP v1 Congestion Control (Retransmit Mode: `Bbr3`, `Copa`, `BrutalGuarded`, `Brutal`),
//! EDT Pacer, and Lossless Hot-Switching (`CcStateSnapshot`).

use std::time::{Duration, Instant};

use crate::arq::{DeliveryRateSample, MIN_RTT_FILTER_WINDOW};
use crate::config::CcAlgo;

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

/// Pluggable congestion control trait.
pub trait CongestionController: Send + Sync {
    fn algo(&self) -> CcAlgo;
    fn cwnd_bytes(&self) -> u64;
    fn pacing_rate_bps(&self) -> u64;
    fn on_packet_sent(&mut self, bytes: u64, now: Instant);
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
fn apply_clamp(rate: u64, clamp: Option<(u64, Instant)>, now: Instant) -> u64 {
    if let Some((base, until)) = clamp
        && now < until
    {
        let lo = (base * 3) / 4;
        let hi = (base * 5) / 4;
        return rate.clamp(lo.max(16_384), hi.max(lo.max(16_384)));
    }
    rate.max(16_384)
}

/// BBRv3 congestion controller (Startup + ProbeBW + lightweight ProbeRTT + 12-RTT max-bw filter).
pub struct Bbr3 {
    cwnd: u64,
    pacing_rate: u64,
    btl_bw: u64,
    bw_window: [u64; 12],
    bw_window_idx: usize,
    min_rtt_us: u64,
    min_rtt_stamp: Instant,
    srtt_us: u64,
    in_startup: bool,
    in_probe_rtt: bool,
    probe_rtt_done_at: Option<Instant>,
    has_bw_sample: bool,
    has_rtt_sample: bool,
    window_active: bool,
    startup_stall_rounds: u8,
    prev_round_bw: u64,
    probe_phase: u8,
    probe_up_rounds: u8,
    policer_cliff_rounds: u8,
    phase_start: Instant,
    delivered_in_window: u64,
    lost_in_window: u64,
    max_sampler_bw_in_window: u64,
    window_has_sampler: bool,
    window_has_non_app_limited: bool,
    window_start: Instant,
    clamp: Option<(u64, Instant)>,
}

impl Bbr3 {
    pub fn from_snapshot(snap: &CcStateSnapshot) -> Self {
        let now = Instant::now();
        let hot_switched = snap.bytes_in_flight > 0;
        let init_bw = snap.est_btl_bw_bps.max(64 * 1024);
        let mut bw_window = [0u64; 12];
        if hot_switched {
            bw_window[0] = init_bw;
        }
        Self {
            cwnd: snap.cwnd_bytes.clamp(INITIAL_CWND_BYTES, MAX_CWND_BYTES),
            pacing_rate: snap.pacing_rate_bps.max(64 * 1024),
            btl_bw: init_bw,
            bw_window,
            bw_window_idx: 0,
            min_rtt_us: snap.min_rtt_us.max(1_000),
            min_rtt_stamp: now,
            srtt_us: snap.srtt_us.max(1_000),
            in_startup: true,
            in_probe_rtt: false,
            probe_rtt_done_at: None,
            has_bw_sample: hot_switched,
            has_rtt_sample: hot_switched,
            window_active: hot_switched,
            startup_stall_rounds: 0,
            prev_round_bw: if hot_switched { init_bw } else { 0 },
            probe_phase: 0,
            probe_up_rounds: 0,
            policer_cliff_rounds: 0,
            phase_start: now,
            delivered_in_window: 0,
            lost_in_window: 0,
            max_sampler_bw_in_window: 0,
            window_has_sampler: false,
            window_has_non_app_limited: false,
            window_start: now,
            clamp: None,
        }
    }

    /// True while BBRv3 is in lightweight `PROBE_RTT` (`0.5 * BDP` drain).
    #[inline]
    pub fn is_in_probe_rtt(&self) -> bool {
        self.in_probe_rtt
    }

    #[inline]
    fn record_bw_sample(&mut self, bw: u64) {
        if bw == 0 {
            return;
        }
        self.bw_window[self.bw_window_idx] = bw;
        self.bw_window_idx = (self.bw_window_idx + 1) % self.bw_window.len();
        self.btl_bw = self.bw_window.iter().copied().max().unwrap_or(bw).max(64 * 1024);
    }

    #[inline]
    fn scale_bw_ceiling(&mut self, num: u64, den: u64, floor: u64) {
        let new_bw = ((self.btl_bw * num) / den).max(floor);
        self.btl_bw = new_bw;
        for slot in &mut self.bw_window {
            if *slot > new_bw {
                *slot = new_bw;
            }
        }
    }
}

impl CongestionController for Bbr3 {
    fn algo(&self) -> CcAlgo {
        CcAlgo::Bbr3
    }

    fn cwnd_bytes(&self) -> u64 {
        self.cwnd
    }

    fn pacing_rate_bps(&self) -> u64 {
        self.pacing_rate
    }

    fn on_packet_sent(&mut self, bytes: u64, now: Instant) {
        if !self.window_active && bytes > 0 {
            self.window_active = true;
            self.window_start = now;
        }
    }

    fn on_rate_sample(&mut self, sample: DeliveryRateSample) {
        if sample.delivery_rate_bps == 0 {
            return;
        }
        // Account for L2 wire header framing (~3.5% Eth/IP/UDP charged to pacer).
        let sample_l2 = (sample.delivery_rate_bps as u128 * 1035 / 1000) as u64;
        self.window_has_sampler = true;
        if !sample.is_app_limited {
            self.window_has_non_app_limited = true;
        }
        if sample_l2 > self.max_sampler_bw_in_window {
            self.max_sampler_bw_in_window = sample_l2;
        }
        // Even when app-limited, a delivery sample exceeding our current bottleneck
        // estimate proves the path supports at least that rate — adopt it immediately.
        if sample.is_app_limited && sample_l2 > self.btl_bw && self.has_bw_sample {
            self.record_bw_sample(sample_l2);
        }
    }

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
        let incoming_min_rtt = min_rtt_us.max(1_000);
        let mut route_min_rtt_jumped = false;
        if !self.has_rtt_sample {
            self.has_rtt_sample = true;
            self.min_rtt_us = incoming_min_rtt;
            self.min_rtt_stamp = now;
        } else if incoming_min_rtt < self.min_rtt_us {
            self.min_rtt_us = incoming_min_rtt;
            self.min_rtt_stamp = now;
        } else if incoming_min_rtt > self.min_rtt_us {
            // RttEstimator expired its 10s min_rtt window upward (e.g. carrier route shift);
            // only refresh min_rtt_stamp when the upward jump crosses hysteresis (> max(12.5%, 4ms))
            // so slow creeping bufferbloat never starves periodic 10-second PROBE_RTT cycles.
            let jump_thresh = self
                .min_rtt_us
                .saturating_add((self.min_rtt_us / 8).max(4_000));
            route_min_rtt_jumped = !self.in_startup && incoming_min_rtt > jump_thresh;
            self.min_rtt_us = incoming_min_rtt;
            if route_min_rtt_jumped {
                self.min_rtt_stamp = now;
            }
        }
        if self.in_startup {
            self.min_rtt_stamp = now;
        }

        let is_ultra_low_rtt = self.min_rtt_us < 2_000;
        if !self.in_startup && !is_ultra_low_rtt {
            if self.in_probe_rtt {
                if self.probe_rtt_done_at.is_some_and(|done| now >= done) {
                    self.in_probe_rtt = false;
                    self.probe_rtt_done_at = None;
                    self.min_rtt_us = incoming_min_rtt;
                    self.min_rtt_stamp = now;
                    self.probe_phase = 2; // Return to ProbeBW CRUISE
                    self.probe_up_rounds = 0;
                    self.phase_start = now;
                }
            } else if now.saturating_duration_since(self.min_rtt_stamp) >= MIN_RTT_FILTER_WINDOW
                || route_min_rtt_jumped
            {
                // Lightweight BBRv3 PROBE_RTT: drain to 0.5 * BDP for max(200ms, SRTT)
                // to measure true unqueued propagation RTT without stalling high-BDP WANs.
                self.in_probe_rtt = true;
                self.min_rtt_stamp = now;
                let probe_dur =
                    Duration::from_millis(200).max(Duration::from_micros(self.srtt_us));
                self.probe_rtt_done_at = Some(now + probe_dur);
            }
        }

        let win_dur = Duration::from_micros(self.srtt_us.clamp(4_000, 500_000));
        let min_sample_bytes = (INITIAL_CWND_BYTES / 4).min(64 * 1024);
        if !self.window_active
            || ((self.delivered_in_window + self.lost_in_window) < min_sample_bytes
                && now.saturating_duration_since(self.window_start) > win_dur.saturating_mul(2))
        {
            // Reset stale window after idle / app-limited pauses (e.g. small PINGs or keepalives)
            // so idle time never divides the first bandwidth sample of a new burst.
            self.window_active = true;
            self.window_start = now;
            self.delivered_in_window = 0;
            self.lost_in_window = 0;
            self.max_sampler_bw_in_window = 0;
            self.window_has_sampler = false;
            self.window_has_non_app_limited = false;
        }
        self.delivered_in_window += phys_acked_bytes;
        // Count unrecovered ARQ losses and FEC-recovered bytes in the windowed loss tally,
        // evaluated once per RTT window rather than per individual ACK.
        self.lost_in_window += lost_bytes + fec_recovered_bytes;

        let elapsed = now.saturating_duration_since(self.window_start);
        // Require a meaningful delivery sample before closing a bandwidth window so the very
        // first partial ACK arriving after an idle/handshake gap does not poison btl_bw or
        // trigger premature STARTUP exit.
        let congested_now = queueing_delay_us > (self.min_rtt_us / 4).max(15_000);
        if elapsed >= win_dur && (self.delivered_in_window + self.lost_in_window) >= min_sample_bytes
        {
            let raw_bw = ((self.delivered_in_window as f64) / elapsed.as_secs_f64().max(0.001)) as u64;
            let win_total = self.delivered_in_window + self.lost_in_window;
            let loss_bps = if win_total > 0 {
                (self.lost_in_window as u128 * 10_000 / win_total as u128) as u64
            } else {
                0
            };
            let window_app_limited = self.window_has_sampler && !self.window_has_non_app_limited;
            // Use full-RTT window average on steady bulk traffic (immune to sub-RTT burst spikes),
            // and use the packet-level DeliveryRateSample when the window is app-limited
            // (intermittent RPC/web traffic) or when no full-RTT bytes accumulated.
            let fallback_bw_l2 = (raw_bw as u128 * 1035 / 1000) as u64;
            let bw_l2 = if window_app_limited && self.max_sampler_bw_in_window > 0 {
                self.max_sampler_bw_in_window.max(fallback_bw_l2)
            } else if fallback_bw_l2 > 0 {
                fallback_bw_l2
            } else {
                self.max_sampler_bw_in_window
            };
            // Compensate non-congestive random loss (<=11%) when queueing delay is low so
            // random WAN drops do not erode estimated pipe capacity.
            let bw = if !congested_now && loss_bps > 0 && loss_bps <= 1200 {
                let eff_den = (10_000 - loss_bps.min(1100)) as u128;
                ((bw_l2 as u128 * 10_000) / eff_den) as u64
            } else {
                bw_l2
            };

            if !self.in_probe_rtt {
                if window_app_limited {
                    // App-limited window (e.g. intermittent web/RPC bursts): never erode
                    // btl_bw downward or advance STARTUP stall rounds, but still adopt higher
                    // samples that prove additional pipe capacity — UNLESS severe loss (>15%
                    // over >=48 KiB, or >2% with congestion queue) proves we hit a policer/wall!
                    if !self.has_bw_sample {
                        if bw > 0 {
                            self.record_bw_sample(bw);
                            self.prev_round_bw = self.btl_bw;
                            self.has_bw_sample = true;
                        }
                    } else if bw > self.btl_bw {
                        self.record_bw_sample(bw);
                    }
                    if self.in_startup
                        && ((loss_bps > 200 && congested_now)
                            || (loss_bps > 1500 && win_total >= 48 * 1024))
                    {
                        self.scale_bw_ceiling(92, 100, 256 * 1024);
                        self.in_startup = false;
                        self.probe_phase = 1;
                        self.probe_up_rounds = 0;
                        self.phase_start = now;
                        self.policer_cliff_rounds = 0;
                    }
                } else {
                    let prev_btl_bw = self.btl_bw;
                    let round_ref_bw = self.prev_round_bw;
                    let first_sample = !self.has_bw_sample;
                    if first_sample {
                        if bw > 0 {
                            self.record_bw_sample(bw);
                            self.prev_round_bw = self.btl_bw;
                            self.has_bw_sample = true;
                        }
                    } else {
                        // True 12-RTT sliding max-filter (spans 2 full ProbeBW cycles): random loss dips
                        // or ProbeDOWN (0.85x) never erode btl_bw downward.
                        self.record_bw_sample(bw);
                    }

                    if self.in_startup && self.has_bw_sample && !first_sample {
                        // BBRv3 STARTUP full-pipe detection: exit after consecutive full-RTT
                        // rounds with < 25% bandwidth growth (1.25x threshold). Under non-congestive
                        // random loss (>1.5%), require 4 rounds so a single retransmission gap does
                        // not exit STARTUP prematurely.
                        let stall_limit = if !congested_now && loss_bps > 150 { 4 } else { 3 };
                        if self.prev_round_bw == 0 || self.btl_bw >= (self.prev_round_bw * 125) / 100
                        {
                            self.prev_round_bw = self.btl_bw;
                            self.startup_stall_rounds = 0;
                        } else {
                            self.startup_stall_rounds = self.startup_stall_rounds.saturating_add(1);
                            if self.startup_stall_rounds >= stall_limit {
                                self.in_startup = false;
                            }
                        }
                    } else if !self.in_startup
                        && self.probe_phase == 0
                        && !congested_now
                        && prev_btl_bw > 0
                        && bw >= (prev_btl_bw * 106) / 100
                    {
                        // Real BBRv3 PROBE_UP continuation: while bandwidth is still growing and
                        // queueing delay is low, escalate PROBE_UP gain (1.15x -> 1.35x -> 1.75x)
                        // and stay in PROBE_UP rather than dropping to CRUISE.
                        self.probe_up_rounds = self.probe_up_rounds.saturating_add(1).min(4);
                        self.phase_start = now;
                    }

                    // Windowed BBRv3 loss guardrail (at most once per RTT window):
                    // Distinguish real congestion (elevated queueing delay) or severe policer cliff
                    // (>15% loss with stalled bw) from non-congestive random WAN/wireless loss (2-8%).
                    if win_total > 0 && !first_sample {
                        let stalled_bw =
                            round_ref_bw > 0 && bw <= (round_ref_bw * 115) / 100;
                        if loss_bps > 200 && congested_now {
                            self.scale_bw_ceiling(88, 100, 512 * 1024);
                            self.in_startup = false;
                            self.policer_cliff_rounds = 0;
                        } else if loss_bps > 1500 && stalled_bw {
                            // Require either a statistically significant sample (>=96 KiB, ~70 pkts)
                            // or 2 consecutive high-loss stalled rounds so binomial variance on a
                            // small 20-pkt STARTUP RTT under 5% random loss never kills STARTUP early.
                            self.policer_cliff_rounds =
                                self.policer_cliff_rounds.saturating_add(1);
                            if win_total >= 96 * 1024 || self.policer_cliff_rounds >= 2 {
                                if self.in_startup {
                                    self.scale_bw_ceiling(92, 100, 256 * 1024);
                                    self.in_startup = false;
                                } else {
                                    self.scale_bw_ceiling(94, 100, 256 * 1024);
                                }
                                // Drain policer immediately via PROBE_DOWN instead of staying in PROBE_UP.
                                self.probe_phase = 1;
                                self.probe_up_rounds = 0;
                                self.phase_start = now;
                                self.policer_cliff_rounds = 0;
                            }
                        } else {
                            self.policer_cliff_rounds = 0;
                        }
                    }
                }
            }

            self.delivered_in_window = 0;
            self.lost_in_window = 0;
            self.max_sampler_bw_in_window = 0;
            self.window_has_sampler = false;
            self.window_has_non_app_limited = false;
            self.window_start = now;
        }

        let rtt_for_bdp = self.srtt_us.max(self.min_rtt_us).max(2_000);
        let bdp = (self.btl_bw as u128 * rtt_for_bdp as u128 / 1_000_000) as u64;
        if is_ultra_low_rtt {
            let target_cwnd = ((bdp as u128 * 225) / 100) as u64;
            self.cwnd = target_cwnd
                .max(1024 * 1024)
                .clamp(INITIAL_CWND_BYTES, MAX_CWND_BYTES);
            self.pacing_rate = apply_clamp(
                self.btl_bw.saturating_mul(2).max(1_000_000_000),
                self.clamp,
                now,
            );
            return;
        }
        if self.in_probe_rtt {
            self.cwnd = (bdp / 2).clamp(MIN_CWND_BYTES, MAX_CWND_BYTES);
            self.pacing_rate = apply_clamp(self.btl_bw, self.clamp, now);
            return;
        }

        // BBRv3 STARTUP (2.77x pacing gain, 2.89x cwnd gain) vs 6-RTT ProbeBW cycle:
        // 0=UP(1.15x initial probe -> 1.35x -> 1.75x only when bw genuinely grows, held 1.5*SRTT),
        // 1=DOWN(0.85x), 2..=5=CRUISE(1.0x, 2.25x cwnd)
        let (gain_num, gain_den, cwnd_num, cwnd_den) = if self.in_startup {
            (277u64, 100u64, 289u64, 100u64)
        } else {
            let phase_dur = if self.probe_phase == 0 {
                Duration::from_micros((self.srtt_us.saturating_mul(3)) / 2)
            } else {
                Duration::from_micros(self.srtt_us)
            };
            if now.saturating_duration_since(self.phase_start) >= phase_dur {
                if self.probe_phase == 0 {
                    self.probe_up_rounds = 0;
                }
                self.probe_phase = (self.probe_phase + 1) % 6;
                self.phase_start = now;
            }
            match self.probe_phase {
                0 => {
                    let up_gain = match self.probe_up_rounds {
                        0 => 115u64,
                        1 => 135u64,
                        _ => 175u64,
                    };
                    (up_gain, 100u64, 250u64, 100u64)
                }
                1 => (85u64, 100u64, 200u64, 100u64),  // 0.85x pacing, 2.00x cwnd
                _ => (100u64, 100u64, 225u64, 100u64), // 1.00x pacing, 2.25x cwnd
            }
        };

        let target_cwnd = ((bdp as u128 * cwnd_num as u128) / cwnd_den as u128) as u64;
        if self.in_startup {
            // During STARTUP, allow immediate ACK-clocked exponential cwnd growth
            // (2x per RTT) whenever the path is not congested so random loss batches
            // do not stall the first 1-4 RTTs.
            let ack_grown = if !congested_now {
                self.cwnd.saturating_add(phys_acked_bytes)
            } else {
                self.cwnd
            };
            self.cwnd = target_cwnd
                .max(ack_grown)
                .clamp(INITIAL_CWND_BYTES, MAX_CWND_BYTES);
        } else {
            self.cwnd = target_cwnd.clamp(INITIAL_CWND_BYTES, MAX_CWND_BYTES);
        }

        let raw_rate = if self.in_startup {
            let bbr_rate = ((self.btl_bw as u128 * gain_num as u128) / gain_den as u128) as u64;
            let cwnd_rate = ((self.cwnd as u128 * 1_000_000) / rtt_for_bdp as u128) as u64;
            if !self.has_bw_sample {
                self.pacing_rate.max(cwnd_rate.saturating_mul(2))
            } else {
                bbr_rate.max(cwnd_rate)
            }
        } else {
            ((self.btl_bw as u128 * gain_num as u128) / gain_den as u128) as u64
        };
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
        let eff_dq_us = (smoothed_dq_us.saturating_mul(3).saturating_add(queueing_delay_us)) / 4;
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
                .clamp(INITIAL_CWND_BYTES as f64, MAX_CWND_BYTES as f64) as u64;
        } else {
            self.velocity = 1.0;
            let dec = (mss / (self.delta * (self.cwnd as f64 / mss).max(1.0)))
                * (phys_acked_bytes as f64 / mss).max(0.5);
            self.cwnd = ((self.cwnd as f64) - dec)
                .clamp(MIN_CWND_BYTES as f64, MAX_CWND_BYTES as f64) as u64;
        }

        let raw_rate = ((self.cwnd as u128) * 1_000_000 / u128::from(self.srtt_us)) as u64;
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
        let bdp = (rate as u128 * snap.srtt_us.max(10_000) as u128 / 1_000_000) as u64;
        Self {
            guarded,
            target_rate_bps: rate,
            guard_delay_us: u64::from(guard_delay_ms.max(1)) * 1_000,
            cwnd: bdp.saturating_mul(2).clamp(INITIAL_CWND_BYTES, MAX_CWND_BYTES),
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
        let total = phys_acked_bytes + fec_recovered_bytes + lost_bytes;
        let ack_ratio = if total > 0 {
            ((phys_acked_bytes as f64) / (total as f64)).clamp(0.8, 1.0)
        } else {
            1.0
        };
        let mut compensated = ((self.target_rate_bps as f64) / ack_ratio) as u64;
        let cap = (self.target_rate_bps * 5) / 4;
        compensated = compensated.min(cap);

        // Guardrail for `BrutalGuarded`: proportional backoff when d_q > guard_delay_us.
        if self.guarded && queueing_delay_us > self.guard_delay_us {
            let ratio = (self.guard_delay_us as f64) / (queueing_delay_us as f64);
            compensated = ((compensated as f64) * ratio.clamp(0.35, 1.0)) as u64;
        }

        self.pacing_rate = apply_clamp(compensated, self.clamp, now);
        let bdp = (self.pacing_rate as u128 * self.srtt_us as u128 / 1_000_000) as u64;
        self.cwnd = bdp.saturating_mul(2).clamp(INITIAL_CWND_BYTES, MAX_CWND_BYTES);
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

    /// Charge `bytes` sent at `pacing_rate_bps` to the virtual departure clock without blocking.
    /// Burst credit scales with rate (~2 ms of wire bytes, clamped to `[4.5 KiB, max_burst_bytes]`)
    /// so shallow ISP token-bucket policers (e.g. 20 Mbps / 32 KiB) stay well below bucket overflow
    /// while absorbing 1 ms OS/Tokio wakeup jitter without discarding pacing credit.
    #[inline]
    pub fn charge(&mut self, bytes: u64, pacing_rate_bps: u64, now: Instant) {
        let rate = pacing_rate_bps.max(16_384);
        let eff_burst = (rate / 500).clamp(4_500, self.max_burst_bytes);
        let max_credit_ns = ((eff_burst as u128) * 1_000_000_000) / (rate as u128);
        let earliest = now.checked_sub(Duration::from_nanos(max_credit_ns as u64)).unwrap_or(now);
        if self.next_send_time < earliest {
            self.next_send_time = earliest;
        }
        let tx_ns = ((bytes as u128) * 1_000_000_000) / (rate as u128);
        self.next_send_time += Duration::from_nanos(tx_ns as u64);
    }

    /// Return the duration to wait before sending a packet of `bytes` at `pacing_rate_bps`,
    /// advancing the virtual departure clock.
    pub fn schedule(&mut self, bytes: u64, pacing_rate_bps: u64, now: Instant) -> Duration {
        let rate = pacing_rate_bps.max(16_384);
        let eff_burst = (rate / 500).clamp(4_500, self.max_burst_bytes);
        let max_credit_ns = ((eff_burst as u128) * 1_000_000_000) / (rate as u128);
        let earliest = now.checked_sub(Duration::from_nanos(max_credit_ns as u64)).unwrap_or(now);
        if self.next_send_time < earliest {
            self.next_send_time = earliest;
        }
        let wait = self.next_send_time.saturating_duration_since(now);
        let tx_ns = ((bytes as u128) * 1_000_000_000) / (rate as u128);
        self.next_send_time += Duration::from_nanos(tx_ns as u64);
        wait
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hot_switch_preserves_state_and_clamps_first_rtt() {
        let now = Instant::now();
        let snap = CcStateSnapshot {
            cwnd_bytes: 128 * 1024,
            pacing_rate_bps: 4_000_000,
            min_rtt_us: 30_000,
            srtt_us: 40_000,
            est_btl_bw_bps: 4_000_000,
            bytes_in_flight: 16 * 1024,
            last_switch_instant: now,
        };
        let bbr = build_cc(CcAlgo::Bbr3, &snap, 20_000_000, 45);
        let mut brutal = hot_switch_cc(bbr.as_ref(), CcAlgo::BrutalGuarded, 16 * 1024, 20_000_000, 45, now);

        // Immediately after switch (within 1 SRTT), pacing rate is clamped to <= 1.25 * 4MB/s = 5MB/s.
        brutal.on_ack(4000, 0, 0, 40_000, 30_000, 5_000, now + Duration::from_millis(5));
        assert!(brutal.pacing_rate_bps() <= 5_000_000);
        assert!(brutal.pacing_rate_bps() >= 3_000_000);
    }

    #[test]
    fn bbr3_startup_fast_ramp_up_does_not_exit_prematurely() {
        let t0 = Instant::now();
        let snap = CcStateSnapshot::default();
        let mut bbr = Bbr3::from_snapshot(&snap);
        // Simulate 100ms idle/handshake gap before first packet sent
        let t_send = t0 + Duration::from_millis(100);
        bbr.on_packet_sent(INITIAL_CWND_BYTES, t_send);

        // RTT 1 (+40ms): first partial ACK arrives, then rest of 256 KiB flight
        let t1 = t_send + Duration::from_millis(40);
        bbr.on_ack(12 * 1024, 0, 0, 40_000, 40_000, 0, t1);
        assert!(bbr.in_startup, "partial first ACK must not exit STARTUP");
        bbr.on_ack(244 * 1024, 0, 0, 40_000, 40_000, 0, t1 + Duration::from_millis(2));
        assert!(bbr.in_startup);
        assert!(
            bbr.cwnd_bytes() >= INITIAL_CWND_BYTES + 256 * 1024,
            "cwnd should grow by full acked flight in RTT 1"
        );

        // RTT 2 (+80ms): 512 KiB delivered -> cwnd grows > 768 KiB
        let t2 = t1 + Duration::from_millis(42);
        bbr.on_ack(512 * 1024, 0, 0, 40_000, 40_000, 0, t2);
        assert!(bbr.in_startup);
        assert!(
            bbr.cwnd_bytes() >= 768 * 1024,
            "cwnd should reach >= 768 KiB by RTT 2"
        );
        assert!(bbr.pacing_rate_bps() >= 25 * 1024 * 1024);
    }

    #[test]
    fn bbr3_lightweight_probe_rtt_after_10s_and_route_shift() {
        let t0 = Instant::now();
        let snap = CcStateSnapshot {
            cwnd_bytes: 512 * 1024,
            pacing_rate_bps: 10_000_000,
            min_rtt_us: 40_000,
            srtt_us: 40_000,
            est_btl_bw_bps: 10_000_000,
            bytes_in_flight: 100 * 1024,
            last_switch_instant: t0,
        };
        let mut bbr = Bbr3::from_snapshot(&snap);
        bbr.in_startup = false;
        bbr.min_rtt_stamp = t0;

        // Normal Cruise ACK at t0 + 1s: not in PROBE_RTT, cwnd ~ 2.25 * BDP (~900 KiB).
        bbr.on_ack(12 * 1024, 0, 0, 40_000, 40_000, 0, t0 + Duration::from_secs(1));
        assert!(!bbr.is_in_probe_rtt());
        let cruise_cwnd = bbr.cwnd_bytes();
        assert!(cruise_cwnd >= 700 * 1024);

        // At t0 + 10.5s, route shifts to 120ms and RttEstimator expires min_rtt -> 120ms.
        let t_probe = t0 + Duration::from_millis(10_500);
        bbr.on_ack(12 * 1024, 0, 0, 120_000, 120_000, 0, t_probe);
        assert!(bbr.is_in_probe_rtt(), "must enter lightweight PROBE_RTT after 10s");
        // Lightweight PROBE_RTT uses 0.5 * BDP (10 MB/s * 120ms / 2 = 600 KiB), NOT 4 MSS.
        let probe_cwnd = bbr.cwnd_bytes();
        assert!(
            (500 * 1024..=700 * 1024).contains(&probe_cwnd),
            "expected ~0.5*BDP cwnd in PROBE_RTT, got {probe_cwnd}"
        );

        // After 250ms (>= max(200ms, 120ms)), PROBE_RTT exits and adopts the new 120ms min_rtt.
        bbr.on_ack(
            12 * 1024,
            0,
            0,
            120_000,
            120_000,
            0,
            t_probe + Duration::from_millis(250),
        );
        assert!(!bbr.is_in_probe_rtt(), "PROBE_RTT must exit after max(200ms, SRTT)");
        assert_eq!(bbr.snapshot(0, t_probe).min_rtt_us, 120_000);
    }

    #[test]
    fn bbr3_app_limited_samples_preserve_btl_bw_and_startup() {
        let t0 = Instant::now();
        let snap = CcStateSnapshot {
            cwnd_bytes: 512 * 1024,
            pacing_rate_bps: 10_000_000,
            min_rtt_us: 40_000,
            srtt_us: 40_000,
            est_btl_bw_bps: 10_000_000,
            bytes_in_flight: 100 * 1024,
            last_switch_instant: t0,
        };
        let mut bbr = Bbr3::from_snapshot(&snap);

        // Feed 15 consecutive RTT windows of low-rate app-limited RPC traffic (500 KB/s).
        for round in 1..=15u64 {
            let t = t0 + Duration::from_millis(round * 50);
            bbr.on_rate_sample(DeliveryRateSample {
                delivery_rate_bps: 500_000,
                is_app_limited: true,
                delivered: 10_000,
                interval_us: 20_000,
            });
            bbr.on_ack(10_000, 0, 0, 40_000, 40_000, 0, t);
        }

        // Neither btl_bw nor STARTUP should be polluted by app-limited traffic.
        assert!(bbr.in_startup, "app-limited bursts must not prematurely exit STARTUP");
        assert!(
            bbr.snapshot(0, t0).est_btl_bw_bps >= 10_000_000,
            "app-limited low-rate samples must not erode btl_bw"
        );

        // An app-limited burst that EXCEEDS current btl_bw (15 MB/s) IS adopted immediately.
        bbr.on_rate_sample(DeliveryRateSample {
            delivery_rate_bps: 15_000_000,
            is_app_limited: true,
            delivered: 30_000,
            interval_us: 2_000,
        });
        assert!(
            bbr.snapshot(0, t0).est_btl_bw_bps >= 15_000_000,
            "higher app-limited sample should raise btl_bw"
        );
    }
}
