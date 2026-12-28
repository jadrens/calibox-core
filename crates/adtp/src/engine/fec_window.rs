//! Per-RTT FEC observation window accumulator (`FecWindow`) and zero-allocation
//! post-stall / `cwnd`-burst arrival dispersion sampler (`BurstTrain`).

use std::time::Duration;

use crate::arq::AckOutcome;
use crate::clock::Instant;
use crate::optimizer::{OBS_WINDOW_MAX_US, UtilityObservation, UtilityOptimizer};

#[derive(Clone, Copy, Debug)]
struct BurstTrain {
    active: bool,
    last_pn: u64,
    frontier_pn: u64,
    send_start: Instant,
    send_end: Instant,
    sent_bytes: u64,
    sent_pkts: u64,
    first_ack_arrival: Option<Instant>,
    post_first_bytes: u64,
    ack_batches: u16,
}

impl BurstTrain {
    fn empty(now: Instant) -> Self {
        Self {
            active: false,
            last_pn: 0,
            frontier_pn: 1,
            send_start: now,
            send_end: now,
            sent_bytes: 0,
            sent_pkts: 0,
            first_ack_arrival: None,
            post_first_bytes: 0,
            ack_batches: 0,
        }
    }
}

pub(super) struct FecAckInput<'a> {
    pub(super) outcome: &'a AckOutcome,
    pub(super) recv_ranges: &'a [(u64, u64)],
    pub(super) ack_delay_us: u64,
    pub(super) lost_bytes: u64,
    pub(super) lost_pkts: u64,
    pub(super) obs_rtt_us: u64,
    pub(super) min_rtt_us: u64,
    pub(super) srtt_us: u64,
    pub(super) rtt_has_sample: bool,
    pub(super) sender_avg_us: u32,
    pub(super) sender_p95_us: u32,
    pub(super) rx_d_avg_us: u32,
    pub(super) rx_d_p95_us: u32,
    pub(super) rank_deficit: u16,
    pub(super) reo_extra_grace: Duration,
    pub(super) frame_budget: usize,
    pub(super) in_flight_now: u64,
    pub(super) has_tx_backlog: bool,
    pub(super) has_pending_repairs: bool,
    pub(super) pacer_waiting: bool,
    pub(super) capped_pacing_bps: u64,
    pub(super) fc_blocked: bool,
    pub(super) now: Instant,
}

pub(super) enum FecAckAction {
    StaleIdle,
    None,
    SyncEncoder { window_closed: bool },
}

/// Encapsulates per-RTT observation accounting and post-stall burst dispersion sampling
/// for `ModeController::Fec`.
pub(super) struct FecWindow {
    last_source_at: Option<Instant>,
    last_delivery_at: Option<Instant>,
    rtt_window_start: Instant,
    goodput_bytes: u64,
    delivery_bytes: u64,
    max_sampler_bps: u64,
    has_non_app_limited: bool,
    hit_cwnd: bool,
    hit_pacer: bool,
    hit_fc: bool,
    saw_app_starved: bool,
    sent_bytes: u64,
    phys_recv: u64,
    phys_lost: u64,
    burst_sum: f64,
    burst_cnt: u64,
    rank_deficit: u16,
    tx_src_pkts: u64,
    tx_src_bytes: u64,
    last_data_sent_at: Option<Instant>,
    trains: [BurstTrain; 4],
    train_head: usize,
}

impl FecWindow {
    pub(super) fn new(now: Instant) -> Self {
        Self {
            last_source_at: None,
            last_delivery_at: None,
            rtt_window_start: now,
            goodput_bytes: 0,
            delivery_bytes: 0,
            max_sampler_bps: 0,
            has_non_app_limited: false,
            hit_cwnd: false,
            hit_pacer: false,
            hit_fc: false,
            saw_app_starved: false,
            sent_bytes: 0,
            phys_recv: 0,
            phys_lost: 0,
            burst_sum: 0.0,
            burst_cnt: 0,
            rank_deficit: 0,
            tx_src_pkts: 0,
            tx_src_bytes: 0,
            last_data_sent_at: None,
            trains: [BurstTrain::empty(now); 4],
            train_head: 0,
        }
    }

    #[inline]
    pub(super) fn note_hit_cwnd(&mut self) {
        self.hit_cwnd = true;
    }

    #[inline]
    pub(super) fn note_hit_pacer(&mut self) {
        self.hit_pacer = true;
    }

    #[inline]
    pub(super) fn on_repair_sent(&mut self, wire_len: usize) {
        self.sent_bytes = self.sent_bytes.saturating_add(wire_len as u64);
    }

    pub(super) fn note_limits(
        &mut self,
        in_flight: u64,
        cwnd: u64,
        has_sendable: bool,
        has_pending_repairs: bool,
        pacer_waiting: bool,
        fc_blocked: bool,
    ) {
        if fc_blocked {
            self.hit_fc = true;
        }
        if pacer_waiting && (has_sendable || has_pending_repairs) {
            self.hit_pacer = true;
        }
        if in_flight >= cwnd && has_sendable {
            self.hit_cwnd = true;
        }
        if !has_sendable && !fc_blocked && !pacer_waiting && in_flight < cwnd {
            self.saw_app_starved = true;
        }
    }

    fn reset_send_flags(&mut self, sent_at: Instant) {
        self.rtt_window_start = sent_at;
        self.hit_cwnd = false;
        self.hit_pacer = false;
        self.hit_fc = false;
        self.saw_app_starved = false;
        self.sent_bytes = 0;
    }

    fn clear_accumulators(&mut self, now: Instant) {
        self.rtt_window_start = now;
        self.goodput_bytes = 0;
        self.delivery_bytes = 0;
        self.max_sampler_bps = 0;
        self.has_non_app_limited = false;
        self.hit_cwnd = false;
        self.hit_pacer = false;
        self.hit_fc = false;
        self.saw_app_starved = false;
        self.sent_bytes = 0;
        self.phys_recv = 0;
        self.phys_lost = 0;
        self.burst_sum = 0.0;
        self.burst_cnt = 0;
        self.rank_deficit = 0;
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn on_packet_sent(
        &mut self,
        pn: u64,
        wire_len: usize,
        has_data_frame: bool,
        has_new_data: bool,
        in_flight_before: u64,
        in_flight_after: u64,
        cwnd: u64,
        min_rtt_us: u64,
        rtt_has_sample: bool,
        sent_at: Instant,
    ) {
        if has_new_data {
            self.last_source_at = Some(sent_at);
            if self.last_delivery_at.is_none() {
                self.last_delivery_at = Some(sent_at);
                self.reset_send_flags(sent_at);
            } else if in_flight_before == 0 && self.delivery_bytes == 0 && self.phys_recv == 0 {
                self.reset_send_flags(sent_at);
            }
            self.tx_src_pkts = self.tx_src_pkts.saturating_add(1);
            self.tx_src_bytes = self.tx_src_bytes.saturating_add(wire_len as u64);
        }

        if has_data_frame {
            let gap_thresh_us = if rtt_has_sample {
                (min_rtt_us / 4).max(4_000)
            } else {
                4_000
            };
            let new_burst = in_flight_before == 0
                || self.last_data_sent_at.is_none_or(|prev| {
                    sent_at.saturating_duration_since(prev).as_micros() as u64 >= gap_thresh_us
                })
                || !self.trains[self.train_head].active;
            if new_burst {
                self.train_head = (self.train_head + 1) % self.trains.len();
                self.trains[self.train_head] = BurstTrain {
                    active: true,
                    last_pn: pn,
                    frontier_pn: pn,
                    send_start: sent_at,
                    send_end: sent_at,
                    sent_bytes: wire_len as u64,
                    sent_pkts: 1,
                    first_ack_arrival: None,
                    post_first_bytes: 0,
                    ack_batches: 0,
                };
            } else {
                let tr = &mut self.trains[self.train_head];
                tr.last_pn = tr.last_pn.max(pn);
                if sent_at > tr.send_end {
                    tr.send_end = sent_at;
                }
                tr.sent_bytes = tr.sent_bytes.saturating_add(wire_len as u64);
                tr.sent_pkts = tr.sent_pkts.saturating_add(1);
            }
            self.last_data_sent_at = Some(sent_at);
        }

        self.sent_bytes = self.sent_bytes.saturating_add(wire_len as u64);
        if has_data_frame && in_flight_after >= cwnd {
            self.hit_cwnd = true;
        }
    }

    fn observe_burst_dispersion(
        &mut self,
        recv_ranges: &[(u64, u64)],
        phys_acked_wire_bytes: u64,
        ack_delay_us: u64,
        srtt_us: u64,
        now: Instant,
    ) -> (u64, bool) {
        if phys_acked_wire_bytes == 0 {
            return (0, false);
        }
        let ack_delay_capped = Duration::from_micros(ack_delay_us.min(100_000));
        let arrival = now.checked_sub(ack_delay_capped).unwrap_or(now);
        let mut best_bps = 0u64;
        let mut opening_cold_burst = false;

        for tr in &mut self.trains {
            if !tr.active || tr.frontier_pn > tr.last_pn {
                continue;
            }
            let mut batch_pkts = 0u64;
            let mut max_pn_seen = 0u64;
            for &(start, len) in recv_ranges {
                if len == 0 {
                    continue;
                }
                let end = start.saturating_add(len - 1);
                let lo = start.max(tr.frontier_pn);
                let hi = end.min(tr.last_pn);
                if lo <= hi {
                    batch_pkts = batch_pkts.saturating_add(hi - lo + 1);
                    max_pn_seen = max_pn_seen.max(hi);
                }
            }
            if batch_pkts == 0 {
                continue;
            }
            tr.frontier_pn = max_pn_seen.saturating_add(1);
            let est_bytes = ((u128::from(tr.sent_bytes) * u128::from(batch_pkts))
                / u128::from(tr.sent_pkts.max(1))) as u64;
            let batch_bytes = est_bytes.min(phys_acked_wire_bytes);
            match tr.first_ack_arrival {
                None => {
                    tr.first_ack_arrival = Some(arrival);
                    tr.ack_batches = 1;
                }
                Some(first_arr) if arrival > first_arr => {
                    tr.post_first_bytes = tr.post_first_bytes.saturating_add(batch_bytes);
                    tr.ack_batches = tr.ack_batches.saturating_add(1);
                    let ack_span_us =
                        arrival.saturating_duration_since(first_arr).as_micros() as u64;
                    let send_span_us = tr
                        .send_end
                        .saturating_duration_since(tr.send_start)
                        .as_micros() as u64;
                    if tr.ack_batches >= 3
                        && tr.post_first_bytes >= 24 * 1024
                        && ack_span_us >= 3_000
                    {
                        let ack_rate =
                            (u128::from(tr.post_first_bytes) * 1_000_000) / u128::from(ack_span_us);
                        if send_span_us >= 800 {
                            let send_rate =
                                (u128::from(tr.sent_bytes) * 1_000_000) / u128::from(send_span_us);
                            best_bps = best_bps.max(send_rate.min(ack_rate) as u64);
                        } else if ack_span_us >= (srtt_us / 4).clamp(4_000, 10_000) {
                            best_bps = best_bps.max(ack_rate as u64);
                        }
                    }
                }
                _ => {}
            }
            if tr.sent_bytes >= 36 * 1024
                && (1..=2).contains(&tr.ack_batches)
                && tr.frontier_pn <= tr.last_pn
            {
                opening_cold_burst = true;
            }
        }
        (best_bps, opening_cold_burst)
    }

    pub(super) fn on_ack(
        &mut self,
        optimizer: &mut UtilityOptimizer,
        inp: FecAckInput<'_>,
    ) -> FecAckAction {
        let stale_idle_dur = Duration::from_micros(inp.srtt_us.max(4_000).saturating_mul(2));
        if self
            .last_source_at
            .is_none_or(|at| inp.now.saturating_duration_since(at) > stale_idle_dur)
        {
            return FecAckAction::StaleIdle;
        }
        if self
            .last_delivery_at
            .is_none_or(|at| inp.now.saturating_duration_since(at) > stale_idle_dur)
        {
            self.clear_accumulators(inp.now);
        }
        if inp.outcome.physical_acked_wire_bytes > 0 || inp.outcome.fec_recovered_bytes > 0 {
            self.last_delivery_at = Some(inp.now);
        }
        if inp.rtt_has_sample {
            optimizer.observe_min_rtt(inp.min_rtt_us as f64);
            optimizer.observe_srtt(inp.srtt_us as f64);
        }

        let (train_bps, opening_cold_burst) = self.observe_burst_dispersion(
            inp.recv_ranges,
            inp.outcome.physical_acked_wire_bytes,
            inp.ack_delay_us,
            inp.srtt_us,
            inp.now,
        );
        let best_pkt_bps = inp.outcome.rate_sample.delivery_rate_bps.max(train_bps);
        if best_pkt_bps > 0 {
            self.max_sampler_bps = self.max_sampler_bps.max(best_pkt_bps);
            if inp.outcome.rate_sample.delivery_rate_bps > 0
                && !inp.outcome.rate_sample.is_app_limited
            {
                self.has_non_app_limited = true;
            }
        }

        let cwnd_now = optimizer.decision().cwnd_bytes.max(inp.frame_budget * 4) as u64;
        let in_flight_before_ack = inp
            .in_flight_now
            .saturating_add(inp.outcome.physical_acked_wire_bytes)
            .saturating_add(inp.outcome.fec_recovered_bytes)
            .saturating_add(inp.lost_bytes);
        if inp.fc_blocked {
            self.hit_fc = true;
        }
        if inp.pacer_waiting && (inp.has_tx_backlog || inp.has_pending_repairs) {
            self.hit_pacer = true;
        }
        if (inp.has_tx_backlog
            && inp.in_flight_now.saturating_add(inp.frame_budget as u64) >= cwnd_now)
            || in_flight_before_ack >= cwnd_now
        {
            self.hit_cwnd = true;
        }
        if !inp.has_tx_backlog
            && !inp.fc_blocked
            && !inp.pacer_waiting
            && inp.in_flight_now < cwnd_now
        {
            self.saw_app_starved = true;
        }

        let path_limited_sample = inp.outcome.rate_sample.delivery_rate_bps > 0
            && !inp.outcome.rate_sample.is_app_limited;
        let plan_changed = if optimizer.is_legacy() {
            optimizer.on_traffic_sample(
                inp.now,
                inp.outcome.physical_acked_packets
                    + inp.outcome.fec_recovered_packets
                    + inp.lost_pkts,
                inp.outcome.physical_acked_bytes + inp.outcome.fec_recovered_bytes,
                path_limited_sample,
            )
        } else {
            let sp = std::mem::take(&mut self.tx_src_pkts);
            let sb = std::mem::take(&mut self.tx_src_bytes);
            optimizer.on_traffic_sample(inp.now, sp, sb, path_limited_sample)
        };

        let acked_useful = inp.outcome.physical_acked_bytes + inp.outcome.fec_recovered_bytes;
        optimizer.ack_delay = Duration::from_micros(inp.ack_delay_us);
        optimizer.on_startup_ack(
            inp.outcome.physical_acked_bytes,
            inp.lost_pkts > 0 || inp.outcome.fec_recovered_packets > 0,
            inp.obs_rtt_us,
            inp.now,
        );
        let allow_cwnd_growth = self.hit_cwnd
            && !inp.fc_blocked
            && !(self.hit_fc && !self.hit_cwnd)
            && inp.srtt_us < inp.min_rtt_us.saturating_mul(2)
            && inp.obs_rtt_us < inp.min_rtt_us.saturating_mul(2);
        if allow_cwnd_growth {
            optimizer.on_ack_progress(acked_useful);
        }

        self.goodput_bytes += acked_useful;
        self.delivery_bytes += inp.outcome.physical_acked_wire_bytes;
        self.phys_recv += inp.outcome.physical_acked_packets;
        if inp.outcome.spurious_losses > 0 {
            optimizer.on_spurious_losses(inp.outcome.spurious_losses);
        }
        let raw_phys_lost = inp.outcome.fec_recovered_packets + inp.lost_pkts;
        let ack_phys_lost = raw_phys_lost.saturating_sub(inp.outcome.spurious_losses);
        if inp.outcome.spurious_losses > raw_phys_lost {
            let extra_spurious = inp.outcome.spurious_losses - raw_phys_lost;
            self.phys_lost = self.phys_lost.saturating_sub(extra_spurious);
        } else {
            self.phys_lost += ack_phys_lost;
        }
        if ack_phys_lost > 0 {
            self.burst_sum += inp.outcome.burst_len_sample;
            self.burst_cnt += 1;
        }
        self.rank_deficit = self.rank_deficit.max(inp.rank_deficit);

        let rtt_period = Duration::from_micros(inp.srtt_us.clamp(4_000, OBS_WINDOW_MAX_US as u64));
        let elapsed = inp.now.saturating_duration_since(self.rtt_window_start);
        let hold_for_dispersion = optimizer.in_cold_start()
            && self.hit_cwnd
            && opening_cold_burst
            && elapsed < rtt_period + Duration::from_millis(20);
        let min_sample_bytes = 12 * 1024u64;
        let window_ready = !hold_for_dispersion
            && elapsed >= rtt_period
            && (self.delivery_bytes >= min_sample_bytes || elapsed >= rtt_period.saturating_mul(2));

        if window_ready {
            let dt = elapsed.as_secs_f64().max(0.001);
            let goodput_bps = self.goodput_bytes as f64 / dt;
            let window_delivery_bps = self.delivery_bytes as f64 / dt;
            let q_bar_us = (inp.min_rtt_us / 16).clamp(4_000, 10_000);
            let real_queue = inp.obs_rtt_us > inp.min_rtt_us.saturating_add(q_bar_us);
            let pacer_budget = inp.capped_pacing_bps as f64 * dt;
            let pacer_limited = self.hit_pacer
                && pacer_budget > 0.0
                && (self.sent_bytes as f64) >= pacer_budget * 0.70;
            let fc_limited = self.hit_fc && !self.hit_cwnd && !pacer_limited;
            let net_or_proto_limited = self.hit_cwnd || pacer_limited || self.hit_fc || real_queue;
            let cwnd_starved_startup = !optimizer.has_bw_sample()
                && !real_queue
                && !self.hit_fc
                && self.delivery_bytes <= optimizer.initial_startup_window().saturating_mul(4);
            let app_limited = cwnd_starved_startup
                || (!net_or_proto_limited
                    && (self.saw_app_starved
                        || !self.has_non_app_limited
                        || (!inp.has_tx_backlog
                            && inp.in_flight_now.saturating_mul(4) < cwnd_now.saturating_mul(3))));
            let total_interval_pkts = self.phys_recv + self.phys_lost;
            let cwnd_limited_cold_start = optimizer.in_cold_start()
                && self.hit_cwnd
                && !pacer_limited
                && !self.hit_fc
                && total_interval_pkts > 0
                && self.phys_lost.saturating_mul(3) < total_interval_pkts;
            let delivery_bps =
                if (app_limited || cwnd_limited_cold_start) && self.max_sampler_bps > 0 {
                    (self.max_sampler_bps as f64).max(window_delivery_bps)
                } else {
                    window_delivery_bps
                };
            let burst_len = if self.burst_cnt > 0 {
                self.burst_sum / self.burst_cnt as f64
            } else {
                1.0
            };
            let d_avg = if inp.rx_d_avg_us > 100 {
                f64::from(inp.rx_d_avg_us)
            } else {
                f64::from(inp.sender_avg_us)
            };
            let d_p95 = if inp.rx_d_p95_us > 100 {
                f64::from(inp.rx_d_p95_us)
            } else {
                f64::from(inp.sender_p95_us)
            };

            optimizer.set_interval_app_limited(app_limited);
            optimizer.set_interval_fc_limited(fc_limited);
            let decision = optimizer.on_observation(UtilityObservation {
                rtt_us: inp.obs_rtt_us as f64,
                d_avg_us: d_avg,
                d_p95_us: d_p95,
                goodput_bps,
                delivery_rate_bps: delivery_bps,
                phys_lost: self.phys_lost,
                phys_received: self.phys_recv,
                burst_len,
                rank_deficit: self.rank_deficit,
            });

            self.clear_accumulators(inp.now);
            let next_cwnd = decision.cwnd_bytes.max(inp.frame_budget * 4) as u64;
            self.hit_cwnd = inp.has_tx_backlog
                && inp.in_flight_now.saturating_add(inp.frame_budget as u64) >= next_cwnd;
            self.hit_pacer = inp.pacer_waiting && (inp.has_tx_backlog || inp.has_pending_repairs);
            self.hit_fc = inp.fc_blocked;
            self.saw_app_starved = !inp.has_tx_backlog
                && !inp.fc_blocked
                && !inp.pacer_waiting
                && inp.in_flight_now < next_cwnd;

            return FecAckAction::SyncEncoder {
                window_closed: true,
            };
        }

        if (ack_phys_lost > 0 || inp.rank_deficit > 0)
            && inp.outcome.spurious_losses == 0
            && (inp.reo_extra_grace.is_zero() || inp.rank_deficit > 0)
            && (!optimizer.is_high_jitter() || ack_phys_lost >= 3 || inp.rank_deficit > 0)
        {
            let expected_pkts = (optimizer.decision().cwnd_bytes / inp.frame_budget).max(16) as u64;
            let total_so_far = (self.phys_recv + self.phys_lost).max(expected_pkts / 2);
            let instant_loss = self.phys_lost as f64 / total_so_far.max(1) as f64;
            let burst_len = if self.burst_cnt > 0 {
                self.burst_sum / self.burst_cnt as f64
            } else {
                inp.outcome.burst_len_sample.max(1.0)
            };
            let _ = optimizer.on_loss_onset(instant_loss, burst_len, inp.rank_deficit);
            return FecAckAction::SyncEncoder {
                window_closed: false,
            };
        }

        if plan_changed {
            return FecAckAction::SyncEncoder {
                window_closed: false,
            };
        }
        FecAckAction::None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn burst_train_dispersion_recovers_bottleneck_rate_across_cwnd_stalls() {
        let start = Instant::now();
        let mut win = FecWindow::new(start);
        let mut t = start;
        let cwnd = 180 * 1024u64;
        let mut in_flight = 20 * 1024u64;

        // Simulate a second ColdStart burst sent after a 110ms cwnd stall while older bytes
        // are still in flight (`in_flight > 0`), paced at 64 MB/s across 3ms.
        win.on_packet_sent(1, 1380, true, true, 0, 1380, cwnd, 120_000, true, t);
        t += Duration::from_millis(115);

        let burst_first_pn = 50u64;
        let pkt_bytes = 1380usize;
        let pkt_count = 120u64;
        for i in 0..pkt_count {
            let pn = burst_first_pn + i;
            let before = in_flight;
            in_flight += pkt_bytes as u64;
            win.on_packet_sent(
                pn, pkt_bytes, true, true, before, in_flight, cwnd, 120_000, true, t,
            );
            t += Duration::from_micros(25);
        }

        // Four ACK batches arrive 120ms later spaced at 12.5 MB/s (~3.3ms per 30-packet batch).
        let mut ack_t = start + Duration::from_millis(240);
        let mut max_bps = 0u64;
        for b in 0..4u64 {
            let end_pn = burst_first_pn + (b + 1) * 30 - 1;
            let cumulative = [(burst_first_pn, end_pn - burst_first_pn + 1)];
            let (bps, _) =
                win.observe_burst_dispersion(&cumulative, 30 * pkt_bytes as u64, 0, 120_000, ack_t);
            max_bps = max_bps.max(bps);
            ack_t += Duration::from_micros(3_312);
        }
        assert!(
            (11_500_000..=13_500_000).contains(&max_bps),
            "expected ~12.5 MB/s bottleneck dispersion rate, got {max_bps}"
        );
    }
}
