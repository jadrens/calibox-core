use std::time::Duration;

use crate::clock::Instant;

use crate::config::FecPolicy;
use crate::mux::CONN_ERR_STREAM_LIMIT;
use crate::optimizer::{OBS_WINDOW_MAX_US, UtilityObservation};
use crate::wire::{
    FLAG_ACK_ELICITING, FLAG_FEC_REPAIR, FLAG_SPIN, Frame, PacketHeader, PacketType, decode_frames,
    decode_frames_bytes, open_data_packet_bytes,
};

use super::super::controller::ModeController;
use super::super::types::InboundPkt;
use super::ConnDriver;
use rand::RngCore;

impl ConnDriver {
    pub(super) async fn on_raw_packet(&mut self, inbound: InboundPkt) {
        let InboundPkt { local_id, src, pkt } = inbound;
        let now = Instant::now();
        let early = PacketHeader::decode(&pkt).is_ok_and(|h| h.pkt_type == PacketType::EarlyData);
        let (pkt_type, keys) = match &self.early_rx {
            Some(keys) if early => (PacketType::EarlyData, keys),
            _ => (PacketType::Short, &self.rx_keys),
        };
        let Ok((hdr, full_pn, plain)) =
            open_data_packet_bytes(pkt_type, keys, self.largest_rx_pn, &pkt)
        else {
            return;
        };
        if hdr.cid != self.cid {
            return;
        }
        // Promote authenticated fallback peer immediately after short-packet open + CID match.
        let path_carrier = if self.paths.is_enabled() {
            self.paths
                .get_by_tuple(local_id, src)
                .map(|e| std::sync::Arc::clone(&e.carrier))
                .unwrap_or_else(|| std::sync::Arc::clone(&self.carrier))
        } else {
            std::sync::Arc::clone(&self.carrier)
        };
        path_carrier.confirm_authenticated_peer(src);

        if !self.replay_win.is_acceptable(full_pn) {
            if self.ack_rx.is_fec_only_recovered(full_pn) {
                // Late physical arrival of a packet previously recovered via FEC
                // (e.g. Wi-Fi jitter reordering). Record physical reception so the
                // sender deducts this spurious FEC loss, without re-delivering frames.
                self.ack_rx.on_physical_recv(
                    full_pn,
                    false,
                    (hdr.flags & FLAG_FEC_REPAIR) != 0,
                    now,
                );
            }
            return;
        }
        // Decode frames before mutating replay_win / peer_addr so pure rejected
        // FEC frames on a Retransmit connection cannot poison replay_win or migrate peer_addr.
        let Ok(frames) = decode_frames_bytes(&plain) else {
            return;
        };
        if early
            && !frames
                .iter()
                .all(|f| matches!(f, Frame::Stream { .. } | Frame::Datagram { .. }))
        {
            return;
        }
        if self.mode.is_retransmit() && !frames.is_empty() && frames.iter().all(|f| f.is_fec_only())
        {
            self.fec_frames_rejected += frames.len() as u64;
            return;
        }

        if self.paths.is_enabled() {
            let Some((path_id, challenge_action)) = self.paths.on_authenticated_rx(
                local_id,
                src,
                pkt.len(),
                || {
                    let mut token = [0u8; 8];
                    rand::thread_rng().fill_bytes(&mut token);
                    token
                },
                now,
            ) else {
                return;
            };
            self.rx_path_id = path_id;
            if let Some(action) = challenge_action {
                self.send_path_action(action).await;
            }
        } else {
            self.rx_path_id = 0;
        }

        let is_fec_repair = (hdr.flags & FLAG_FEC_REPAIR) != 0;
        let sn = frames.iter().find_map(|f| match f {
            Frame::FecSource { sn } => Some(*sn),
            _ => None,
        });
        let fec_recovered = if let ModeController::Fec { fec_dec, .. } = &mut self.ctrl
            && let Some(sn) = sn
        {
            fec_dec.on_source(sn, full_pn, &plain)
        } else {
            Vec::new()
        };

        self.replay_win.mark_received(full_pn);
        if full_pn > self.largest_rx_pn {
            self.largest_rx_pn = full_pn;
        }
        self.last_activity = now;
        if !early {
            // The client has completed the handshake.
            self.early_rx = None;
        }
        if !self.paths.is_enabled() && src != self.peer_addr {
            self.update_peer_addr(src);
        }
        let rx_spin = (hdr.flags & FLAG_SPIN) != 0;
        self.peer_spin = rx_spin;
        self.spin_bit = !rx_spin;

        let ack_eliciting = (hdr.flags & FLAG_ACK_ELICITING) != 0;
        self.ack_rx
            .on_physical_recv(full_pn, ack_eliciting, is_fec_repair, now);
        self.packets_recv += 1;
        if ack_eliciting {
            let was_quiet = self
                .last_rx_ack_eliciting_at
                .is_none_or(|t| now.saturating_duration_since(t) >= Duration::from_millis(80));
            self.last_rx_ack_eliciting_at = Some(now);
            if self.packets_recv <= 160 || was_quiet {
                self.ack_echo_left = 2;
            }
        }

        if !fec_recovered.is_empty() {
            self.process_fec_recovered(fec_recovered, now);
        }

        for frame in frames {
            self.handle_frame(frame, now);
        }
        if let Some(live) = &mut self.liveness {
            live.heard(now, self.arq.awaits_ack());
        }
        if self.packets_recv >= 20
            && let ModeController::Fec { optimizer, .. } = &mut self.ctrl
        {
            let rx_loss_hint = self.fec_recovered as f64 / self.packets_recv as f64;
            if rx_loss_hint >= 0.015 {
                optimizer.hint_asymmetric_rx_loss(rx_loss_hint);
            }
        }
    }

    fn process_fec_recovered(&mut self, recovered: Vec<crate::fec::RecoveredPacket>, now: Instant) {
        for rec in recovered {
            let pn = rec.full_pn(self.largest_rx_pn);
            if pn == 0
                || (self.largest_rx_pn > 0 && pn > self.largest_rx_pn.saturating_add(4096))
                || !self.replay_win.is_acceptable(pn)
            {
                continue;
            }
            self.replay_win.mark_received(pn);
            self.ack_rx.on_fec_recovered(pn, now);
            self.fec_recovered += 1;
            if let Ok(rec_frames) = decode_frames(&rec.plaintext) {
                for rf in rec_frames {
                    self.handle_frame(rf, now);
                }
            }
        }
    }

    fn observe_rx(&mut self, bytes: usize, now: Instant) {
        if let Some(rx) = &mut self.rx_sampler
            && rx.record(bytes, now)
            && !rx.tx_started
            && !self.arq.rtt.has_sample()
        {
            // ACK-only packets elicit no RTT feedback. One PING is sufficient.
            self.ctrl_queue.push_back(Frame::Ping);
        }
    }

    pub(super) fn handle_frame(&mut self, frame: Frame, now: Instant) {
        // Strict mode enforcement: Retransmit mode rejects all FEC-only frames!
        if self.mode.is_retransmit() && frame.is_fec_only() {
            self.fec_frames_rejected += 1;
            return;
        }

        match frame {
            Frame::Padding | Frame::Ping => {}
            Frame::Stream {
                stream_id,
                offset,
                fin,
                data,
            } => {
                let added = self.mux.accept_stream_bytes(stream_id, offset, fin, data);
                self.observe_rx(added, now);
            }
            Frame::StreamReset {
                stream_id,
                error_code,
                final_size,
            } => {
                self.mux.on_stream_reset(stream_id, error_code, final_size);
            }
            Frame::StopSending {
                stream_id,
                error_code,
            } => {
                self.mux.on_stop_sending(stream_id, error_code);
            }
            Frame::Datagram { data } => {
                // Bounded: a peer flooding datagrams the application never reads loses the
                // excess instead of growing this queue without limit.
                let bytes = data.len();
                if self.datagram_tx.try_send(data).is_ok() {
                    self.observe_rx(bytes, now);
                }
            }
            Frame::WindowUpdate {
                stream_id,
                max_offset,
            } => {
                self.mux.on_window_update(stream_id, max_offset);
            }
            Frame::PathChallenge { data } => {
                if self.paths.is_enabled() {
                    if let Some(route) = self.paths.route_for_id(self.rx_path_id) {
                        self.paths.pending_ctrl.push_back((
                            route.path_id,
                            route.peer_addr,
                            route.carrier,
                            Frame::PathResponse { data },
                        ));
                    }
                } else {
                    self.ctrl_queue.push_back(Frame::PathResponse { data });
                }
            }
            Frame::PathResponse { data } => {
                if self.paths.is_enabled() {
                    let actions = self.paths.on_path_response(
                        self.rx_path_id,
                        data,
                        self.arq.rtt.srtt_us,
                        now,
                    );
                    for action in actions {
                        match action {
                            super::paths::PathAction::SendAbandon {
                                path_id,
                                peer_addr,
                                carrier,
                            } => {
                                self.paths.pending_ctrl.push_back((
                                    path_id,
                                    peer_addr,
                                    carrier,
                                    Frame::PathAbandon,
                                ));
                            }
                            super::paths::PathAction::SendChallenge {
                                path_id,
                                peer_addr,
                                carrier,
                                data,
                            } => {
                                self.paths.pending_ctrl.push_back((
                                    path_id,
                                    peer_addr,
                                    carrier,
                                    Frame::PathChallenge { data },
                                ));
                            }
                        }
                    }
                }
            }
            Frame::PathAbandon => {
                if self.paths.is_enabled() {
                    self.paths
                        .on_path_abandon(self.rx_path_id, self.arq.rtt.srtt_us, now);
                }
            }
            Frame::Close { .. } => {
                self.close_reason = "closed by the peer";
                self.closed = true;
            }
            Frame::RetxAck {
                largest_acked,
                ack_delay_us,
                recv_ranges,
            } => {
                self.on_ack(largest_acked, ack_delay_us, &recv_ranges, &[], 0, 0, 0, now);
            }
            Frame::FecAck {
                largest_acked,
                ack_delay_us,
                recv_ranges,
                fec_ranges,
                d_avg_us,
                d_p95_us,
                rank_deficit,
            } => {
                self.on_ack(
                    largest_acked,
                    ack_delay_us,
                    &recv_ranges,
                    &fec_ranges,
                    d_avg_us,
                    d_p95_us,
                    rank_deficit,
                    now,
                );
            }
            Frame::FecSource { .. } => {}
            Frame::FecFeedback {
                first_sn,
                len,
                needed,
            } => {
                if let ModeController::Fec {
                    fec_enc, optimizer, ..
                } = &mut self.ctrl
                {
                    let allow_fb = fec_enc.active()
                        || optimizer.datagrams_recently_active(now)
                        || !self.mux.has_sendable_data()
                        || self.arq.in_flight_count() <= 80;
                    if allow_fb {
                        let hold = Duration::from_micros(
                            (self.arq.rtt.srtt_us.saturating_mul(5) / 4).clamp(25_000, 600_000),
                        );
                        let repairs = fec_enc.on_feedback(
                            first_sn,
                            len,
                            needed,
                            optimizer.effective_loss(),
                            hold,
                            now,
                        );
                        if !repairs.is_empty() {
                            self.repair_stagger_at = None;
                            self.pending_repairs.extend(repairs);
                            self.tx_notify.notify_one();
                        }
                    }
                }
            }
            Frame::FecRepair(repair) => {
                let recovered = if let ModeController::Fec { fec_dec, .. } = &mut self.ctrl {
                    fec_dec.on_repair(&repair)
                } else {
                    Vec::new()
                };
                self.process_fec_recovered(recovered, now);
            }
            Frame::DialUpdate { seq, dial } => {
                if let ModeController::Fec {
                    optimizer,
                    peer_dial_seq,
                    ..
                } = &mut self.ctrl
                    && seq > *peer_dial_seq
                {
                    *peer_dial_seq = seq;
                    optimizer.set_dial(dial);
                }
            }
        }
        if self.mux.stream_limit_violated() && !self.closed {
            self.ctrl_queue.push_back(Frame::Close {
                error_code: CONN_ERR_STREAM_LIMIT,
                reason: "max_streams exceeded".into(),
            });
            self.closed = true;
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn on_ack(
        &mut self,
        largest_acked: u64,
        ack_delay_us: u64,
        recv_ranges: &[(u64, u64)],
        fec_ranges: &[(u64, u64)],
        rx_d_avg_us: u32,
        rx_d_p95_us: u32,
        rank_deficit: u16,
        now: Instant,
    ) {
        let outcome =
            self.arq
                .on_ack_received(largest_acked, ack_delay_us, recv_ranges, fec_ranges, now);

        // Check PMTUD probe acknowledgement
        if let Some((probe_pn, probe_mtu)) = self.pmtud_probe_pn
            && largest_acked >= probe_pn
        {
            let probe_acked = recv_ranges
                .iter()
                .any(|&(s, l)| l > 0 && probe_pn >= s && probe_pn < s + l);
            if probe_acked && probe_mtu > self.current_mtu {
                self.current_mtu = probe_mtu;
                self.pmtud_probe_pn = None;
            }
        }

        if outcome.max_acked_wire_bytes > usize::from(self.initial_mtu) {
            self.mtu_blackhole_losses = 0;
        }

        // Queue lost retransmittable frames (Stream/control only; DATAGRAM is never retransmitted)
        let mut lost_bytes = 0u64;
        let mut lost_pkts = 0u64;
        for lost in outcome.lost_packets {
            if !lost.is_pmtud_probe {
                self.note_large_packet_loss(lost.bytes, now);
            }
            if lost.is_pmtud_probe {
                if self.pmtud_probe_pn.is_some_and(|(pn, _)| pn == lost.pn) {
                    self.pmtud_probe_pn = None;
                }
                continue;
            }
            if lost.is_fec_repair {
                continue;
            }
            lost_bytes += lost.bytes as u64;
            lost_pkts += 1;
            self.recover_lost(lost.frames, lost.retx_gen.saturating_add(1));
        }

        let rtt_us = self.arq.rtt.latest_rtt_us;
        let min_rtt_us = self.arq.rtt.min_rtt_us;
        let srtt_us = self.arq.rtt.srtt_us;
        let q_delay_us = self.arq.rtt.queueing_delay_us();
        let frame_budget = self.max_frame_budget().max(512);

        let mut retx_post_action: Option<(bool, bool, bool)> = None;
        match &mut self.ctrl {
            ModeController::Retransmit { cc, .. } => {
                // Before data starts only ARQ needs the control packet RTT.
                if self.rx_sampler.as_ref().is_some_and(|rx| !rx.tx_started) {
                    return;
                }
                let was_confirmed = cc.confirmed_decline();
                cc.on_rate_sample(outcome.rate_sample);
                cc.note_ack_delay(Duration::from_micros(ack_delay_us));
                cc.on_ack(
                    outcome.physical_acked_bytes,
                    0,
                    lost_bytes,
                    srtt_us,
                    min_rtt_us,
                    q_delay_us,
                    now,
                );
                let is_resuming = cc.is_resuming();
                let just_confirmed_decline = !was_confirmed && cc.confirmed_decline();
                let rtt_period = Duration::from_micros(srtt_us.clamp(4_000, 500_000));
                if now.saturating_duration_since(self.retx_rtt_window_start) >= rtt_period {
                    self.retx_rtt_window_start = now;
                    self.retx_rtt_count = self.retx_rtt_count.saturating_add(1);
                }
                let periodic_due = self.retx_rtt_count >= self.last_retx_save_rtt + 16;
                retx_post_action = Some((is_resuming, just_confirmed_decline, periodic_due));
            }
            ModeController::Fec {
                optimizer,
                fec_enc,
                fec_policy,
                fec_max_window,
                fec_fixed_redundancy_bps,
                last_redundancy_bps,
                rtt_window_active,
                rtt_window_start,
                interval_goodput_bytes,
                interval_delivery_bytes,
                interval_max_sampler_bps,
                interval_has_non_app_limited,
                interval_phys_recv,
                interval_phys_lost,
                interval_burst_sum,
                interval_burst_cnt,
                interval_rank_deficit,
                tx_src_pkts,
                tx_src_bytes,
                ..
            } => {
                let stale_idle_dur =
                    Duration::from_micros(srtt_us.clamp(4_000, 500_000).saturating_mul(2));
                if !*rtt_window_active
                    || (*interval_goodput_bytes < 6 * 1024
                        && now.saturating_duration_since(*rtt_window_start) > stale_idle_dur)
                {
                    *rtt_window_active = true;
                    *rtt_window_start = now;
                    *interval_goodput_bytes = 0;
                    *interval_delivery_bytes = 0;
                    *interval_max_sampler_bps = 0;
                    *interval_has_non_app_limited = false;
                    *interval_phys_recv = 0;
                    *interval_phys_lost = 0;
                    *interval_burst_sum = 0.0;
                    *interval_burst_cnt = 0;
                    *interval_rank_deficit = 0;
                }
                if self.arq.rtt.has_sample() {
                    optimizer.observe_min_rtt(min_rtt_us as f64);
                }

                if outcome.rate_sample.delivery_rate_bps > 0 {
                    if outcome.rate_sample.delivery_rate_bps > *interval_max_sampler_bps {
                        *interval_max_sampler_bps = outcome.rate_sample.delivery_rate_bps;
                    }
                    if !outcome.rate_sample.is_app_limited {
                        *interval_has_non_app_limited = true;
                    }
                }

                let plan_changed = if optimizer.is_legacy() {
                    optimizer.on_traffic_sample(
                        now,
                        outcome.physical_acked_packets + outcome.fec_recovered_packets + lost_pkts,
                        outcome.physical_acked_bytes + outcome.fec_recovered_bytes,
                        outcome.rate_sample.delivery_rate_bps > 0
                            && !outcome.rate_sample.is_app_limited,
                    )
                } else {
                    let sp = std::mem::take(tx_src_pkts);
                    let sb = std::mem::take(tx_src_bytes);
                    optimizer.on_traffic_sample(
                        now,
                        sp,
                        sb,
                        outcome.rate_sample.delivery_rate_bps > 0
                            && !outcome.rate_sample.is_app_limited,
                    )
                };

                let acked_useful = outcome.physical_acked_bytes + outcome.fec_recovered_bytes;
                optimizer.ack_delay = Duration::from_micros(ack_delay_us);
                optimizer.on_startup_ack(
                    outcome.physical_acked_bytes,
                    lost_pkts > 0 || outcome.fec_recovered_packets > 0,
                    rtt_us,
                    now,
                );
                optimizer.on_ack_progress(acked_useful);

                *interval_goodput_bytes += acked_useful;
                *interval_delivery_bytes += outcome.physical_acked_wire_bytes;
                *interval_phys_recv += outcome.physical_acked_packets;
                if outcome.spurious_losses > 0 {
                    optimizer.on_spurious_losses(outcome.spurious_losses);
                }
                let raw_phys_lost = outcome.fec_recovered_packets + lost_pkts;
                let ack_phys_lost = raw_phys_lost.saturating_sub(outcome.spurious_losses);
                if outcome.spurious_losses > raw_phys_lost {
                    let extra_spurious = outcome.spurious_losses - raw_phys_lost;
                    *interval_phys_lost = interval_phys_lost.saturating_sub(extra_spurious);
                } else {
                    *interval_phys_lost += ack_phys_lost;
                }
                if ack_phys_lost > 0 {
                    *interval_burst_sum += outcome.burst_len_sample;
                    *interval_burst_cnt += 1;
                }
                *interval_rank_deficit = (*interval_rank_deficit).max(rank_deficit);

                let rtt_period =
                    Duration::from_micros(srtt_us.clamp(4_000, OBS_WINDOW_MAX_US as u64));
                let elapsed = now.saturating_duration_since(*rtt_window_start);
                let min_sample_bytes = 12 * 1024u64;
                let window_ready = elapsed >= rtt_period
                    && (*interval_delivery_bytes >= min_sample_bytes
                        || elapsed >= rtt_period.saturating_mul(2));

                let mut apply_decision = None;
                if window_ready {
                    let dt = elapsed.as_secs_f64().max(0.001);
                    let goodput_bps = *interval_goodput_bytes as f64 / dt;
                    let window_delivery_bps = *interval_delivery_bytes as f64 / dt;
                    let delivery_bps =
                        if !*interval_has_non_app_limited && *interval_max_sampler_bps > 0 {
                            (*interval_max_sampler_bps as f64).max(window_delivery_bps)
                        } else {
                            window_delivery_bps
                        };
                    let burst_len = if *interval_burst_cnt > 0 {
                        *interval_burst_sum / *interval_burst_cnt as f64
                    } else {
                        1.0
                    };
                    let (sender_avg, sender_p95) = self.arq.rtt.window_avg_p95_us();
                    let d_avg = if rx_d_avg_us > 100 {
                        f64::from(rx_d_avg_us)
                    } else {
                        f64::from(sender_avg)
                    };
                    let d_p95 = if rx_d_p95_us > 100 {
                        f64::from(rx_d_p95_us)
                    } else {
                        f64::from(sender_p95)
                    };

                    optimizer.set_interval_app_limited(!*interval_has_non_app_limited);
                    let decision = optimizer.on_observation(UtilityObservation {
                        rtt_us: rtt_us as f64,
                        d_avg_us: d_avg,
                        d_p95_us: d_p95,
                        goodput_bps,
                        delivery_rate_bps: delivery_bps,
                        phys_lost: *interval_phys_lost,
                        phys_received: *interval_phys_recv,
                        burst_len,
                        rank_deficit: *interval_rank_deficit,
                    });

                    *rtt_window_start = now;
                    *interval_goodput_bytes = 0;
                    *interval_delivery_bytes = 0;
                    *interval_max_sampler_bps = 0;
                    *interval_has_non_app_limited = false;
                    *interval_phys_recv = 0;
                    *interval_phys_lost = 0;
                    *interval_burst_sum = 0.0;
                    *interval_burst_cnt = 0;
                    *interval_rank_deficit = 0;
                    apply_decision = Some(decision);

                    // Periodically snapshot steady-state path profile (every 16 RTTs) using delta
                    // tracking so repeated saves never double-count `samples_rtts`.
                    let opt_rtts = optimizer.rtt_count();
                    if !self.peer_ip_migrated
                        && opt_rtts >= self.last_cache_save_rtt + 16
                        && let Some(ref cache) = self.path_cache
                    {
                        cache.save_fec_with_delta(
                            self.peer_addr.ip(),
                            optimizer,
                            &mut self.last_saved_samples_rtts,
                        );
                        self.last_cache_save_rtt = opt_rtts;
                    }
                } else if (ack_phys_lost > 0 || rank_deficit > 0)
                    && outcome.spurious_losses == 0
                    && (self.arq.reo_extra_grace().is_zero() || rank_deficit > 0)
                    && (!optimizer.is_high_jitter() || ack_phys_lost >= 3 || rank_deficit > 0)
                {
                    let expected_pkts =
                        (optimizer.decision().cwnd_bytes / frame_budget).max(16) as u64;
                    let total_so_far =
                        (*interval_phys_recv + *interval_phys_lost).max(expected_pkts / 2);
                    let instant_loss = *interval_phys_lost as f64 / total_so_far.max(1) as f64;
                    let burst_len = if *interval_burst_cnt > 0 {
                        *interval_burst_sum / *interval_burst_cnt as f64
                    } else {
                        outcome.burst_len_sample.max(1.0)
                    };
                    apply_decision =
                        Some(optimizer.on_loss_onset(instant_loss, burst_len, rank_deficit));
                }

                if apply_decision.is_none() && plan_changed {
                    apply_decision = Some(optimizer.decision());
                }
                if apply_decision.is_some() {
                    // Cover up to ~1.25 RTT so overlapping repairs span real bursts before ARQ.
                    fec_enc.set_span(Duration::from_micros(
                        (srtt_us.saturating_mul(5) / 4).clamp(40_000, 250_000),
                    ));
                    let win_len = fec_enc.window_len();
                    let covered = if win_len > 0 && win_len <= 40 {
                        (win_len * 2 / 5).clamp(8, 24)
                    } else {
                        win_len.clamp(8, usize::from(*fec_max_window).max(8))
                    };
                    optimizer.set_window_k(covered as u8);

                    let target_bps = match *fec_policy {
                        FecPolicy::Off => 0,
                        FecPolicy::Fixed => *fec_fixed_redundancy_bps,
                        FecPolicy::Auto => (optimizer.repair_share() * 10_000.0)
                            .round()
                            .clamp(0.0, 6500.0) as u16,
                    };
                    if target_bps.abs_diff(*last_redundancy_bps) >= 50
                        || (target_bps == 0 && *last_redundancy_bps != 0)
                        || (target_bps > 0 && *last_redundancy_bps == 0)
                    {
                        *last_redundancy_bps = target_bps;
                        fec_enc.set_redundancy(target_bps);
                    }
                    let (sender_avg, sender_p95) = self.arq.rtt.window_avg_p95_us();
                    let jitter_spread_us = u64::from(sender_p95.saturating_sub(sender_avg));
                    let jitter_grace = if (*last_redundancy_bps > 0
                        || !self.arq.reo_extra_grace().is_zero())
                        && optimizer.is_high_jitter()
                        && jitter_spread_us > 5_000
                    {
                        Duration::from_micros(((jitter_spread_us * 12) / 10).min(45_000))
                    } else {
                        Duration::ZERO
                    };
                    let base_fec_grace = if *last_redundancy_bps > 500 {
                        Duration::from_micros((srtt_us / 2).clamp(8_000, 25_000))
                    } else if *last_redundancy_bps > 0 {
                        Duration::from_micros((srtt_us / 5).clamp(4_000, 12_000))
                    } else {
                        Duration::ZERO
                    };
                    let grace = base_fec_grace
                        .max(jitter_grace)
                        .max(self.arq.reo_extra_grace());
                    self.arq.set_fec_grace(grace);
                }
            }
        }

        if let Some((is_resuming, just_confirmed_decline, periodic_due)) = retx_post_action {
            if self.retx_peak.is_some() && !is_resuming {
                // Resume finished (confirmed or reverted): save any learned profile and
                // IMMEDIATELY release `retx_peak` Arc lease so concurrent pool connections
                // can Warm-Start, while keeping `retx_peak_weak` alive for PeakProbe decline.
                if !self.peer_ip_migrated {
                    self.save_path_profile(self.peer_addr.ip());
                }
                self.retx_peak = None;
            } else if !self.peer_ip_migrated
                && !is_resuming
                && (just_confirmed_decline || periodic_due)
            {
                if periodic_due {
                    self.last_retx_save_rtt = self.retx_rtt_count;
                }
                self.save_path_profile(self.peer_addr.ip());
            }
        }
    }
}
