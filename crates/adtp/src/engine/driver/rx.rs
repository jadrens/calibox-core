use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;

use crate::clock::Instant;
use crate::config::FecPolicy;
use crate::crypto::{decode_pn_u32, path_of_wire_pn, path_pn, seq_of_path_pn, seq_of_wire_pn};
use crate::mux::CONN_ERR_STREAM_LIMIT;
use crate::optimizer::MAX_DATAGRAM_REPAIRS;
use crate::stripe::StripeReport;
use crate::wire::{
    FLAG_ACK_ELICITING, FLAG_FEC_REPAIR, FLAG_SPIN, Frame, PacketHeader, PacketType, decode_frames,
    decode_frames_bytes, open_data_packet_bytes,
};

use super::super::controller::ModeController;
use super::super::fec_window::{FecAckAction, FecAckInput};
use super::super::types::InboundPkt;
use super::ConnDriver;
use super::paths::Link;

impl ConnDriver {
    pub(super) async fn on_raw_packet(&mut self, inbound: InboundPkt) {
        let InboundPkt { local_id, src, pkt } = inbound;
        let now = Instant::now();
        let early = PacketHeader::decode(&pkt).is_ok_and(|h| h.pkt_type == PacketType::EarlyData);
        let (pkt_type, keys) = match &self.early_rx {
            Some(keys) if early => (PacketType::EarlyData, keys),
            _ => (PacketType::Short, &self.rx_keys),
        };
        let expand = |wire_pn: u32| {
            if !self.multi() {
                return decode_pn_u32(self.path.largest_rx_pn, wire_pn);
            }
            let id = path_of_wire_pn(wire_pn);
            let seq = self
                .paths()
                .find(|p| p.id == id)
                .map_or_else(|| seq_of_wire_pn(0, wire_pn), |p| p.seq_of(wire_pn));
            path_pn(id, seq)
        };
        let Ok((hdr, full_pn, plain)) = open_data_packet_bytes(pkt_type, keys, expand, &pkt) else {
            return;
        };
        if hdr.cid != self.cid {
            return;
        }
        let full_pn = if self.multi() {
            let Some(seq) = self.select_rx_path(local_id, src, full_pn, pkt.len(), now) else {
                return;
            };
            seq
        } else {
            full_pn
        };

        self.rx_link.carrier.confirm_authenticated_peer(src);

        if !self.path.replay_win.is_acceptable(full_pn) {
            if self.path.ack_rx.is_fec_only_recovered(full_pn) {
                self.path.ack_rx.on_physical_recv(
                    full_pn,
                    false,
                    (hdr.flags & FLAG_FEC_REPAIR) != 0,
                    now,
                );
            }
            return;
        }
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

        let is_fec_repair = (hdr.flags & FLAG_FEC_REPAIR) != 0;
        let sn = frames.iter().find_map(|f| match f {
            Frame::FecSource { sn } => Some(*sn),
            _ => None,
        });
        let fec_recovered = if let ModeController::Fec { fec_dec, .. } = &mut self.path.ctrl
            && let Some(sn) = sn
        {
            fec_dec.on_source(sn, full_pn, &plain)
        } else {
            Vec::new()
        };

        self.path.replay_win.mark_received(full_pn);
        if full_pn > self.path.largest_rx_pn {
            self.path.largest_rx_pn = full_pn;
        }
        self.last_activity = now;
        if !early {
            self.rx_link.carrier.confirm_data(src, &pkt);
            self.early_rx = None;
        }
        if !self.multi() && src != self.peer_addr {
            self.update_peer_addr(src);
        }
        let rx_spin = (hdr.flags & FLAG_SPIN) != 0;
        self.path.peer_spin = rx_spin;
        self.path.spin_bit = !rx_spin;

        let ack_eliciting = (hdr.flags & FLAG_ACK_ELICITING) != 0;
        self.path
            .ack_rx
            .on_physical_recv(full_pn, ack_eliciting, is_fec_repair, now);
        self.path.packets_recv += 1;
        if ack_eliciting {
            let was_quiet = self
                .path
                .last_rx_ack_eliciting_at
                .is_none_or(|t| now.saturating_duration_since(t) >= Duration::from_millis(80));
            self.path.last_rx_ack_eliciting_at = Some(now);
            if self.path.packets_recv <= 160 || was_quiet {
                self.path.ack_echo_left = 2;
            }
        }

        if !fec_recovered.is_empty() {
            self.process_fec_recovered(fec_recovered, now);
        }

        for frame in frames {
            self.handle_frame(frame, now);
        }
        let owed = self.paths().any(|p| p.usable() && p.arq.awaits_ack());
        if let Some(live) = &mut self.liveness {
            live.heard(now, owed);
        }
        if self.path.packets_recv >= 20
            && let ModeController::Fec { optimizer, .. } = &mut self.path.ctrl
        {
            let rx_loss_hint = self.path.fec_recovered as f64 / self.path.packets_recv as f64;
            if rx_loss_hint >= 0.015 {
                optimizer.hint_asymmetric_rx_loss(rx_loss_hint);
            }
        }
    }

    fn select_rx_path(
        &mut self,
        local_id: u16,
        src: SocketAddr,
        full_pn: u64,
        bytes: usize,
        now: Instant,
    ) -> Option<u64> {
        let id = path_of_wire_pn(full_pn as u32);
        let seq = seq_of_path_pn(full_pn);
        let known = self.select(id);
        if usize::from(id) >= self.max_paths || (!known && self.is_client) {
            return None;
        }
        let link = self.path.link_of(local_id, src).filter(|_| known).cloned();
        self.rx_link = match link {
            Some(link) => link,
            None if self.is_client => return None,
            None => {
                let link = Link {
                    local_id,
                    peer: src,
                    carrier: Arc::clone(&self.carrier),
                    _reader: None,
                };
                if !known || (seq > self.path.largest_rx_pn && self.path.may_probe(now)) {
                    self.probe_link(id, link.clone(), now);
                }
                link
            }
        };
        self.path.note_rx(&self.rx_link, bytes, now);
        Some(seq)
    }

    fn process_fec_recovered(&mut self, recovered: Vec<crate::fec::RecoveredPacket>, now: Instant) {
        for rec in recovered {
            let pn = rec.full_pn(self.path.largest_rx_pn);
            if pn == 0
                || (self.path.largest_rx_pn > 0
                    && pn > self.path.largest_rx_pn.saturating_add(4096))
                || !self.path.replay_win.is_acceptable(pn)
            {
                continue;
            }
            self.path.replay_win.mark_received(pn);
            self.path.ack_rx.on_fec_recovered(pn, now);
            self.path.fec_recovered += 1;
            if let Ok(rec_frames) = decode_frames(&rec.plaintext) {
                for rf in rec_frames {
                    self.handle_frame(rf, now);
                }
            }
        }
    }

    fn observe_rx(&mut self, bytes: usize, now: Instant) {
        if let Some(rx) = &mut self.path.rx_sampler
            && rx.record(bytes, now)
            && !rx.tx_started
            && !self.path.arq.rtt.has_sample()
        {
            self.path.ctrl_queue.push_back(Frame::Ping);
        }
    }

    pub(super) fn handle_frame(&mut self, frame: Frame, now: Instant) {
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
                let answer = Frame::PathResponse { data };
                if self.multi() {
                    let link = self.rx_link.clone();
                    self.path.link_queue.push_back((link, answer));
                } else {
                    self.path.ctrl_queue.push_back(answer);
                }
            }
            Frame::PathResponse { data } => self.on_path_response(data, now),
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
                stripes,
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
                self.on_stripe_report(largest_acked, &stripes);
            }
            Frame::Stripe {
                stripe,
                index,
                length_before,
                data,
            } => {
                if let ModeController::Fec { stripes_rx, .. } = &mut self.path.ctrl {
                    let (new, rebuilt) =
                        stripes_rx.on_packet(stripe, index, length_before, data.clone());
                    if new {
                        self.on_piece(&data, now);
                    }
                    for piece in rebuilt {
                        self.path.fec_recovered += 1;
                        self.on_piece(&piece, now);
                    }
                }
            }
            Frame::StripeRepair(repair) => {
                if let ModeController::Fec { stripes_rx, .. } = &mut self.path.ctrl {
                    for piece in stripes_rx.on_repair(repair) {
                        self.path.fec_recovered += 1;
                        self.on_piece(&piece, now);
                    }
                }
            }
            Frame::StripeSkip { before } => {
                if let ModeController::Fec { stripes_rx, .. } = &mut self.path.ctrl {
                    stripes_rx.skip_to(before);
                }
            }
            Frame::FecSource { .. } => {}
            Frame::FecFeedback {
                first_sn,
                len,
                needed,
            } => {
                if let ModeController::Fec {
                    fec_enc, optimizer, ..
                } = &mut self.path.ctrl
                {
                    let allow_fb = fec_enc.active()
                        || optimizer.datagrams_recently_active(now)
                        || !self.mux.has_sendable_data(self.path.hold)
                        || self.path.arq.in_flight_count() <= 80;
                    if allow_fb {
                        let hold = Duration::from_micros(
                            (self.path.arq.rtt.srtt_us.saturating_mul(5) / 4)
                                .clamp(25_000, 600_000),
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
                            self.path.repair_stagger_at = None;
                            self.path.pending_repairs.extend(repairs);
                            self.tx_notify.notify_one();
                        }
                    }
                }
            }
            Frame::FecRepair(repair) => {
                let recovered = if let ModeController::Fec { fec_dec, .. } = &mut self.path.ctrl {
                    fec_dec.on_repair(&repair)
                } else {
                    Vec::new()
                };
                self.process_fec_recovered(recovered, now);
            }
            Frame::DialUpdate { seq, dial } => {
                if seq > self.peer_dial_seq {
                    self.peer_dial_seq = seq;
                    self.set_dial(dial);
                }
            }
        }
        if self.mux.stream_limit_violated() && !self.closed {
            self.path.ctrl_queue.push_back(Frame::Close {
                error_code: CONN_ERR_STREAM_LIMIT,
                reason: "max_streams exceeded".into(),
            });
            self.closed = true;
        }
    }

    /// Handle the stream frames in a packet of a stripe. Nothing else belongs there.
    fn on_piece(&mut self, piece: &Bytes, now: Instant) {
        for frame in decode_frames_bytes(piece).unwrap_or_default() {
            if matches!(frame, Frame::Stream { .. }) {
                self.handle_frame(frame, now);
            }
        }
    }

    /// Call after `on_ack` for the same acknowledgement.
    fn on_stripe_report(&mut self, largest_acked: u64, report: &StripeReport) {
        let ModeController::Fec { stripes_tx, .. } = &mut self.path.ctrl else {
            return;
        };
        // An acknowledgement that was overtaken knows less than its successor.
        if largest_acked < self.path.last_report {
            return;
        }
        self.path.last_report = largest_acked;
        stripes_tx.on_report(report);
        if let Some(before) = stripes_tx.skip_for(report)
            && !self
                .path
                .ctrl_queue
                .iter()
                .any(|f| matches!(f, Frame::StripeSkip { .. }))
        {
            self.path.ctrl_queue.push_back(Frame::StripeSkip { before });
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
        let mut outcome = self.path.arq.on_ack_received(
            largest_acked,
            ack_delay_us,
            recv_ranges,
            fec_ranges,
            now,
        );
        if let ModeController::Fec { stripes_tx, .. } = &mut self.path.ctrl {
            for &stripe in &outcome.arrived_pieces {
                stripes_tx.on_piece_settled(stripe, true);
            }
            for lost in &outcome.lost_packets {
                if let Some(stripe) = lost.stripe {
                    stripes_tx.on_piece_settled(stripe, false);
                }
            }
        }

        if outcome.physical_acked_packets > 0 {
            self.path.stalled = None;
        }
        if self.multi()
            && let Some(sent_at) = outcome.rtt_sent_at
        {
            let rtt = self.path.arq.rtt.latest_rtt_us.saturating_sub(ack_delay_us);
            self.path.delays.note(sent_at, rtt);
        }

        if let Some((probe_pn, probe_mtu)) = self.path.pmtud_probe_pn
            && largest_acked >= probe_pn
        {
            let probe_acked = recv_ranges
                .iter()
                .any(|&(s, l)| l > 0 && probe_pn >= s && probe_pn < s + l);
            let capped = probe_mtu.min(self.path.max_mtu);
            if probe_acked && capped > self.path.current_mtu {
                self.path.current_mtu = capped;
                self.path.pmtud_probe_pn = None;
            }
        }

        if outcome.max_acked_wire_bytes > usize::from(self.path.initial_mtu) {
            self.path.mtu_blackhole_losses = 0;
        }

        let mut lost_bytes = 0u64;
        let mut lost_pkts = 0u64;
        let lost_packets = std::mem::take(&mut outcome.lost_packets);
        for lost in &lost_packets {
            if !lost.is_pmtud_probe {
                self.note_large_packet_loss(lost.bytes, now);
            }
        }
        let mut rest_lost = Vec::new();
        for lost in lost_packets {
            if lost.is_pmtud_probe {
                if self
                    .path
                    .pmtud_probe_pn
                    .is_some_and(|(pn, _)| pn == lost.pn)
                {
                    self.path.pmtud_probe_pn = None;
                }
                continue;
            }
            if lost.is_fec_repair {
                continue;
            }
            lost_bytes += lost.bytes as u64;
            lost_pkts += 1;
            rest_lost.push((lost.frames, lost.retx_gen.saturating_add(1)));
        }
        for (frames, next_gen) in rest_lost {
            self.recover_lost(frames, next_gen);
        }

        let obs_rtt_us = self.path.arq.rtt.adjusted_rtt_us;
        let min_rtt_us = self.path.arq.rtt.min_rtt_us;
        let srtt_us = self.path.arq.rtt.srtt_us;
        let q_delay_us = self.path.arq.rtt.queueing_delay_us();
        let rtt_has_sample = self.path.arq.rtt.has_sample();
        let (sender_avg_us, sender_p95_us) = self.path.arq.rtt.window_avg_p95_us();
        let reo_extra_grace = self.path.arq.reo_extra_grace();
        let frame_budget = self.max_frame_budget().max(512);
        let has_tx_backlog = self.mux.has_sendable_data(self.path.hold)
            || self.datagrams_waiting()
            || self.retransmits_waiting();
        let has_pending_repairs = !self.path.pending_repairs.is_empty();
        let pacer_waiting = self.path.pacer_deadline.is_some();
        let in_flight_now = self.path.arq.bytes_in_flight;
        let fc_blocked = self.mux.is_flow_control_blocked();
        let capped_pacing_bps = self.path.pacer.rate(self.path.ctrl.pacing_rate_bps());
        let before_data = self.multi()
            && self
                .path
                .data_from
                .is_none_or(|first| largest_acked < first);

        let mut retx_post_action: Option<(bool, bool, bool)> = None;
        match &mut self.path.ctrl {
            ModeController::Retransmit { cc, .. } => {
                if self
                    .path
                    .rx_sampler
                    .as_ref()
                    .is_some_and(|rx| !rx.tx_started)
                    || before_data
                {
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
                if now.saturating_duration_since(self.path.retx_rtt_window_start) >= rtt_period {
                    self.path.retx_rtt_window_start = now;
                    self.path.retx_rtt_count = self.path.retx_rtt_count.saturating_add(1);
                }
                let periodic_due = self.path.retx_rtt_count >= self.path.last_retx_save_rtt + 16;
                retx_post_action = Some((is_resuming, just_confirmed_decline, periodic_due));
            }
            ModeController::Fec {
                optimizer,
                fec_enc,
                stripes_tx,
                window,
                fec_policy,
                fec_max_window,
                fec_fixed_redundancy_bps,
                last_redundancy_bps,
                ..
            } => {
                let action = window.on_ack(
                    optimizer,
                    FecAckInput {
                        outcome: &outcome,
                        recv_ranges,
                        ack_delay_us,
                        lost_bytes,
                        lost_pkts,
                        obs_rtt_us,
                        min_rtt_us,
                        srtt_us,
                        rtt_has_sample,
                        sender_avg_us,
                        sender_p95_us,
                        rx_d_avg_us,
                        rx_d_p95_us,
                        rank_deficit,
                        reo_extra_grace,
                        frame_budget,
                        in_flight_now,
                        has_tx_backlog,
                        has_pending_repairs,
                        pacer_waiting,
                        capped_pacing_bps,
                        fc_blocked,
                        now,
                    },
                );
                match action {
                    FecAckAction::StaleIdle | FecAckAction::None => {}
                    FecAckAction::SyncEncoder { window_closed } => {
                        if window_closed {
                            let opt_rtts = optimizer.rtt_count();
                            if !self.peer_ip_migrated
                                && opt_rtts >= self.path.last_cache_save_rtt + 16
                                && let Some(ref cache) = self.path.path_cache
                            {
                                cache.save_fec_with_delta(
                                    self.peer_addr.ip(),
                                    optimizer,
                                    &mut self.path.last_saved_samples_rtts,
                                );
                                self.path.last_cache_save_rtt = opt_rtts;
                            }
                        }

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
                        // As many packets as a round trip holds, but not so few that the
                        // number of losses in a stripe is mostly chance.
                        let flight = optimizer.decision().cwnd_bytes as usize / frame_budget;
                        stripes_tx.set_size(flight.max(64));

                        let target_bps = match *fec_policy {
                            FecPolicy::Off => 0,
                            FecPolicy::Fixed => *fec_fixed_redundancy_bps,
                            FecPolicy::Auto => (optimizer.repair_share() * 10_000.0)
                                .round()
                                .clamp(0.0, MAX_DATAGRAM_REPAIRS * 10_000.0)
                                as u16,
                        };
                        if target_bps.abs_diff(*last_redundancy_bps) >= 50
                            || (target_bps == 0 && *last_redundancy_bps != 0)
                            || (target_bps > 0 && *last_redundancy_bps == 0)
                        {
                            *last_redundancy_bps = target_bps;
                            fec_enc.set_redundancy(target_bps);
                        }
                        let jitter_spread_us =
                            u64::from(sender_p95_us.saturating_sub(sender_avg_us));
                        let jitter_grace = if (*last_redundancy_bps > 0
                            || !reo_extra_grace.is_zero())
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
                        let grace = base_fec_grace.max(jitter_grace).max(reo_extra_grace);
                        self.path.arq.set_fec_grace(grace);
                    }
                }
            }
        }

        if let Some((is_resuming, just_confirmed_decline, periodic_due)) = retx_post_action {
            if self.path.retx_peak.is_some() && !is_resuming {
                if !self.peer_ip_migrated {
                    self.save_path_profile(self.peer_addr.ip());
                }
                self.path.retx_peak = None;
            } else if !self.peer_ip_migrated
                && !is_resuming
                && (just_confirmed_decline || periodic_due)
            {
                if periodic_due {
                    self.path.last_retx_save_rtt = self.path.retx_rtt_count;
                }
                self.save_path_profile(self.peer_addr.ip());
            }
        }
    }
}
