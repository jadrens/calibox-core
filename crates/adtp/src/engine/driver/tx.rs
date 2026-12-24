use std::sync::Arc;
use std::time::Duration;

use crate::clock::Instant;

use crate::arq::SentPacket;
use crate::config::FecPolicy;
use crate::wire::{
    FLAG_ACK_ELICITING, FLAG_FEC_REPAIR, FLAG_SPIN, Frame, seal_short_packet_into,
};

use super::super::controller::ModeController;
use super::super::types::split_stream_frame;
use super::ConnDriver;

impl ConnDriver {
    /// Transmit any queued control frames (e.g. `Frame::Close`) immediately without
    /// touching stream data or EDT pacer state, ensuring graceful peer shutdown on close.
    pub(super) async fn flush_ctrl_only(&mut self) {
        if self.ctrl_queue.is_empty() {
            return;
        }
        let budget = self.max_frame_budget();
        while !self.ctrl_queue.is_empty() {
            self.tx_plain_buf.clear();
            let mut ack_eliciting = false;
            let mut frames: Vec<Frame> = Vec::new();
            while let Some(f) = self.ctrl_queue.front() {
                self.tx_tmp_buf.clear();
                f.encode(&mut self.tx_tmp_buf);
                if self.tx_plain_buf.len() + self.tx_tmp_buf.len() > budget
                    && !self.tx_plain_buf.is_empty()
                {
                    break;
                }
                let f = self.ctrl_queue.pop_front().unwrap();
                ack_eliciting |= f.is_ack_eliciting();
                self.tx_plain_buf.extend_from_slice(&self.tx_tmp_buf);
                frames.push(f);
            }
            if self.tx_plain_buf.is_empty() {
                break;
            }
            let pn = self.arq.alloc_pn();
            let mut flags = if self.spin_bit { FLAG_SPIN } else { 0 };
            if ack_eliciting {
                flags |= FLAG_ACK_ELICITING;
            }
            let sent = match seal_short_packet_into(
                &self.tx_keys,
                self.cid,
                pn,
                flags,
                &self.tx_plain_buf,
                &mut self.tx_wire_buf,
            ) {
                Ok(_) => self
                    .carrier
                    .send_inner(self.peer_addr, &self.tx_wire_buf)
                    .await
                    .map_err(|e| e.to_string()),
                Err(e) => Err(e.to_string()),
            };
            if let Err(e) = sent {
                tracing::debug!(cid = self.cid, error = %e, "adtp control flush failed");
                // Keep the frames queued instead of silently dropping them.
                for f in frames.into_iter().rev() {
                    self.ctrl_queue.push_front(f);
                }
                break;
            }
            self.packets_sent += 1;
        }
    }

    pub(super) fn record_sent(
        &mut self,
        mut packet: SentPacket,
        has_data_frame: bool,
        has_new_data: bool,
        pacing_bps: u64,
    ) {
        let wire_len = packet.bytes;
        let ack_eliciting = packet.ack_eliciting;
        let sent_at = Instant::now();
        self.last_send = sent_at;

        // Charge data/retransmit L2 wire bytes (UDP payload + 42B Eth/IP/UDP headers)
        // to the non-blocking EDT pacer so pacing matches actual wire-rate policers.
        if has_data_frame && pacing_bps < 500_000_000 {
            self.pacer.charge(wire_len as u64 + 42, pacing_bps, sent_at);
        }

        match &mut self.ctrl {
            ModeController::Retransmit { cc, .. } => {
                // Resent window updates do not start the data. They come while still receiving,
                // before the rate is known.
                let started = self.rx_sampler.as_ref().is_none_or(|rx| rx.tx_started);
                if has_new_data || (has_data_frame && started) {
                    if let Some(rx) = &mut self.rx_sampler
                        && !rx.tx_started
                    {
                        rx.tx_started = true;
                        if self.retx_peak.is_none()
                            && self.retx_peak_weak.is_none()
                            && let Some(hint) = rx.hint(&self.arq.rtt)
                            && let Some(generation) = self.retx_generation
                            && generation == calibox_transport::net::network_generation()
                            && let Some(cache) = &self.path_cache
                        {
                            let ip = self.peer_addr.ip();
                            cache.put_retx(ip, generation, hint, None);
                            if let Some(path) = cache.borrow_retx(ip, generation)
                                && cc.resume(*path)
                            {
                                self.retx_peak_weak = Some(Arc::downgrade(&path));
                                self.retx_resumed_rate = path.rate;
                                self.retx_resumed_reverse = path.reverse;
                                self.retx_peak = Some(path);
                            }
                        }
                    }
                    cc.on_packet_sent(wire_len as u64, sent_at);
                }
            }
            ModeController::Fec {
                rtt_window_active,
                rtt_window_start,
                optimizer,
                tx_src_pkts,
                tx_src_bytes,
                selective_fec_budget_bytes,
                ..
            } => {
                if has_data_frame {
                    optimizer.on_resume_sent(wire_len as u64);
                }
                if !*rtt_window_active && ack_eliciting {
                    *rtt_window_active = true;
                    *rtt_window_start = sent_at;
                }
                if has_new_data {
                    *tx_src_pkts = tx_src_pkts.saturating_add(1);
                    *tx_src_bytes = tx_src_bytes.saturating_add(wire_len as u64);
                    *selective_fec_budget_bytes = (*selective_fec_budget_bytes
                        + (wire_len as i64 * 3) / 100)
                        .min(6_000);
                }
            }
        }

        packet.sent_at = sent_at;
        self.arq.on_packet_sent(packet);

        if has_data_frame
            && let ModeController::Retransmit { cc, .. } = &mut self.ctrl
            && self.arq.bytes_in_flight >= cc.cwnd_bytes()
        {
            cc.note_cwnd_limited(sent_at);
        }
    }

    async fn send_stream_batch(
        &mut self,
        first: SentPacket,
        cwnd: u64,
        limit: usize,
        pacing_bps: u64,
    ) -> (usize, bool) {
        let segment = first.bytes;
        let budget = self.max_frame_budget();
        self.batch_wire.clear();
        self.batch_wire.extend_from_slice(&self.tx_wire_buf);
        self.batch.push(first);
        while self.batch.len() < limit.min(16)
            && self.arq.bytes_in_flight + (self.batch_wire.len() as u64) < cwnd
            && self.batch_wire.len() + usize::from(self.current_mtu) <= 65507
        {
            let Some(frame) = self.mux.pop_next_stream_frame(budget - 16) else {
                break;
            };
            let pn = self.arq.alloc_pn();
            self.tx_plain_buf.clear();
            frame.encode(&mut self.tx_plain_buf);
            let flags = FLAG_ACK_ELICITING | if self.spin_bit { FLAG_SPIN } else { 0 };
            if let Err(e) = seal_short_packet_into(
                &self.tx_keys,
                self.cid,
                pn,
                flags,
                &self.tx_plain_buf,
                &mut self.tx_wire_buf,
            ) {
                tracing::debug!(cid = self.cid, error = %e, "adtp batch seal failed");
                self.requeue_unsent(vec![frame]);
                break;
            }
            let bytes = self.tx_wire_buf.len();
            self.batch_wire.extend_from_slice(&self.tx_wire_buf);
            self.batch.push(SentPacket {
                pn,
                sent_at: self.batch[0].sent_at,
                bytes,
                ack_eliciting: true,
                is_pmtud_probe: false,
                is_fec_repair: false,
                frames: vec![frame],
            });
            if bytes != segment {
                break;
            }
        }
        let mut packets = std::mem::take(&mut self.batch);
        let count = packets.len();
        let mut segmented = false;
        if count > 1 && packets[count - 1].bytes <= segment {
            match self
                .carrier
                .try_send_segments(self.peer_addr, &self.batch_wire, segment as u16)
            {
                Ok(()) => segmented = true,
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {}
                Err(_) => self.batch_enabled = false,
            }
        }
        let mut sent = 0;
        let mut offset = 0;
        {
            let mut remaining = packets.drain(..);
            while let Some(packet) = remaining.next() {
                let end = offset + packet.bytes;
                if !segmented
                    && let Err(e) = self
                        .carrier
                        .send_inner(self.peer_addr, &self.batch_wire[offset..end])
                        .await
                {
                    self.on_send_error(&e, Instant::now());
                    for unsent in remaining.rev() {
                        self.requeue_unsent(unsent.frames);
                    }
                    self.requeue_unsent(packet.frames);
                    break;
                }
                self.record_sent(packet, true, true, pacing_bps);
                offset = end;
                sent += 1;
            }
        }
        self.batch = packets;
        (sent, sent != count)
    }

    pub(super) async fn flush_tx(&mut self) {
        let now = Instant::now();

        // Collect flow-control WINDOW_UPDATE and immediate ACK frames BEFORE pacing FEC repairs
        // so outgoing ACKs / WINDOW_UPDATEs / control frames are never head-of-line starved by
        // `pending_repairs` waiting on the EDT pacer.
        for wu in self.mux.take_window_updates() {
            self.ctrl_queue.push_back(wu);
        }
        // During the initial flight, delayed ACKs would bias the
        // sender's ACK-spacing sample. Still coalesce each receive batch.
        let early_ack = self.packets_recv <= 16 && self.ack_rx.has_pending_ack();
        if (early_ack || self.ack_rx.should_send_ack_now())
            && let Some(ack) = self.build_ack_frame(now)
        {
            self.ctrl_queue.push_front(ack);
            // In front of the ACK, so the sender counts stripes with both.
            if let Some(report) = self.coded.as_mut().and_then(|c| c.rx.take_report()) {
                self.ctrl_queue.push_front(report);
            }
        }

        let mut repair_pacer_deadline = None;
        // Pace queued FEC repair packets strictly through EDT pacer (never burst repairs
        // back-to-back into shallow token-bucket policers).
        while !self.pending_repairs.is_empty() {
            let pacing_bps = self.pacer.rate(self.ctrl.pacing_rate_bps());
            let pacer_now = Instant::now();
            if pacing_bps < 500_000_000 {
                let wait = self.pacer.peek_wait(pacer_now);
                if wait > Duration::from_micros(500) {
                    repair_pacer_deadline = Some(pacer_now + wait.min(Duration::from_millis(25)));
                    break;
                }
            }
            if let Some(rep) = self.pending_repairs.pop_front() {
                self.send_fec_repair(rep).await;
            }
        }

        let budget = self.max_frame_budget();
        let mut burst_sent = 0usize;
        self.pacer_deadline = repair_pacer_deadline;

        while burst_sent < 64 {
            let mut frames = Vec::new();
            self.tx_plain_buf.clear();
            let mut ack_eliciting = false;
            let mut has_data_frame = false;
            let mut has_new_data = false;

            // 1) Control frames (always allowed immediately regardless of cwnd or pacer)
            while let Some(f) = self.ctrl_queue.front() {
                self.tx_tmp_buf.clear();
                f.encode(&mut self.tx_tmp_buf);
                if self.tx_plain_buf.len() + self.tx_tmp_buf.len() > budget && !frames.is_empty() {
                    break;
                }
                let f = self.ctrl_queue.pop_front().unwrap();
                ack_eliciting |= f.is_ack_eliciting();
                self.tx_plain_buf.extend_from_slice(&self.tx_tmp_buf);
                frames.push(f);
            }

            // Non-blocking EDT pacer gate for data/retransmit packets
            let pacing_bps = self.pacer.rate(self.ctrl.pacing_rate_bps());
            let pacer_now = Instant::now();
            let pacer_wait = if pacing_bps < 500_000_000 {
                self.pacer.peek_wait(pacer_now)
            } else {
                Duration::ZERO
            };
            let pacer_ready =
                repair_pacer_deadline.is_none() && pacer_wait <= Duration::from_micros(500);

            // 2) Retransmit frames: allow recovery/PTO probes even when cwnd contracts
            // below bytes_in_flight (e.g. dial=-100 backoff) so ARQ never deadlocks.
            let cwnd = self.ctrl.cwnd_bytes().max((budget * 4) as u64);
            let can_send_data = self.arq.bytes_in_flight < cwnd;
            let allow_retx = can_send_data || burst_sent < 4;

            if pacer_ready {
                if allow_retx {
                    while let Some(f) = self.retransmit_queue.front() {
                        self.tx_tmp_buf.clear();
                        f.encode(&mut self.tx_tmp_buf);
                        if self.tx_plain_buf.len() + self.tx_tmp_buf.len() > budget
                            && !frames.is_empty()
                        {
                            break;
                        }
                        if self.tx_tmp_buf.len() > budget
                            && let Frame::Stream { data, .. } = f
                        {
                            let overhead = self.tx_tmp_buf.len() - data.len();
                            let max_data = budget.saturating_sub(overhead + 8);
                            if max_data > 0 && max_data < data.len() {
                                let whole = self.retransmit_queue.pop_front().unwrap();
                                let (head, tail) = split_stream_frame(whole, max_data);
                                if let Some(tail) = tail {
                                    self.retransmit_queue.push_front(tail);
                                }
                                self.retransmit_queue.push_front(head);
                                continue;
                            }
                        }
                        let f = self.retransmit_queue.pop_front().unwrap();
                        ack_eliciting |= f.is_ack_eliciting();
                        has_data_frame = true;
                        self.tx_plain_buf.extend_from_slice(&self.tx_tmp_buf);
                        frames.push(f);
                    }
                }

                // Repair symbols fill a packet of their own, before any new data.
                let repair_due = self.coded_repair_due();
                if repair_due
                    && allow_retx
                    && frames.is_empty()
                    && let Some(f) = self.coded.as_mut().and_then(|c| c.tx.next_repair())
                {
                    ack_eliciting = true;
                    has_data_frame = true;
                    f.encode(&mut self.tx_plain_buf);
                    frames.push(f.without_payload());
                }

                // 3) New Stream / Datagram frames strictly subject to cwnd
                if can_send_data && !repair_due {
                    while let Some(dg) = self.datagram_queue.front() {
                        let need = 1 + 4 + dg.len();
                        if self.tx_plain_buf.len() + need > budget && !frames.is_empty() {
                            break;
                        }
                        let dg = self.datagram_queue.pop_front().unwrap();
                        ack_eliciting = true;
                        has_data_frame = true;
                        has_new_data = true;
                        let df = Frame::Datagram { data: dg };
                        df.encode(&mut self.tx_plain_buf);
                        frames.push(df);
                    }

                    let coded_budget = self.coded_frame_budget();
                    if let Some(c) = &mut self.coded {
                        if self.tx_plain_buf.len() + 128 < coded_budget
                            && c.tx.has_room()
                            && let Some(sf) = self
                                .mux
                                .pop_next_stream_frame(coded_budget - self.tx_plain_buf.len() - 24)
                        {
                            ack_eliciting = true;
                            has_data_frame = true;
                            has_new_data = true;
                            self.tx_tmp_buf.clear();
                            sf.encode(&mut self.tx_tmp_buf);
                            let f = c.tx.push_source(&self.tx_tmp_buf, c.loss.rate());
                            f.encode(&mut self.tx_plain_buf);
                            frames.push(f.without_payload());
                        }
                    } else if self.tx_plain_buf.len() + 24 < budget
                        && let Some(sf) = self
                            .mux
                            .pop_next_stream_frame(budget - self.tx_plain_buf.len() - 16)
                    {
                        ack_eliciting = true;
                        has_data_frame = true;
                        has_new_data = true;
                        sf.encode(&mut self.tx_plain_buf);
                        frames.push(sf);
                        if self.tx_plain_buf.len() * 2 < budget
                            && let ModeController::Fec { optimizer, .. } = &mut self.ctrl
                        {
                            optimizer.on_short_data_packet();
                        }
                    }
                }
            } else if (allow_retx
                && (!self.retransmit_queue.is_empty() || self.coded_repair_due()))
                || (can_send_data
                    && (!self.datagram_queue.is_empty() || self.mux.has_sendable_data()))
            {
                self.pacer_deadline = Some(pacer_now + pacer_wait.min(Duration::from_millis(25)));
            }

            if frames.is_empty() {
                break;
            }

            let pn = self.arq.alloc_pn();
            let mut flags = if self.spin_bit { FLAG_SPIN } else { 0 };
            if ack_eliciting {
                flags |= FLAG_ACK_ELICITING;
            }
            if let Err(e) = seal_short_packet_into(
                &self.tx_keys,
                self.cid,
                pn,
                flags,
                &self.tx_plain_buf,
                &mut self.tx_wire_buf,
            ) {
                tracing::debug!(cid = self.cid, error = %e, "adtp packet seal failed");
                self.requeue_unsent(frames);
                break;
            }
            let wire_len = self.tx_wire_buf.len();

            let packet = SentPacket {
                pn,
                sent_at: pacer_now,
                bytes: wire_len,
                ack_eliciting,
                is_pmtud_probe: false,
                is_fec_repair: false,
                frames,
            };
            if self.batch_enabled
                && pacing_bps >= 500_000_000
                && burst_sent < 63
                && matches!(packet.frames.as_slice(), [Frame::Stream { .. }])
                && self.retransmit_queue.is_empty()
                && self.ctrl_queue.is_empty()
                && self.datagram_queue.is_empty()
                && !matches!(&self.ctrl, ModeController::Fec { fec_enc, .. } if fec_enc.active())
                && self.mux.has_sendable_data()
            {
                let (sent, failed) = self
                    .send_stream_batch(packet, cwnd, 64 - burst_sent, pacing_bps)
                    .await;
                burst_sent += sent;
                if failed {
                    break;
                }
                continue;
            }
            if let Err(e) = self
                .carrier
                .send_inner(self.peer_addr, &self.tx_wire_buf)
                .await
            {
                self.on_send_error(&e, Instant::now());
                self.requeue_unsent(packet.frames);
                break;
            }
            if let Some(c) = &mut self.coded {
                c.spare.on_sent(packet.bytes, pacing_bps, pacer_now);
                for f in &packet.frames {
                    if let Frame::Coded { stripe, .. } | Frame::CodedRepair { stripe, .. } = f {
                        c.tx.on_sent(*stripe);
                    }
                }
            }
            self.record_sent(packet, has_data_frame, has_new_data, pacing_bps);

            let mut repairs = if let ModeController::Fec { fec_enc, .. } = &mut self.ctrl
                && (ack_eliciting || fec_enc.window_len() > 0)
            {
                fec_enc.on_source_packet(pn, &self.tx_plain_buf)
            } else {
                Vec::new()
            };
            // Selective single-packet FEC for short/interactive new data packets when bulk
            // traffic on the same connection is running ARQ-only.
            if has_new_data
                && self.tx_plain_buf.len() * 2 < budget
                && let ModeController::Fec {
                    fec_enc,
                    fec_policy,
                    last_redundancy_bps,
                    optimizer,
                    selective_fec_budget_bytes,
                    ..
                } = &mut self.ctrl
                && *fec_policy == FecPolicy::Auto
                && *last_redundancy_bps == 0
            {
                let n_sel = optimizer.selective_short_fec_repairs();
                for _ in 0..n_sel {
                    if *selective_fec_budget_bytes >= wire_len as i64
                        && let Some(rep) =
                            fec_enc.emit_single_packet_repair(pn, &self.tx_plain_buf)
                    {
                        *selective_fec_budget_bytes -= wire_len as i64;
                        repairs.push(rep);
                    } else {
                        break;
                    }
                }
            }

            for rep in repairs {
                let r_pacing = self.pacer.rate(self.ctrl.pacing_rate_bps());
                let r_now = Instant::now();
                let r_wait = if r_pacing < 500_000_000 {
                    self.pacer.peek_wait(r_now)
                } else {
                    Duration::ZERO
                };
                if r_wait <= Duration::from_micros(500) {
                    self.send_fec_repair(rep).await;
                } else {
                    self.pending_repairs.push_back(rep);
                    if self.pacer_deadline.is_none() {
                        self.pacer_deadline = Some(r_now + r_wait.min(Duration::from_millis(25)));
                    }
                }
            }

            burst_sent += 1;
        }

        if burst_sent > 0 {
            self.packets_sent += burst_sent as u64;
            let truly_draining = self.pacer_deadline.is_none()
                && self.pending_repairs.is_empty()
                && self.retransmit_queue.is_empty()
                && self.datagram_queue.is_empty()
                && !self.mux.has_sendable_data()
                && !self.coded_repair_due();
            if truly_draining && let Some(c) = &mut self.coded {
                let size = usize::from(self.initial_mtu);
                let ahead = c.tx.on_idle(c.loss.rate(), c.spare.packets(size));
                c.spare.spend(ahead * size);
                if c.tx.has_repair_due() {
                    self.tx_notify.notify_one();
                }
            }
            let tail_repairs = if truly_draining
                && let ModeController::Fec { fec_enc, .. } = &mut self.ctrl
            {
                fec_enc.flush_tail_repairs()
            } else {
                Vec::new()
            };
            for rep in tail_repairs {
                let r_pacing = self.pacer.rate(self.ctrl.pacing_rate_bps());
                let r_now = Instant::now();
                let r_wait = if r_pacing < 500_000_000 {
                    self.pacer.peek_wait(r_now)
                } else {
                    Duration::ZERO
                };
                if r_wait <= Duration::from_micros(500) {
                    self.send_fec_repair(rep).await;
                } else {
                    self.pending_repairs.push_back(rep);
                    if self.pacer_deadline.is_none() {
                        self.pacer_deadline = Some(r_now + r_wait.min(Duration::from_millis(25)));
                    }
                }
            }
            self.sync_stats_throttled(Instant::now());
            let cwnd = self.ctrl.cwnd_bytes().max((budget * 4) as u64);
            let has_more_tx = !self.ctrl_queue.is_empty()
                || !self.retransmit_queue.is_empty()
                || !self.datagram_queue.is_empty()
                || !self.pending_repairs.is_empty()
                || self.coded_repair_due()
                || self.mux.has_sendable_data();
            if burst_sent >= 64 && self.arq.bytes_in_flight < cwnd && has_more_tx {
                self.tx_notify.notify_one();
            }
        }

        let cwnd = self.ctrl.cwnd_bytes().max((budget * 4) as u64);
        if burst_sent == 0
            && self.arq.bytes_in_flight < cwnd / 2
            && self.pending_repairs.is_empty()
            && self.retransmit_queue.is_empty()
            && self.datagram_queue.is_empty()
            && !self.mux.has_sendable_data()
            && !self.coded_repair_due()
            && self.pacer_deadline.is_none()
            && now.saturating_duration_since(self.last_send) >= Duration::from_millis(2)
        {
            self.arq.mark_app_limited();
        }
    }

    async fn send_fec_repair(&mut self, rep: crate::fec::FecRepairOutput) {
        let r_pn = self.arq.alloc_pn();
        self.tx_plain_buf.clear();
        self.tx_plain_buf.push(0x0B);
        self.tx_plain_buf
            .extend_from_slice(&u32::from(rep.fec_epoch).to_be_bytes());
        self.tx_plain_buf.push(rep.codec.as_u8());
        crate::wire::encode_varint(rep.base_pn, &mut self.tx_plain_buf);
        self.tx_plain_buf.push(rep.window_len);
        self.tx_plain_buf
            .push(((rep.repair_meta >> 16) & 0xFF) as u8);
        self.tx_plain_buf
            .extend_from_slice(&((rep.repair_meta & 0xFFFF) as u16).to_be_bytes());
        crate::wire::encode_varint(rep.repair_payload.len() as u64, &mut self.tx_plain_buf);
        self.tx_plain_buf.extend_from_slice(&rep.repair_payload);

        let r_flags = FLAG_FEC_REPAIR | if self.spin_bit { FLAG_SPIN } else { 0 };
        if seal_short_packet_into(
            &self.tx_keys,
            self.cid,
            r_pn,
            r_flags,
            &self.tx_plain_buf,
            &mut self.tx_wire_buf,
        )
        .is_ok()
        {
            let r_len = self.tx_wire_buf.len();
            let pacing_bps = self.pacer.rate(self.ctrl.pacing_rate_bps());
            let now = Instant::now();
            if let Err(e) = self.carrier.send_inner(self.peer_addr, &self.tx_wire_buf).await {
                self.on_send_error(&e, now);
                return;
            }
            if pacing_bps < 500_000_000 {
                self.pacer.charge(r_len as u64 + 42, pacing_bps, now);
            }
            self.packets_sent += 1;
            self.arq.on_packet_sent(SentPacket {
                pn: r_pn,
                sent_at: now,
                bytes: r_len,
                ack_eliciting: false,
                is_pmtud_probe: false,
                is_fec_repair: true,
                frames: Vec::new(),
            });
        }
    }
}
