//! Async packet transmission executor for `ConnDriver`.
//!
//! All scheduling, admission, and packet-sealing decisions live in [`super::tx_plan`];
//! this module executes non-blocking / async carrier sends and handles error rollback.

use crate::arq::SentPacket;
use crate::clock::Instant;
use crate::wire::Frame;

use super::super::controller::ModeController;
use super::paths::{Link, schedule};
use super::tx_plan::{RepairAction, STRIPE_OVERHEAD};
use super::{ConnDriver, send_carrier_packet};

impl ConnDriver {
    pub(super) async fn flush_ctrl_only(&mut self) {
        if self.path.ctrl_queue.is_empty() {
            return;
        }
        let link = self.path.link.clone();
        let budget = self.max_frame_budget();
        while let Some(frames) = self.plan_next_ctrl_packet(budget) {
            if let Err(e) = send_carrier_packet(&link.carrier, link.peer, &self.tx_wire_buf).await {
                tracing::debug!(cid = self.cid, error = %e, "adtp control flush failed");
                for f in frames.into_iter().rev() {
                    self.path.ctrl_queue.push_front(f);
                }
                break;
            }
            self.packets_sent += 1;
        }
    }

    async fn send_stream_batch(
        &mut self,
        first: SentPacket,
        link: &Link,
        cwnd: u64,
        limit: usize,
        pacing_bps: u64,
    ) -> (usize, bool) {
        let segment = self.plan_stream_gso_batch(first, cwnd, limit);
        let mut packets = std::mem::take(&mut self.batch);
        let count = packets.len();
        let mut pre_sent = 0usize;
        if count > 1 && packets[count - 1].bytes <= segment {
            match link
                .carrier
                .try_send_segments_count(link.peer, &self.batch_wire, segment as u16)
            {
                Ok(n) => {
                    pre_sent = n.min(count);
                    if pre_sent < count {
                        self.send_batch_errors = self.send_batch_errors.saturating_add(1);
                        if let Some(ref mut tr) = self.trace {
                            tr.interval_batch_partial = true;
                        }
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    self.send_batch_errors = self.send_batch_errors.saturating_add(1);
                    if let Some(ref mut tr) = self.trace {
                        tr.interval_batch_block = true;
                    }
                }
                Err(_) => {
                    self.send_batch_errors = self.send_batch_errors.saturating_add(1);
                    if let Some(ref mut tr) = self.trace {
                        tr.interval_send_err = true;
                    }
                    self.path.batch_enabled = false;
                }
            }
        }
        let mut sent = 0;
        let mut offset = 0;
        {
            let mut remaining = packets.drain(..);
            while let Some(packet) = remaining.next() {
                let end = offset + packet.bytes;
                if sent >= pre_sent
                    && let Err(e) =
                        send_carrier_packet(&link.carrier, link.peer, &self.batch_wire[offset..end])
                            .await
                {
                    self.on_send_error(&e, Instant::now());
                    for unsent in remaining.rev() {
                        self.piece_unsent(unsent.stripe);
                        self.requeue_unsent(unsent.frames, unsent.retx_gen);
                    }
                    self.piece_unsent(packet.stripe);
                    self.requeue_unsent(packet.frames, packet.retx_gen);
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
        if !self.multi() {
            self.flush_path().await;
            return;
        }
        let order = schedule(self.paths());
        for &(id, hold) in &order {
            self.select(id);
            self.path.hold = hold;
            self.flush_link_queue().await;
            self.flush_path().await;
        }
        for id in 0..8 {
            if order.iter().any(|o| o.0 == id) || !self.select(id) {
                continue;
            }
            self.flush_link_queue().await;
            if self.path.validated {
                self.path.hold = usize::MAX;
                self.flush_path().await;
                continue;
            }
            if self.path.ack_rx.should_send_ack_now()
                && let Some(ack) = self.build_ack_frame(Instant::now())
            {
                self.path.ctrl_queue.push_front(ack);
            }
            self.flush_ctrl_only().await;
        }
    }

    pub(super) async fn flush_close(&mut self) {
        let close = self
            .path
            .ctrl_queue
            .iter()
            .find(|f| matches!(f, Frame::Close { .. }))
            .cloned();
        self.flush_ctrl_only().await;
        let (Some(close), true) = (close, self.multi()) else {
            return;
        };
        let sent_on = self.path.id;
        for id in (0..8).filter(|id| *id != sent_on) {
            if self.select(id) && self.path.usable() {
                self.path.ctrl_queue.push_back(close.clone());
                self.flush_ctrl_only().await;
            }
        }
    }

    async fn flush_path(&mut self) {
        let now = Instant::now();
        if self.path.sync_mtu(&self.path_cfg) {
            self.sync_stats_throttled(now);
        }
        let link = self.path.link.clone();

        self.stage_control_and_tail_repairs(now);
        let repair_pacer_deadline = self.send_due_repairs().await;

        // Repairs are as large as the packets, which may not fit any more.
        if let ModeController::Fec { stripes_tx, .. } = &self.path.ctrl
            && stripes_tx.largest() + STRIPE_OVERHEAD > self.max_frame_budget()
        {
            self.give_up_stripes();
        }

        let mut burst_sent = 0usize;
        self.path.pacer_deadline = repair_pacer_deadline;

        while burst_sent < 64 {
            let budget = if !self.datagram_queue.is_empty() && self.mode.is_fec() {
                self.protected_budget()
            } else {
                self.max_frame_budget()
            };
            let pacer_now = Instant::now();
            let Some(plan) =
                self.plan_next_tx_packet(burst_sent, budget, repair_pacer_deadline, pacer_now)
            else {
                break;
            };

            if self.path.batch_enabled
                && link.carrier.supports_segments()
                && plan.batch_limit >= 2
                && plan.only_stream
                && self.retransmit_queue.is_empty()
                && self.path.ctrl_queue.is_empty()
                && self.datagram_queue.is_empty()
                && !plan.protected
                && self.mux.has_sendable_data(self.path.hold)
            {
                let (sent, failed) = self
                    .send_stream_batch(
                        plan.packet,
                        &link,
                        plan.cwnd,
                        plan.batch_limit,
                        plan.pacing_bps,
                    )
                    .await;
                burst_sent += sent;
                if failed {
                    break;
                }
                continue;
            }

            if let Err(e) = send_carrier_packet(&link.carrier, link.peer, &self.tx_wire_buf).await {
                self.on_send_error(&e, Instant::now());
                let frames = if super::super::types::is_msg_too_big(&e) {
                    self.tx_dgram_times.clear();
                    plan.packet
                        .frames
                        .into_iter()
                        .filter(|f| !matches!(f, Frame::Datagram { .. }))
                        .collect()
                } else {
                    plan.packet.frames
                };
                self.piece_unsent(plan.packet.stripe);
                self.requeue_unsent(frames, plan.packet.retx_gen);
                break;
            }

            self.tx_dgram_times.clear();
            let dup_retx = plan.duplicate_arq_retx;
            let dup_flags = plan.flags;
            let dup_ack_eliciting = plan.packet.ack_eliciting;
            let pacing_bps = plan.pacing_bps;
            let due_repairs = self.commit_sent_packet_and_fec(plan);

            if dup_retx
                && let Some(dup_pkt) =
                    self.plan_duplicate_retx_packet(dup_flags, dup_ack_eliciting, pacer_now)
            {
                if let Err(e) =
                    send_carrier_packet(&link.carrier, link.peer, &self.tx_wire_buf).await
                {
                    self.on_send_error(&e, Instant::now());
                    break;
                }
                self.record_sent(dup_pkt, true, false, pacing_bps);
                burst_sent += 1;
            }

            if due_repairs && let Some(at) = self.send_due_repairs().await {
                self.path.pacer_deadline.get_or_insert(at);
            }

            burst_sent += 1;
        }

        let max_budget = self.max_frame_budget();
        if burst_sent > 0 {
            self.packets_sent += burst_sent as u64;
            self.sync_stats_throttled(Instant::now());
            let cwnd = self.path.ctrl.cwnd_bytes().max((max_budget * 4) as u64);
            let has_more_tx = !self.path.ctrl_queue.is_empty()
                || self.retransmits_waiting()
                || self.datagrams_waiting()
                || !self.path.pending_repairs.is_empty()
                || self.owes_stripe_repair()
                || self.mux.has_sendable_data(self.path.hold);
            if burst_sent >= 64 && self.path.arq.bytes_in_flight < cwnd && has_more_tx {
                self.tx_notify.notify_one();
            }
        }

        self.note_app_limited(max_budget);
    }

    async fn send_due_repairs(&mut self) -> Option<Instant> {
        let link = self.path.link.clone();
        loop {
            let now = Instant::now();
            match self.plan_next_due_repair(now) {
                RepairAction::None => return None,
                RepairAction::WaitUntil(at) => return Some(at),
                RepairAction::Send { pn, pacing_bps } => {
                    let wire_len = self.tx_wire_buf.len();
                    if let Err(e) =
                        send_carrier_packet(&link.carrier, link.peer, &self.tx_wire_buf).await
                    {
                        self.on_send_error(&e, Instant::now());
                        continue;
                    }
                    self.commit_sent_repair(pn, wire_len, pacing_bps, Instant::now());
                }
            }
        }
    }
}
