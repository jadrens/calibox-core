//! Pure synchronous TX scheduling, priority admission, packet assembly, and state commit.
//!
//! Keeps all congestion-window, EDT-pacer, retransmission, and FEC-repair scheduling decisions
//! deterministic and free of async socket I/O so [`super::tx`] only executes carrier writes.

use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;

use crate::arq::SentPacket;
use crate::clock::Instant;
use crate::config::FecPolicy;
use crate::optimizer::MAX_DATAGRAM_REPAIRS;
use crate::wire::{FLAG_ACK_ELICITING, FLAG_FEC_REPAIR, FLAG_SPIN, Frame, seal_short_packet_into};

use super::super::controller::ModeController;
use super::super::types::split_stream_frame;
use super::ConnDriver;

/// What `Frame::StripeRepair` adds to the largest packet of its stripe. `Frame::Stripe` is shorter.
pub(super) const STRIPE_OVERHEAD: usize = 1 + 8 + 1 + 1 + 2 + 2 + 2;

pub(super) enum RepairAction {
    None,
    WaitUntil(Instant),
    Send { pn: u64, pacing_bps: u64 },
}

pub(super) struct PlannedTxPacket {
    pub(super) packet: SentPacket,
    pub(super) flags: u8,
    pub(super) cwnd: u64,
    pub(super) pacing_bps: u64,
    pub(super) batch_limit: usize,
    pub(super) has_data_frame: bool,
    pub(super) has_new_data: bool,
    pub(super) has_datagram: bool,
    pub(super) protected: bool,
    /// Nothing but one stream frame, so that more like it can follow in one batch.
    pub(super) only_stream: bool,
    pub(super) duplicate_arq_retx: bool,
}

impl ConnDriver {
    /// Assemble and seal one pure-control packet into `self.tx_wire_buf`, returning the popped
    /// frames for rollback if the subsequent carrier write fails.
    pub(super) fn plan_next_ctrl_packet(&mut self, budget: usize) -> Option<Vec<Frame>> {
        if self.path.ctrl_queue.is_empty() {
            return None;
        }
        self.tx_plain_buf.clear();
        let mut ack_eliciting = false;
        let mut frames: Vec<Frame> = Vec::new();
        while let Some(f) = self.path.ctrl_queue.front() {
            self.tx_tmp_buf.clear();
            f.encode(&mut self.tx_tmp_buf);
            if self.tx_plain_buf.len() + self.tx_tmp_buf.len() > budget
                && !self.tx_plain_buf.is_empty()
            {
                break;
            }
            let f = self.path.ctrl_queue.pop_front().unwrap();
            ack_eliciting |= f.is_ack_eliciting();
            self.tx_plain_buf.extend_from_slice(&self.tx_tmp_buf);
            frames.push(f);
        }
        if self.tx_plain_buf.is_empty() {
            return None;
        }
        let pn = self.path.arq.alloc_pn();
        let mut flags = if self.path.spin_bit { FLAG_SPIN } else { 0 };
        if ack_eliciting {
            flags |= FLAG_ACK_ELICITING;
        }
        let link = self.path.link.clone();
        let ok = match seal_short_packet_into(
            &self.tx_keys,
            self.cid,
            self.path.full_pn(pn),
            flags,
            &self.tx_plain_buf,
            &mut self.tx_wire_buf,
        ) {
            Ok(_) => self
                .path
                .may_send_to(&link, self.tx_wire_buf.len(), self.is_client),
            Err(e) => {
                tracing::debug!(cid = self.cid, error = %e, "adtp control packet seal failed");
                false
            }
        };
        if !ok {
            for f in frames.into_iter().rev() {
                self.path.ctrl_queue.push_front(f);
            }
            return None;
        }
        Some(frames)
    }

    pub(super) fn record_sent(
        &mut self,
        packet: SentPacket,
        has_data_frame: bool,
        has_new_data: bool,
        pacing_bps: u64,
    ) {
        self.record_sent_at(
            packet,
            has_data_frame,
            has_new_data,
            pacing_bps,
            Instant::now(),
        );
    }

    pub(super) fn record_sent_at(
        &mut self,
        mut packet: SentPacket,
        has_data_frame: bool,
        has_new_data: bool,
        pacing_bps: u64,
        sent_at: Instant,
    ) {
        let pn = packet.pn;
        let wire_len = packet.bytes;
        let ack_eliciting = packet.ack_eliciting;
        self.path.last_send = sent_at;
        if ack_eliciting && let Some(live) = &mut self.liveness {
            live.sent(sent_at);
        }

        if has_data_frame && pacing_bps < 500_000_000 {
            self.path
                .pacer
                .charge(wire_len as u64 + 42, pacing_bps, sent_at);
        }

        let in_flight_before = self.path.arq.bytes_in_flight;
        if let ModeController::Retransmit { cc, .. } = &mut self.path.ctrl {
            let started = self.path.rx_sampler.as_ref().is_none_or(|rx| rx.tx_started);
            if has_new_data || (has_data_frame && started) {
                self.path.data_from.get_or_insert(pn);
                if let Some(rx) = &mut self.path.rx_sampler
                    && !rx.tx_started
                {
                    rx.tx_started = true;
                    if self.path.retx_peak.is_none()
                        && self.path.retx_peak_weak.is_none()
                        && let Some(hint) = rx.hint(&self.path.arq.rtt)
                        && let Some(generation) = self.path.retx_generation
                        && generation == calibox_transport::net::network_generation()
                        && let Some(cache) = &self.path.path_cache
                    {
                        let ip = self.peer_addr.ip();
                        cache.put_retx(ip, generation, hint, None);
                        if let Some(path) = cache.borrow_retx(ip, generation)
                            && cc.resume(*path)
                        {
                            self.path.retx_peak_weak = Some(Arc::downgrade(&path));
                            self.path.retx_resumed_rate = path.rate;
                            self.path.retx_resumed_reverse = path.reverse;
                            self.path.retx_peak = Some(path);
                        }
                    }
                }
                cc.on_packet_sent(wire_len as u64, sent_at);
            }
        }

        packet.sent_at = sent_at;
        self.path.arq.on_packet_sent(packet);
        let in_flight_after = self.path.arq.bytes_in_flight;
        let min_rtt_us = self.path.arq.rtt.min_rtt_us;
        let rtt_has_sample = self.path.arq.rtt.has_sample();

        match &mut self.path.ctrl {
            ModeController::Retransmit { cc, .. } => {
                if has_data_frame && in_flight_after >= cc.cwnd_bytes() {
                    cc.note_cwnd_limited(sent_at);
                }
            }
            ModeController::Fec {
                optimizer, window, ..
            } => {
                if has_data_frame {
                    optimizer.on_resume_sent(wire_len as u64);
                }
                let cwnd = optimizer.decision().cwnd_bytes as u64;
                window.on_packet_sent(
                    pn,
                    wire_len,
                    has_data_frame,
                    has_new_data,
                    in_flight_before,
                    in_flight_after,
                    cwnd,
                    min_rtt_us,
                    rtt_has_sample,
                    sent_at,
                );
            }
        }
    }

    /// Encode a packet's stream frames as the next one of the current stripe.
    fn add_to_stripe(&mut self, piece: Vec<u8>, now: Instant) -> Option<u64> {
        let ModeController::Fec { stripes_tx, .. } = &mut self.path.ctrl else {
            return None;
        };
        let (stripe, index, length_before) = stripes_tx.next();
        let data = Bytes::from(piece);
        stripes_tx.push(data.clone());
        self.path.last_piece = now;
        Frame::Stripe {
            stripe,
            index,
            length_before,
            data,
        }
        .encode(&mut self.tx_plain_buf);
        Some(stripe)
    }

    /// The packet with this piece did not leave.
    pub(super) fn piece_unsent(&mut self, stripe: Option<u64>) {
        if let ModeController::Fec { stripes_tx, .. } = &mut self.path.ctrl
            && let Some(stripe) = stripe
        {
            stripes_tx.on_piece_unsent(stripe);
        }
    }

    fn held_back(&self, waiting: impl Iterator<Item = usize>) -> bool {
        let mut left = self.path.hold;
        if left == 0 {
            return false;
        }
        for bytes in waiting {
            left = left.saturating_sub(bytes);
            if left == 0 {
                return false;
            }
        }
        true
    }

    pub(super) fn retransmits_waiting(&self) -> bool {
        !self.retransmit_queue.is_empty()
            && !self.held_back(self.retransmit_queue.iter().map(|(f, _)| match f {
                Frame::Stream { data, .. } => data.len(),
                _ => 0,
            }))
    }

    pub(super) fn datagrams_waiting(&self) -> bool {
        !self.datagram_queue.is_empty()
            && !self.held_back(self.datagram_queue.iter().map(|d| d.len()))
    }

    /// Stage flow-control updates, due ACKs / `FEC_FEEDBACK`, and expired FEC tail repairs
    /// before packet scheduling begins so control feedback is never head-of-line starved.
    pub(super) fn stage_control_and_tail_repairs(&mut self, now: Instant) {
        if self.path.stripe_closes_at().is_some_and(|at| at <= now)
            && let ModeController::Fec { stripes_tx, .. } = &mut self.path.ctrl
        {
            stripes_tx.close();
        }
        for wu in self.mux.take_window_updates() {
            self.path.ctrl_queue.push_back(wu);
        }
        let early_ack = self.path.packets_recv <= 16 && self.path.ack_rx.has_pending_ack();
        let send_ack_now = early_ack || self.path.ack_rx.should_send_ack_now_at(now);
        if send_ack_now && let Some(ack) = self.build_ack_frame(now) {
            self.path.ctrl_queue.push_front(ack);
            if let Some(fb) = self.take_fec_feedback_frame(now) {
                self.path.ctrl_queue.push_front(fb);
            }
        } else if let Some(fb) = self.take_fec_feedback_frame(now) {
            self.path.ctrl_queue.push_front(fb);
            if self.path.ack_rx.has_pending_ack()
                && let Some(ack) = self.build_ack_frame(now)
            {
                self.path.ctrl_queue.push_front(ack);
            }
        }

        if let ModeController::Fec { fec_enc, .. } = &mut self.path.ctrl
            && let Some(repair) = fec_enc.tail_repair(now)
        {
            self.path.repair_stagger_at = None;
            self.path.pending_repairs.push_back(repair);
            for _ in 0..fec_enc.extra_burst_tail_repairs() {
                if let Some(extra) = fec_enc.repair() {
                    self.path.pending_repairs.push_back(extra);
                }
            }
        }
    }

    /// Decide whether a queued FEC repair can leave now under `repair_stagger_at` and `EdtPacer`,
    /// sealing it into `self.tx_wire_buf` if due.
    pub(super) fn plan_next_due_repair(&mut self, now: Instant) -> RepairAction {
        if let Some(at) = self.path.repair_stagger_at {
            if !self.path.pending_repairs.is_empty() && now < at {
                return RepairAction::WaitUntil(at);
            }
            self.path.repair_stagger_at = None;
        }
        let max_budget = self.max_frame_budget();
        while !self.path.pending_repairs.is_empty() {
            let pacing_bps = self.path.pacer.rate(self.path.ctrl.pacing_rate_bps());
            if pacing_bps < 500_000_000 {
                let wait = self.path.pacer.peek_wait(now);
                if wait > Duration::from_micros(500) {
                    return RepairAction::WaitUntil(now + wait.min(Duration::from_millis(25)));
                }
            }
            let Some(repair) = self.path.pending_repairs.pop_front() else {
                break;
            };
            self.tx_plain_buf.clear();
            Frame::FecRepair(repair).encode(&mut self.tx_plain_buf);
            if self.tx_plain_buf.len() > max_budget {
                continue;
            }
            let r_pn = self.path.arq.alloc_pn();
            let r_flags = FLAG_FEC_REPAIR | if self.path.spin_bit { FLAG_SPIN } else { 0 };
            if seal_short_packet_into(
                &self.tx_keys,
                self.cid,
                self.path.full_pn(r_pn),
                r_flags,
                &self.tx_plain_buf,
                &mut self.tx_wire_buf,
            )
            .is_ok()
            {
                return RepairAction::Send {
                    pn: r_pn,
                    pacing_bps,
                };
            }
        }
        RepairAction::None
    }

    pub(super) fn commit_sent_repair(
        &mut self,
        r_pn: u64,
        r_len: usize,
        pacing_bps: u64,
        now: Instant,
    ) {
        if pacing_bps < 500_000_000 {
            self.path.pacer.charge(r_len as u64 + 42, pacing_bps, now);
        }
        self.packets_sent += 1;
        if let ModeController::Fec { window, .. } = &mut self.path.ctrl {
            window.on_repair_sent(r_len);
        }
        self.path.arq.on_packet_sent(SentPacket {
            pn: r_pn,
            sent_at: now,
            bytes: r_len,
            ack_eliciting: false,
            is_pmtud_probe: false,
            is_fec_repair: true,
            retx_gen: 0,
            stripe: None,
            frames: Vec::new(),
        });
    }

    /// Select frames in strict priority order (control -> retransmit -> datagram -> stream),
    /// apply FEC protection metadata, and seal the next outbound packet into `self.tx_wire_buf`.
    pub(super) fn plan_next_tx_packet(
        &mut self,
        burst_sent: usize,
        budget: usize,
        repair_pacer_deadline: Option<Instant>,
        pacer_now: Instant,
    ) -> Option<PlannedTxPacket> {
        let mut frames = Vec::new();
        self.tx_plain_buf.clear();
        let mut ack_eliciting = false;
        let mut has_data_frame = false;
        let mut has_new_data = false;
        let mut has_datagram = false;
        let mut pkt_retx_gen = 0u8;

        // 1) Control frames always bypass cwnd and pacer.
        while let Some(f) = self.path.ctrl_queue.front() {
            self.tx_tmp_buf.clear();
            f.encode(&mut self.tx_tmp_buf);
            if self.tx_plain_buf.len() + self.tx_tmp_buf.len() > budget && !frames.is_empty() {
                break;
            }
            let f = self.path.ctrl_queue.pop_front().unwrap();
            ack_eliciting |= f.is_ack_eliciting();
            self.tx_plain_buf.extend_from_slice(&self.tx_tmp_buf);
            frames.push(f);
        }

        let pacing_bps = self.path.pacer.rate(self.path.ctrl.pacing_rate_bps());
        let pacer_wait = if pacing_bps < 500_000_000 {
            self.path.pacer.peek_wait(pacer_now)
        } else {
            Duration::ZERO
        };
        let pacer_ready =
            repair_pacer_deadline.is_none() && pacer_wait <= Duration::from_micros(500);

        // 2) Retransmissions: allow up to 4 recovery packets per flush even when cwnd
        //    contracted below bytes_in_flight so ARQ recovery never deadlocks.
        let cwnd = self.path.ctrl.cwnd_bytes().max((budget * 4) as u64);
        let can_send_data = self.path.arq.bytes_in_flight < cwnd;
        let allow_retx = (can_send_data || burst_sent < 4) && self.retransmits_waiting();
        let repair_due = (can_send_data || burst_sent < 4) && self.owes_stripe_repair();

        // In FEC mode stream frames go into `piece`, and that into a stripe.
        let (striping, stripes_full) = match &self.path.ctrl {
            ModeController::Fec { stripes_tx, .. } => (true, stripes_tx.is_full()),
            ModeController::Retransmit { .. } => (false, false),
        };
        let mut piece: Vec<u8> = Vec::new();
        let limit = if striping {
            budget.min(self.max_frame_budget() - STRIPE_OVERHEAD)
        } else {
            budget
        };
        let mut stripe = None;

        if pacer_ready && repair_due && frames.is_empty() {
            let risk = self.stripe_risk();
            if let ModeController::Fec { stripes_tx, .. } = &mut self.path.ctrl
                && let Some(repair) = stripes_tx.next_repair(risk)
            {
                stripe = Some(repair.stripe);
                Frame::StripeRepair(repair).encode(&mut self.tx_plain_buf);
                ack_eliciting = true;
                has_data_frame = true;
            }
        } else if pacer_ready {
            if allow_retx && !stripes_full {
                while let Some((f, _)) = self.retransmit_queue.front() {
                    self.tx_tmp_buf.clear();
                    f.encode(&mut self.tx_tmp_buf);
                    if self.tx_plain_buf.len() + piece.len() + self.tx_tmp_buf.len() > limit
                        && !(frames.is_empty() && piece.is_empty())
                    {
                        break;
                    }
                    if self.tx_tmp_buf.len() > limit
                        && let Frame::Stream { data, .. } = f
                    {
                        let overhead = self.tx_tmp_buf.len() - data.len();
                        let max_data = limit.saturating_sub(overhead + 8);
                        if max_data > 0 && max_data < data.len() {
                            let (whole, rgen) = self.retransmit_queue.pop_front().unwrap();
                            let (head, tail) = split_stream_frame(whole, max_data);
                            if let Some(tail) = tail {
                                self.retransmit_queue.push_front((tail, rgen));
                            }
                            self.retransmit_queue.push_front((head, rgen));
                            continue;
                        }
                    }
                    let (f, rgen) = self.retransmit_queue.pop_front().unwrap();
                    pkt_retx_gen = pkt_retx_gen.max(rgen);
                    ack_eliciting |= f.is_ack_eliciting();
                    has_data_frame = true;
                    if striping && matches!(f, Frame::Stream { .. }) {
                        piece.extend_from_slice(&self.tx_tmp_buf);
                        continue;
                    }
                    self.tx_plain_buf.extend_from_slice(&self.tx_tmp_buf);
                    frames.push(f);
                }
            }

            // 3) New datagram and stream frames, gated strictly by cwnd.
            if can_send_data {
                let datagrams = self.datagrams_waiting();
                let max_unprotected = self.max_frame_budget();
                while datagrams && let Some(dg) = self.datagram_queue.front() {
                    let need = 1 + crate::wire::varint_len(dg.len() as u64) + dg.len();
                    if need > max_unprotected {
                        self.datagram_queue.pop_front();
                        continue;
                    }
                    let piece_len = if piece.is_empty() {
                        0
                    } else {
                        piece.len() + STRIPE_OVERHEAD
                    };
                    if self.tx_plain_buf.len() + piece_len + need > budget
                        && !(frames.is_empty() && piece.is_empty())
                    {
                        break;
                    }
                    let dg = self.datagram_queue.pop_front().unwrap();
                    ack_eliciting = true;
                    has_data_frame = true;
                    has_new_data = true;
                    has_datagram = true;
                    let df = Frame::Datagram { data: dg };
                    df.encode(&mut self.tx_plain_buf);
                    frames.push(df);
                }

                let used = self.tx_plain_buf.len() + piece.len();
                if used + 24 < limit
                    && !stripes_full
                    && let Some(sf) = self
                        .mux
                        .pop_next_stream_frame(limit - used - 16, self.path.hold)
                {
                    ack_eliciting = true;
                    has_data_frame = true;
                    has_new_data = true;
                    if striping {
                        sf.encode(&mut piece);
                    } else {
                        sf.encode(&mut self.tx_plain_buf);
                        frames.push(sf);
                    }
                }
            } else if (self.datagrams_waiting() || self.mux.has_sendable_data(self.path.hold))
                && let ModeController::Fec { window, .. } = &mut self.path.ctrl
            {
                window.note_hit_cwnd();
            }
        } else if allow_retx
            || repair_due
            || (can_send_data
                && (self.datagrams_waiting() || self.mux.has_sendable_data(self.path.hold)))
        {
            self.path.pacer_deadline = Some(pacer_now + pacer_wait.min(Duration::from_millis(25)));
            if let ModeController::Fec { window, .. } = &mut self.path.ctrl {
                window.note_hit_pacer();
            }
        }

        if frames.is_empty() && piece.is_empty() && stripe.is_none() {
            return None;
        }
        let only_stream = has_new_data
            && match frames.as_slice() {
                [] => stripe.is_none(),
                [Frame::Stream { .. }] => true,
                _ => false,
            };
        if !piece.is_empty() {
            stripe = self.add_to_stripe(piece, pacer_now);
        }

        let protected = has_datagram
            && (self.auto_fec_enabled() || self.covers_datagrams())
            && self.tx_plain_buf.len() <= self.protected_budget();
        if protected && let ModeController::Fec { fec_enc, .. } = &self.path.ctrl {
            Frame::FecSource {
                sn: fec_enc.next_sn(),
            }
            .encode(&mut self.tx_plain_buf);
        }
        if has_datagram
            && let ModeController::Fec {
                optimizer,
                fec_enc,
                fec_policy: FecPolicy::Auto,
                last_redundancy_bps,
                ..
            } = &mut self.path.ctrl
        {
            optimizer.note_datagram_sent(pacer_now);
            if !fec_enc.active() {
                optimizer.refresh_plan();
                let bps = (optimizer.repair_share() * 10_000.0)
                    .round()
                    .clamp(0.0, MAX_DATAGRAM_REPAIRS * 10_000.0) as u16;
                if bps > 0 {
                    *last_redundancy_bps = bps;
                    fec_enc.set_redundancy(bps);
                }
            }
        } else if has_datagram && let ModeController::Fec { optimizer, .. } = &mut self.path.ctrl {
            optimizer.note_datagram_sent(pacer_now);
        }

        let pn = self.path.arq.alloc_pn();
        let mut flags = if self.path.spin_bit { FLAG_SPIN } else { 0 };
        if ack_eliciting {
            flags |= FLAG_ACK_ELICITING;
        }
        if let Err(e) = seal_short_packet_into(
            &self.tx_keys,
            self.cid,
            self.path.full_pn(pn),
            flags,
            &self.tx_plain_buf,
            &mut self.tx_wire_buf,
        ) {
            tracing::debug!(cid = self.cid, error = %e, "adtp packet seal failed");
            self.piece_unsent(stripe);
            self.requeue_unsent(frames, pkt_retx_gen);
            return None;
        }
        let wire_len = self.tx_wire_buf.len();
        let batch_limit = self
            .path
            .pacer
            .ready_batch_packets(wire_len as u64 + 42, pacing_bps, pacer_now)
            .min(64 - burst_sent);
        let duplicate_arq_retx = !protected
            && !has_new_data
            && ((pkt_retx_gen >= 3
                && self.path.arq.total_lost.saturating_mul(12)
                    >= self.path.arq.total_phys_acked.max(1))
                || (pkt_retx_gen >= 2 && !self.mux.has_sendable_data(self.path.hold)));

        Some(PlannedTxPacket {
            packet: SentPacket {
                pn,
                sent_at: pacer_now,
                bytes: wire_len,
                ack_eliciting,
                is_pmtud_probe: false,
                is_fec_repair: false,
                retx_gen: pkt_retx_gen,
                stripe,
                frames,
            },
            flags,
            cwnd,
            pacing_bps,
            batch_limit,
            has_data_frame,
            has_new_data,
            has_datagram,
            protected,
            only_stream,
            duplicate_arq_retx,
        })
    }

    pub(super) fn plan_stream_gso_batch(
        &mut self,
        first: SentPacket,
        cwnd: u64,
        limit: usize,
    ) -> usize {
        let segment = first.bytes;
        let striping = first.stripe.is_some();
        let mut budget = self.max_frame_budget();
        if striping {
            budget -= STRIPE_OVERHEAD;
        }
        self.batch_wire.clear();
        self.batch_wire.extend_from_slice(&self.tx_wire_buf);
        self.batch.clear();
        self.batch.push(first);
        while self.batch.len() < limit.min(16)
            && self.path.arq.bytes_in_flight + (self.batch_wire.len() as u64) < cwnd
            && self.batch_wire.len() + usize::from(self.path.current_mtu) <= 65507
        {
            let Some(frame) = self.mux.pop_next_stream_frame(budget - 16, self.path.hold) else {
                break;
            };
            let pn = self.path.arq.alloc_pn();
            self.tx_plain_buf.clear();
            let mut frames = Vec::new();
            let mut stripe = None;
            if striping {
                let mut piece = Vec::with_capacity(budget);
                frame.encode(&mut piece);
                stripe = self.add_to_stripe(piece, self.batch[0].sent_at);
            } else {
                frame.encode(&mut self.tx_plain_buf);
                frames.push(frame);
            }
            let flags = FLAG_ACK_ELICITING | if self.path.spin_bit { FLAG_SPIN } else { 0 };
            if let Err(e) = seal_short_packet_into(
                &self.tx_keys,
                self.cid,
                self.path.full_pn(pn),
                flags,
                &self.tx_plain_buf,
                &mut self.tx_wire_buf,
            ) {
                tracing::debug!(cid = self.cid, error = %e, "adtp batch seal failed");
                self.piece_unsent(stripe);
                self.requeue_unsent(frames, 0);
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
                retx_gen: 0,
                stripe,
                frames,
            });
            if bytes != segment {
                break;
            }
        }
        segment
    }

    /// Commit a transmitted packet to ARQ/pacer/optimizer state and feed the FEC encoder.
    /// Returns `true` if new FEC repair packets are queued and ready to be paced out.
    pub(super) fn commit_sent_packet_and_fec(&mut self, plan: PlannedTxPacket) -> bool {
        let pn = plan.packet.pn;
        let sent_at = Instant::now();
        self.record_sent_at(
            plan.packet,
            plan.has_data_frame,
            plan.has_new_data,
            plan.pacing_bps,
            sent_at,
        );
        if plan.protected
            && let ModeController::Fec { fec_enc, .. } = &mut self.path.ctrl
        {
            fec_enc.push(pn, &self.tx_plain_buf, sent_at);
            let mut pushed_proactive = false;
            while let Some(repair) = fec_enc.next_repair() {
                self.path.pending_repairs.push_back(repair);
                pushed_proactive = true;
            }
            if pushed_proactive
                && plan.has_datagram
                && fec_enc.gap() >= Duration::from_millis(2)
                && self.path.pending_repairs.len() <= 2
            {
                let stagger = (fec_enc.gap() / 2).min(Duration::from_millis(4));
                self.path.repair_stagger_at = Some(sent_at + stagger);
            }
            return !self.path.pending_repairs.is_empty();
        }
        false
    }

    pub(super) fn plan_duplicate_retx_packet(
        &mut self,
        flags: u8,
        ack_eliciting: bool,
        sent_at: Instant,
    ) -> Option<SentPacket> {
        let dup_pn = self.path.arq.alloc_pn();
        seal_short_packet_into(
            &self.tx_keys,
            self.cid,
            self.path.full_pn(dup_pn),
            flags,
            &self.tx_plain_buf,
            &mut self.tx_wire_buf,
        )
        .ok()?;
        Some(SentPacket {
            pn: dup_pn,
            sent_at,
            bytes: self.tx_wire_buf.len(),
            ack_eliciting,
            is_pmtud_probe: false,
            is_fec_repair: false,
            retx_gen: 0,
            stripe: None,
            frames: Vec::new(),
        })
    }
}
