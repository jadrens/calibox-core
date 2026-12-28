use std::sync::Arc;
use std::time::Duration;

use crate::clock::Instant;

use crate::arq::SentPacket;
use crate::config::FecPolicy;
use crate::optimizer::MAX_DATAGRAM_REPAIRS;
use crate::wire::{FLAG_ACK_ELICITING, FLAG_FEC_REPAIR, FLAG_SPIN, Frame, seal_short_packet_into};

use super::super::controller::ModeController;
use super::super::types::split_stream_frame;
use super::paths::{Link, schedule};
use super::{ConnDriver, send_carrier_packet};

impl ConnDriver {
    /// Transmit any queued control frames (e.g. `Frame::Close`) immediately without
    /// touching stream data or EDT pacer state, ensuring graceful peer shutdown on close.
    pub(super) async fn flush_ctrl_only(&mut self) {
        if self.path.ctrl_queue.is_empty() {
            return;
        }
        let link = self.path.link.clone();
        let budget = self.max_frame_budget();
        while !self.path.ctrl_queue.is_empty() {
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
                break;
            }
            let pn = self.path.arq.alloc_pn();
            let mut flags = if self.path.spin_bit { FLAG_SPIN } else { 0 };
            if ack_eliciting {
                flags |= FLAG_ACK_ELICITING;
            }
            let sent = match seal_short_packet_into(
                &self.tx_keys,
                self.cid,
                self.path.full_pn(pn),
                flags,
                &self.tx_plain_buf,
                &mut self.tx_wire_buf,
            ) {
                Ok(_)
                    if !self
                        .path
                        .may_send_to(&link, self.tx_wire_buf.len(), self.is_client) =>
                {
                    Err("address not validated yet".to_string())
                }
                Ok(_) => send_carrier_packet(&link.carrier, link.peer, &self.tx_wire_buf)
                    .await
                    .map_err(|e| e.to_string()),
                Err(e) => Err(e.to_string()),
            };
            if let Err(e) = sent {
                tracing::debug!(cid = self.cid, error = %e, "adtp control flush failed");
                // Keep the frames queued instead of silently dropping them.
                for f in frames.into_iter().rev() {
                    self.path.ctrl_queue.push_front(f);
                }
                break;
            }
            self.packets_sent += 1;
        }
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
        let wire_len = packet.bytes;
        let ack_eliciting = packet.ack_eliciting;
        self.path.last_send = sent_at;
        if ack_eliciting && let Some(live) = &mut self.liveness {
            live.sent(sent_at);
        }

        // Charge data/retransmit L2 wire bytes (UDP payload + 42B Eth/IP/UDP headers)
        // to the non-blocking EDT pacer so pacing matches actual wire-rate policers.
        if has_data_frame && pacing_bps < 500_000_000 {
            self.path
                .pacer
                .charge(wire_len as u64 + 42, pacing_bps, sent_at);
        }

        match &mut self.path.ctrl {
            ModeController::Retransmit { cc, .. } => {
                // Resent window updates do not start the data. They come while still receiving,
                // before the rate is known.
                let started = self.path.rx_sampler.as_ref().is_none_or(|rx| rx.tx_started);
                if has_new_data || (has_data_frame && started) {
                    self.path.data_from.get_or_insert(packet.pn);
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
            ModeController::Fec {
                last_source_at,
                last_delivery_at,
                rtt_window_start,
                interval_delivery_bytes,
                interval_phys_recv,
                interval_hit_cwnd,
                interval_hit_pacer,
                interval_hit_fc,
                interval_saw_app_starved,
                interval_sent_bytes,
                optimizer,
                tx_src_pkts,
                tx_src_bytes,
                selective_fec_budget_bytes,
                ..
            } => {
                if has_data_frame {
                    optimizer.on_resume_sent(wire_len as u64);
                }
                if has_new_data {
                    *last_source_at = Some(sent_at);
                    if last_delivery_at.is_none() {
                        *last_delivery_at = Some(sent_at);
                        *rtt_window_start = sent_at;
                        *interval_hit_cwnd = false;
                        *interval_hit_pacer = false;
                        *interval_hit_fc = false;
                        *interval_saw_app_starved = false;
                        *interval_sent_bytes = 0;
                    } else if self.path.arq.bytes_in_flight == 0
                        && *interval_delivery_bytes == 0
                        && *interval_phys_recv == 0
                    {
                        *rtt_window_start = sent_at;
                        *interval_hit_cwnd = false;
                        *interval_hit_pacer = false;
                        *interval_hit_fc = false;
                        *interval_saw_app_starved = false;
                        *interval_sent_bytes = 0;
                    }
                    *tx_src_pkts = tx_src_pkts.saturating_add(1);
                    *tx_src_bytes = tx_src_bytes.saturating_add(wire_len as u64);
                    *selective_fec_budget_bytes =
                        (*selective_fec_budget_bytes + (wire_len as i64 * 3) / 100).min(6_000);
                }
            }
        }

        packet.sent_at = sent_at;
        self.path.arq.on_packet_sent(packet);

        match &mut self.path.ctrl {
            ModeController::Retransmit { cc, .. } => {
                if has_data_frame && self.path.arq.bytes_in_flight >= cc.cwnd_bytes() {
                    cc.note_cwnd_limited(sent_at);
                }
            }
            ModeController::Fec {
                optimizer,
                interval_hit_cwnd,
                interval_sent_bytes,
                ..
            } => {
                *interval_sent_bytes = interval_sent_bytes.saturating_add(wire_len as u64);
                let cwnd = optimizer.decision().cwnd_bytes as u64;
                if has_data_frame && self.path.arq.bytes_in_flight >= cwnd {
                    *interval_hit_cwnd = true;
                }
            }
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
        let segment = first.bytes;
        let budget = self.max_frame_budget();
        self.batch_wire.clear();
        self.batch_wire.extend_from_slice(&self.tx_wire_buf);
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
            frame.encode(&mut self.tx_plain_buf);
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
                self.requeue_unsent(vec![frame], 0);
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
                frames: vec![frame],
            });
            if bytes != segment {
                break;
            }
        }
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
                        self.requeue_unsent(unsent.frames, unsent.retx_gen);
                    }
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

    /// Send what is waiting: each path as much as it can carry, the fastest first.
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
                // Stalled: no data, but what may bring it back.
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

    /// Tell the peer on every working path that the connection is over.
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

    /// Whether so little waits to be sent again, or as datagrams, that the faster paths should
    /// have it to themselves.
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

    /// Something must be sent again, and this path should do it.
    pub(super) fn retransmits_waiting(&self) -> bool {
        !self.retransmit_queue.is_empty()
            && !self.held_back(self.retransmit_queue.iter().map(|(f, _)| match f {
                Frame::Stream { data, .. } => data.len(),
                _ => 0,
            }))
    }

    /// The same for datagrams.
    pub(super) fn datagrams_waiting(&self) -> bool {
        !self.datagram_queue.is_empty()
            && !self.held_back(self.datagram_queue.iter().map(|d| d.len()))
    }

    async fn flush_path(&mut self) {
        let now = Instant::now();
        if self.path.sync_mtu(&self.path_cfg) {
            self.sync_stats_throttled(now);
        }
        let link = self.path.link.clone();

        // Collect flow-control WINDOW_UPDATE and immediate ACK frames BEFORE pacing FEC repairs
        // so outgoing ACKs / WINDOW_UPDATEs / control frames are never head-of-line starved by
        // `pending_repairs` waiting on the EDT pacer.
        for wu in self.mux.take_window_updates() {
            self.path.ctrl_queue.push_back(wu);
        }
        // During the initial flight, delayed ACKs would bias the
        // sender's ACK-spacing sample. Still coalesce each receive batch.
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
        let repair_pacer_deadline = self.send_due_repairs().await;

        let budget =
            if self.protects() || (!self.datagram_queue.is_empty() && self.auto_fec_enabled()) {
                self.protected_budget()
            } else {
                self.max_frame_budget()
            };
        let mut burst_sent = 0usize;
        self.path.pacer_deadline = repair_pacer_deadline;

        while burst_sent < 64 {
            let mut frames = Vec::new();
            self.tx_plain_buf.clear();
            let mut ack_eliciting = false;
            let mut has_data_frame = false;
            let mut has_new_data = false;
            let mut has_datagram = false;
            let mut pkt_retx_gen = 0u8;

            // 1) Control frames (always allowed immediately regardless of cwnd or pacer)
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

            // Non-blocking EDT pacer gate for data/retransmit packets
            let pacing_bps = self.path.pacer.rate(self.path.ctrl.pacing_rate_bps());
            let pacer_now = Instant::now();
            let pacer_wait = if pacing_bps < 500_000_000 {
                self.path.pacer.peek_wait(pacer_now)
            } else {
                Duration::ZERO
            };
            let pacer_ready =
                repair_pacer_deadline.is_none() && pacer_wait <= Duration::from_micros(500);

            // 2) Retransmit frames: allow recovery/PTO probes even when cwnd contracts
            // below bytes_in_flight (e.g. dial=-100 backoff) so ARQ never deadlocks.
            let cwnd = self.path.ctrl.cwnd_bytes().max((budget * 4) as u64);
            let can_send_data = self.path.arq.bytes_in_flight < cwnd;
            let allow_retx = (can_send_data || burst_sent < 4) && self.retransmits_waiting();

            if pacer_ready {
                if allow_retx {
                    while let Some((f, _)) = self.retransmit_queue.front() {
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
                        self.tx_plain_buf.extend_from_slice(&self.tx_tmp_buf);
                        frames.push(f);
                    }
                }

                // 3) New Stream / Datagram frames strictly subject to cwnd
                if can_send_data {
                    let datagrams = self.datagrams_waiting();
                    let max_unprotected = self.max_frame_budget();
                    while datagrams && let Some(dg) = self.datagram_queue.front() {
                        let need = 1 + crate::wire::varint_len(dg.len() as u64) + dg.len();
                        if need > max_unprotected {
                            self.datagram_queue.pop_front();
                            continue;
                        }
                        if self.tx_plain_buf.len() + need > budget && !frames.is_empty() {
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

                    if self.tx_plain_buf.len() + 24 < budget
                        && let Some(sf) = self.mux.pop_next_stream_frame(
                            budget - self.tx_plain_buf.len() - 16,
                            self.path.hold,
                        )
                    {
                        ack_eliciting = true;
                        has_data_frame = true;
                        has_new_data = true;
                        sf.encode(&mut self.tx_plain_buf);
                        frames.push(sf);
                        if self.tx_plain_buf.len() * 2 < budget
                            && let ModeController::Fec { optimizer, .. } = &mut self.path.ctrl
                        {
                            optimizer.on_short_data_packet();
                        }
                    }
                } else if (self.datagrams_waiting() || self.mux.has_sendable_data(self.path.hold))
                    && let ModeController::Fec {
                        interval_hit_cwnd, ..
                    } = &mut self.path.ctrl
                {
                    *interval_hit_cwnd = true;
                }
            } else if allow_retx
                || (can_send_data
                    && (self.datagrams_waiting() || self.mux.has_sendable_data(self.path.hold)))
            {
                self.path.pacer_deadline =
                    Some(pacer_now + pacer_wait.min(Duration::from_millis(25)));
                if let ModeController::Fec {
                    interval_hit_pacer, ..
                } = &mut self.path.ctrl
                {
                    *interval_hit_pacer = true;
                }
            }

            if frames.is_empty() {
                break;
            }

            // Short new data beside bulk traffic that runs without repairs.
            let selective = if has_new_data
                && !self.protects()
                && self.tx_plain_buf.len() * 2 < budget
                && let ModeController::Fec {
                    fec_policy: FecPolicy::Auto,
                    optimizer,
                    selective_fec_budget_bytes,
                    ..
                } = &self.path.ctrl
            {
                let affordable =
                    *selective_fec_budget_bytes / (self.tx_plain_buf.len() as i64 + 64);
                optimizer
                    .selective_short_fec_repairs()
                    .min(affordable.max(0) as usize)
            } else {
                0
            };
            let protected = selective > 0
                || (ack_eliciting
                    && (self.protects() || (has_datagram && self.auto_fec_enabled()))
                    && self.tx_plain_buf.len() <= self.protected_budget());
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
                        .clamp(0.0, MAX_DATAGRAM_REPAIRS * 10_000.0)
                        as u16;
                    if bps > 0 {
                        *last_redundancy_bps = bps;
                        fec_enc.set_redundancy(bps);
                    }
                }
            } else if has_datagram
                && let ModeController::Fec { optimizer, .. } = &mut self.path.ctrl
            {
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
                self.requeue_unsent(frames, pkt_retx_gen);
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
                retx_gen: pkt_retx_gen,
                frames,
            };
            let batch_limit = self
                .path
                .pacer
                .ready_batch_packets(wire_len as u64 + 42, pacing_bps, pacer_now)
                .min(64 - burst_sent);
            if self.path.batch_enabled
                && link.carrier.supports_segments()
                && batch_limit >= 2
                && matches!(packet.frames.as_slice(), [Frame::Stream { .. }])
                && self.retransmit_queue.is_empty()
                && self.path.ctrl_queue.is_empty()
                && self.datagram_queue.is_empty()
                && !protected
                && self.mux.has_sendable_data(self.path.hold)
            {
                let (sent, failed) = self
                    .send_stream_batch(packet, &link, cwnd, batch_limit, pacing_bps)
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
                    packet
                        .frames
                        .into_iter()
                        .filter(|f| !matches!(f, Frame::Datagram { .. }))
                        .collect()
                } else {
                    packet.frames
                };
                self.requeue_unsent(frames, packet.retx_gen);
                break;
            }
            self.record_sent(packet, has_data_frame, has_new_data, pacing_bps);

            // On high-loss paths in ARQ-only mode (`!protected`), send one companion copy of a
            // thrice-lost retransmit frame (or twice-lost when the stream tail/window is blocked).
            // Never duplicate `protected` packets carrying `Frame::FecSource { sn }`, whose GF(256)
            // symbol embeds the primary `pn`.
            if !protected
                && !has_new_data
                && ((pkt_retx_gen >= 3
                    && self.path.arq.total_lost.saturating_mul(12)
                        >= self.path.arq.total_phys_acked.max(1))
                    || (pkt_retx_gen >= 2 && !self.mux.has_sendable_data(self.path.hold)))
            {
                let dup_pn = self.path.arq.alloc_pn();
                if seal_short_packet_into(
                    &self.tx_keys,
                    self.cid,
                    self.path.full_pn(dup_pn),
                    flags,
                    &self.tx_plain_buf,
                    &mut self.tx_wire_buf,
                )
                .is_ok()
                {
                    let dup_wire_len = self.tx_wire_buf.len();
                    if let Err(e) =
                        send_carrier_packet(&link.carrier, link.peer, &self.tx_wire_buf).await
                    {
                        self.on_send_error(&e, Instant::now());
                        break;
                    }
                    self.record_sent(
                        SentPacket {
                            pn: dup_pn,
                            sent_at: pacer_now,
                            bytes: dup_wire_len,
                            ack_eliciting,
                            is_pmtud_probe: false,
                            is_fec_repair: false,
                            retx_gen: 0,
                            frames: Vec::new(),
                        },
                        true,
                        false,
                        pacing_bps,
                    );
                    burst_sent += 1;
                }
            }

            if protected
                && let ModeController::Fec {
                    fec_enc,
                    selective_fec_budget_bytes,
                    ..
                } = &mut self.path.ctrl
            {
                fec_enc.push(pn, &self.tx_plain_buf, pacer_now);
                let mut pushed_proactive = false;
                while let Some(repair) = fec_enc.next_repair() {
                    self.path.pending_repairs.push_back(repair);
                    pushed_proactive = true;
                }
                if pushed_proactive
                    && has_datagram
                    && fec_enc.gap() >= Duration::from_millis(2)
                    && self.path.pending_repairs.len() <= 2
                {
                    let stagger = (fec_enc.gap() / 2).min(Duration::from_millis(4));
                    self.path.repair_stagger_at = Some(pacer_now + stagger);
                }
                for _ in 0..selective {
                    if let Some(repair) = fec_enc.repair() {
                        *selective_fec_budget_bytes -= repair.payload.len() as i64;
                        self.path.pending_repairs.push_back(repair);
                    }
                }
                if let Some(at) = self.send_due_repairs().await {
                    self.path.pacer_deadline.get_or_insert(at);
                }
            }

            burst_sent += 1;
        }

        if burst_sent > 0 {
            self.packets_sent += burst_sent as u64;
            self.sync_stats_throttled(Instant::now());
            let cwnd = self.path.ctrl.cwnd_bytes().max((budget * 4) as u64);
            let has_more_tx = !self.path.ctrl_queue.is_empty()
                || self.retransmits_waiting()
                || self.datagrams_waiting()
                || !self.path.pending_repairs.is_empty()
                || self.mux.has_sendable_data(self.path.hold);
            if burst_sent >= 64 && self.path.arq.bytes_in_flight < cwnd && has_more_tx {
                self.tx_notify.notify_one();
            }
        }

        self.note_app_limited(budget);
    }

    /// Send queued repairs as fast as the pacer lets them, never in a burst a policer would
    /// drop. Returns when to go on if some are left.
    async fn send_due_repairs(&mut self) -> Option<Instant> {
        if let Some(at) = self.path.repair_stagger_at {
            if !self.path.pending_repairs.is_empty() && Instant::now() < at {
                return Some(at);
            }
            self.path.repair_stagger_at = None;
        }
        while !self.path.pending_repairs.is_empty() {
            if self.path.pacer.rate(self.path.ctrl.pacing_rate_bps()) < 500_000_000 {
                let now = Instant::now();
                let wait = self.path.pacer.peek_wait(now);
                if wait > Duration::from_micros(500) {
                    return Some(now + wait.min(Duration::from_millis(25)));
                }
            }
            if let Some(repair) = self.path.pending_repairs.pop_front() {
                self.send_fec_repair(repair).await;
            }
        }
        None
    }

    async fn send_fec_repair(&mut self, repair: crate::fec::FecRepair) {
        self.tx_plain_buf.clear();
        Frame::FecRepair(repair).encode(&mut self.tx_plain_buf);
        if self.tx_plain_buf.len() > self.max_frame_budget() {
            return;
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
            let r_len = self.tx_wire_buf.len();
            let pacing_bps = self.path.pacer.rate(self.path.ctrl.pacing_rate_bps());
            let now = Instant::now();
            let link = self.path.link.clone();
            if let Err(e) = send_carrier_packet(&link.carrier, link.peer, &self.tx_wire_buf).await {
                self.on_send_error(&e, now);
                return;
            }
            if pacing_bps < 500_000_000 {
                self.path.pacer.charge(r_len as u64 + 42, pacing_bps, now);
            }
            self.packets_sent += 1;
            if let ModeController::Fec {
                interval_sent_bytes,
                ..
            } = &mut self.path.ctrl
            {
                *interval_sent_bytes = interval_sent_bytes.saturating_add(r_len as u64);
            }
            self.path.arq.on_packet_sent(SentPacket {
                pn: r_pn,
                sent_at: now,
                bytes: r_len,
                ack_eliciting: false,
                is_pmtud_probe: false,
                is_fec_repair: true,
                retx_gen: 0,
                frames: Vec::new(),
            });
        }
    }
}
