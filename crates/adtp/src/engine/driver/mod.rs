mod paths;
mod rx;
mod tx;

use std::collections::VecDeque;
use std::net::SocketAddr;
use std::sync::{Arc, RwLock, Weak};
use std::time::Duration;

use crate::clock::Instant;

use bytes::Bytes;
use rand::RngCore;
use tokio::sync::{Notify, mpsc, watch};

use crate::arq::{AckReceiver, ArqSender, SentPacket};
use crate::carrier::PacketCarrier;
use crate::cc::{CappedPacer, RateCap};
use crate::config::{AdtpMode, CcAlgo, FecPolicy, HopPorts};
use crate::crypto::{BASE_HDR_LEN, DirectionKeys, PacketReplayWindow};
use crate::error::AdtpError;
use crate::mux::{AdtpStream, StreamMuxer};
use crate::optimizer::PathProfileCache;
use crate::wire::{
    Capabilities, FLAG_ACK_ELICITING, FLAG_SPIN, Frame, encode_pmtud_ping_padding,
    seal_short_packet_into,
};

use super::controller::{ModeController, RxSampler};
use super::liveness::{Liveness, patience};
use super::opening::Opened;
use super::pool::{CarrierFactory, spawn_client_rx_loop};
use super::types::{
    ConnCommand, ConnectionStats, InboundPkt, MTU_BLACKHOLE_LOSSES, is_msg_too_big,
};
use paths::{PathAction, PathTable};

pub(super) struct NewClientCarrier {
    peer_addr: SocketAddr,
    carrier: Arc<dyn PacketCarrier>,
    retire_oldest: bool,
}

/// Send a sealed packet via the non-blocking `try_send_inner` fast path, falling back to
/// `send_inner(...).await` only on `WouldBlock` or unsupported carriers.
#[inline]
pub(super) async fn send_carrier_packet(
    carrier: &Arc<dyn PacketCarrier>,
    dst: SocketAddr,
    packet: &[u8],
) -> std::io::Result<()> {
    match carrier.try_send_inner(dst, packet) {
        Some(res) => res,
        None => carrier.send_inner(dst, packet).await,
    }
}

pub(super) struct ConnInitParams {
    pub(super) cid: u32,
    pub(super) is_client: bool,
    pub(super) mode: AdtpMode,
    pub(super) dial: i8,
    pub(super) peer_addr: SocketAddr,
    pub(super) carrier: Arc<dyn PacketCarrier>,
    pub(super) tx_keys: DirectionKeys,
    pub(super) rx_keys: DirectionKeys,
    pub(super) fec_cfg: crate::config::FecConfig,
    pub(super) startup: crate::config::Startup,
    pub(super) startup_overrides: crate::config::StartupOverrides,
    pub(super) cc_cfg: crate::config::CongestionConfig,
    pub(super) mtu_cfg: crate::config::MtuConfig,
    pub(super) perf: crate::config::AdtpPerf,
    pub(super) peer_caps: Capabilities,
    pub(super) keepalive: Duration,
    pub(super) idle_timeout: Duration,
    pub(super) initial_frames_in: Vec<Frame>,
    pub(super) stats: Arc<RwLock<ConnectionStats>>,
    pub(super) accept_stream_tx: mpsc::UnboundedSender<AdtpStream>,
    pub(super) datagram_tx: mpsc::Sender<Bytes>,
    /// `max_streams` this endpoint advertised in its own capabilities.
    pub(super) local_max_streams: u64,
    pub(super) on_close: Option<Box<dyn FnOnce(u32) + Send>>,
    pub(super) path_cache: Option<Arc<PathProfileCache>>,
    pub(super) rate_cap: Option<Arc<RateCap>>,
    pub(super) inbound_tx_mp: Option<mpsc::UnboundedSender<InboundPkt>>,
    pub(super) carrier_factory: Option<CarrierFactory>,
    pub(super) initial_stop_tx: Option<watch::Sender<bool>>,
    pub(super) target_sockets: u8,
    pub(super) hop_interval: Option<Duration>,
    pub(super) hop_ports: Option<HopPorts>,
    pub(super) local_max_paths: u8,
    /// Where a client tells that its server is silent.
    pub(super) doubt: Option<watch::Sender<Option<Duration>>>,
    /// What a client did before the handshake was complete.
    pub(super) opened: Option<Opened>,
    /// Opens the early packets of a client, if they are accepted.
    pub(super) early_rx: Option<DirectionKeys>,
}

pub(super) struct ConnDriver {
    pub(super) cid: u32,
    pub(super) is_client: bool,
    pub(super) mode: AdtpMode,
    pub(super) peer_addr: SocketAddr,
    pub(super) carrier: Arc<dyn PacketCarrier>,
    pub(super) paths: PathTable,
    pub(super) rx_path_id: u16,
    pub(super) inbound_tx_mp: Option<mpsc::UnboundedSender<InboundPkt>>,
    pub(super) carrier_factory: Option<CarrierFactory>,
    pub(super) new_carrier_tx: mpsc::UnboundedSender<NewClientCarrier>,
    pub(super) new_carrier_rx: mpsc::UnboundedReceiver<NewClientCarrier>,
    pub(super) hop_interval: Option<Duration>,
    pub(super) hop_ports: Option<HopPorts>,
    pub(super) last_hop_at: Instant,
    pub(super) last_dest_port: u16,
    pub(super) tx_keys: DirectionKeys,
    pub(super) rx_keys: DirectionKeys,
    pub(super) early_rx: Option<DirectionKeys>,
    pub(super) mux: StreamMuxer,
    pub(super) tx_notify: Arc<Notify>,
    pub(super) arq: ArqSender,
    pub(super) ack_rx: AckReceiver,
    pub(super) replay_win: PacketReplayWindow,
    pub(super) pacer: CappedPacer,
    pub(super) pacer_deadline: Option<Instant>,
    pub(super) ctrl: ModeController,
    pub(super) ctrl_queue: VecDeque<Frame>,
    pub(super) retransmit_queue: VecDeque<(Frame, u8)>,
    pub(super) pending_repairs: VecDeque<crate::fec::FecRepair>,
    pub(super) repair_stagger_at: Option<Instant>,
    pub(super) datagram_queue: VecDeque<Bytes>,
    pub(super) stats: Arc<RwLock<ConnectionStats>>,
    pub(super) keepalive: Duration,
    pub(super) idle_timeout: Duration,
    pub(super) current_mtu: u16,
    pub(super) max_mtu: u16,
    /// Base MTU the connection started with; PMTUD falls back to it on a suspected blackhole.
    pub(super) initial_mtu: u16,
    pub(super) mtu_blackhole_losses: u32,
    pub(super) last_pmtud_probe: Instant,
    pub(super) pmtud_probe_pn: Option<(u64, u16)>,
    pub(super) last_activity: Instant,
    pub(super) last_send: Instant,
    pub(super) largest_rx_pn: u64,
    pub(super) spin_bit: bool,
    pub(super) peer_spin: bool,
    pub(super) closed: bool,
    pub(super) close_reason: &'static str,
    pub(super) liveness: Option<Liveness>,
    pub(super) datagram_tx: mpsc::Sender<Bytes>,
    pub(super) on_close: Option<Box<dyn FnOnce(u32) + Send>>,
    pub(super) path_cache: Option<Arc<PathProfileCache>>,
    pub(super) path_cache_hit: bool,
    pub(super) retx_generation: Option<u64>,
    pub(super) rx_sampler: Option<RxSampler>,
    /// Active Warm-Start Resume lease (`Arc::strong_count == 2` while resuming); released
    /// immediately once `!cc.is_resuming()` so concurrent pool connections can Warm-Start.
    pub(super) retx_peak: Option<Arc<crate::cc::RetxPath>>,
    /// ABA-safe identity token for the resumed peak (does NOT bump `strong_count`); kept
    /// alive after `retx_peak` release so `PeakProbe` decline confirmation 2+ RTTs later
    /// can still downgrade the stale peak in `PathProfileCache`.
    pub(super) retx_peak_weak: Option<Weak<crate::cc::RetxPath>>,
    pub(super) retx_resumed_rate: u64,
    pub(super) retx_resumed_reverse: bool,
    pub(super) retx_rtt_window_start: Instant,
    pub(super) retx_rtt_count: u64,
    pub(super) last_retx_save_rtt: u64,
    pub(super) peer_ip_migrated: bool,
    pub(super) last_cache_save_rtt: u64,
    pub(super) last_saved_samples_rtts: u64,
    pub(super) ack_echo_left: u8,
    pub(super) last_rx_ack_eliciting_at: Option<Instant>,
    // Local telemetry counters flushed in batches inside `sync_stats()` to avoid
    // per-packet `RwLock::write()` contention on the TX/RX hot path.
    pub(super) packets_sent: u64,
    pub(super) packets_recv: u64,
    pub(super) fec_recovered: u64,
    pub(super) retransmissions: u64,
    pub(super) fec_frames_rejected: u64,
    pub(super) last_stats_sync: Instant,
    pub(super) stats_dirty: bool,
    // Reusable scratch buffers eliminating per-packet heap allocations on TX.
    pub(super) tx_plain_buf: Vec<u8>,
    pub(super) tx_wire_buf: Vec<u8>,
    pub(super) tx_tmp_buf: Vec<u8>,
    pub(super) batch: Vec<SentPacket>,
    pub(super) batch_wire: Vec<u8>,
    pub(super) batch_enabled: bool,
}

impl ConnDriver {
    pub(super) fn new(p: ConnInitParams) -> Self {
        let now = Instant::now();
        let assumed_link_mtu = if p.mtu_cfg.max <= 1500 {
            1500
        } else {
            usize::from(p.mtu_cfg.max) + 64
        };
        let carrier_max_mtu = (p
            .carrier
            .max_inner_payload(assumed_link_mtu, p.peer_addr.is_ipv6())
            .clamp(1200, u16::MAX as usize)) as u16;
        let effective_max_mtu = p.mtu_cfg.max.min(carrier_max_mtu);
        let effective_initial_mtu = p.mtu_cfg.initial.min(effective_max_mtu);
        let max_payload = usize::from(effective_initial_mtu)
            .saturating_sub(BASE_HDR_LEN + p.tx_keys.suite.tag_len());
        let mut ctrl = match p.mode {
            AdtpMode::Fec => ModeController::new_fec(
                p.dial,
                max_payload,
                p.fec_cfg.policy,
                p.fec_cfg.max_window.min(p.perf.fec_max_window),
                p.fec_cfg.fixed_redundancy_bps,
                (
                    p.fec_cfg.recovery,
                    f64::from(p.fec_cfg.overhead_price_milli) / 1000.0,
                    p.fec_cfg.exogenous_delay_filter,
                ),
                p.perf.gf256_fec,
                now,
            ),
            AdtpMode::Retransmit => ModeController::new_retransmit(
                p.cc_cfg.algo,
                p.cc_cfg.up_bps,
                p.cc_cfg.guard_delay_ms,
                p.cc_cfg.ml_startup,
            ),
        };
        // Set the local policy before either controller consumes path history.
        match &mut ctrl {
            ModeController::Fec { optimizer, .. } => {
                optimizer.lab_is_client = p.is_client;
                optimizer.configure_startup(p.startup, p.startup_overrides);
            }
            ModeController::Retransmit { cc, .. } => {
                cc.configure_startup(p.startup, p.startup_overrides);
            }
        }
        // Each mode uses its own history within the shared cache capacity.
        let mut path_cache_hit = false;
        let mut retx_generation = None;
        let mut retx_peak = None;
        let mut retx_peak_weak = None;
        let mut retx_resumed_rate = 0u64;
        let mut retx_resumed_reverse = false;
        if let ModeController::Retransmit {
            cc,
            cc_algo: CcAlgo::Bbr3,
        } = &mut ctrl
            && p.cc_cfg.warm_start
            && let Some(cache) = &p.path_cache
            && cache.capacity() > 0
        {
            let generation = calibox_transport::net::network_generation();
            retx_generation = Some(generation);
            if let Some(path) = cache.borrow_retx(p.peer_addr.ip(), generation)
                && (!path.reverse || p.cc_cfg.rx_warm_start)
                && cc.resume(*path)
            {
                path_cache_hit = true;
                retx_peak_weak = Some(Arc::downgrade(&path));
                retx_resumed_rate = path.rate;
                retx_resumed_reverse = path.reverse;
                retx_peak = Some(path);
            }
        }
        if let ModeController::Fec {
            ref mut optimizer,
            ref mut fec_enc,
            fec_policy,
            ref mut last_redundancy_bps,
            ..
        } = ctrl
            && let Some(ref cache) = p.path_cache
            && cache.resume_fec(p.peer_addr.ip(), optimizer)
        {
            path_cache_hit = true;
            if fec_policy == FecPolicy::Auto && optimizer.y() > 0.0 {
                let target_bps = (optimizer.y() * 10_000.0).round().clamp(0.0, 6500.0) as u16;
                if target_bps > 0 {
                    *last_redundancy_bps = target_bps;
                    fec_enc.set_redundancy(target_bps);
                }
            }
        }
        let fec_grace = match p.mode {
            AdtpMode::Fec => Duration::ZERO, // Starts 0 on clean link; raised dynamically when y > 0
            AdtpMode::Retransmit => Duration::ZERO,
        };
        let (mut mux, tx_notify, opened) = match p.opened {
            Some(mut o) => {
                o.mux
                    .update_peer_windows(p.peer_caps.max_data, p.peer_caps.max_stream_data);
                let early = (o.sent, o.refused, o.datagrams, o.next_pn);
                (o.mux, o.tx_notify, Some(early))
            }
            None => {
                let tx_notify = Arc::new(Notify::new());
                let mux = StreamMuxer::new(
                    p.is_client,
                    p.perf.conn_window as u64,
                    p.peer_caps.max_data,
                    p.perf.stream_window as u64,
                    p.peer_caps.max_stream_data,
                    Arc::clone(&tx_notify),
                    p.accept_stream_tx,
                );
                (mux, tx_notify, None)
            }
        };
        mux.set_stream_limits(p.local_max_streams, p.peer_caps.max_streams);
        let (new_carrier_tx, new_carrier_rx) = mpsc::unbounded_channel();
        let (allowed_max, desired_active) = if p.is_client {
            let max_p = usize::from(
                p.target_sockets
                    .saturating_add(u8::from(p.hop_interval.is_some()))
                    .min(p.peer_caps.max_paths)
                    .clamp(1, 8),
            );
            let want = usize::from(p.target_sockets.min(p.peer_caps.max_paths).clamp(1, 8));
            (max_p, want)
        } else {
            let max_p = usize::from(p.local_max_paths.min(p.peer_caps.max_paths).clamp(1, 8));
            let want = usize::from(p.peer_caps.target_sockets.clamp(1, 8)).min(max_p);
            (max_p, want)
        };
        let paths = PathTable::new(
            p.is_client,
            p.peer_addr,
            Arc::clone(&p.carrier),
            p.initial_stop_tx,
            allowed_max,
            desired_active,
            now,
        );
        let last_dest_port = p.peer_addr.port();
        let mut drv = Self {
            cid: p.cid,
            is_client: p.is_client,
            mode: p.mode,
            peer_addr: p.peer_addr,
            batch_enabled: p.carrier.supports_segments(),
            carrier: p.carrier,
            paths,
            rx_path_id: 0,
            inbound_tx_mp: p.inbound_tx_mp,
            carrier_factory: p.carrier_factory,
            new_carrier_tx,
            new_carrier_rx,
            hop_interval: p.hop_interval,
            hop_ports: p.hop_ports,
            last_hop_at: now,
            last_dest_port,
            tx_keys: p.tx_keys,
            rx_keys: p.rx_keys,
            early_rx: p.early_rx,
            mux,
            tx_notify,
            arq: ArqSender::new(fec_grace),
            ack_rx: AckReceiver::new(p.perf.replay_window_packets),
            replay_win: PacketReplayWindow::new(p.perf.replay_window_packets),
            pacer: CappedPacer::new(24 * 1024, p.rate_cap),
            pacer_deadline: None,
            ctrl,
            ctrl_queue: VecDeque::new(),
            retransmit_queue: VecDeque::new(),
            pending_repairs: VecDeque::new(),
            repair_stagger_at: None,
            datagram_queue: VecDeque::new(),
            stats: p.stats,
            keepalive: p.keepalive,
            idle_timeout: p.idle_timeout,
            current_mtu: effective_initial_mtu,
            max_mtu: effective_max_mtu,
            initial_mtu: effective_initial_mtu,
            mtu_blackhole_losses: 0,
            last_pmtud_probe: now,
            pmtud_probe_pn: None,
            last_activity: now,
            last_send: now,
            largest_rx_pn: 0,
            spin_bit: false,
            peer_spin: false,
            closed: false,
            close_reason: "closed",
            liveness: None,
            datagram_tx: p.datagram_tx,
            on_close: p.on_close,
            path_cache: p.path_cache,
            path_cache_hit,
            retx_generation,
            rx_sampler: (retx_generation.is_some() && p.cc_cfg.rx_warm_start)
                .then(RxSampler::default),
            retx_peak,
            retx_peak_weak,
            retx_resumed_rate,
            retx_resumed_reverse,
            retx_rtt_window_start: now,
            retx_rtt_count: 0,
            last_retx_save_rtt: 0,
            peer_ip_migrated: false,
            last_cache_save_rtt: 0,
            last_saved_samples_rtts: 0,
            ack_echo_left: 0,
            last_rx_ack_eliciting_at: None,
            packets_sent: 0,
            packets_recv: 0,
            fec_recovered: 0,
            retransmissions: 0,
            fec_frames_rejected: 0,
            last_stats_sync: now,
            stats_dirty: false,
            tx_plain_buf: Vec::with_capacity(usize::from(p.mtu_cfg.max).max(1500)),
            tx_wire_buf: Vec::with_capacity(usize::from(p.mtu_cfg.max).max(1500) + 32),
            tx_tmp_buf: Vec::with_capacity(256),
            batch: Vec::new(),
            batch_wire: Vec::new(),
        };
        if let Some((sent, refused, datagrams, next_pn)) = opened {
            drv.arq.start_at_pn(next_pn);
            for packet in sent {
                let sent_at = packet.sent_at;
                drv.record_sent_at(packet, true, true, u64::MAX, sent_at);
            }
            drv.arq.restart_tlp(now);
            drv.requeue_unsent(refused, 0);
            drv.datagram_queue.extend(datagrams);
        }
        drv.liveness = p.doubt.map(Liveness::new);
        for f in p.initial_frames_in {
            drv.handle_frame(f, now);
        }
        if drv.is_client && drv.paths.is_enabled() && drv.paths.desired_active > 1 {
            let extra = drv.paths.desired_active - 1;
            for _ in 0..extra {
                drv.spawn_extra_carrier(false);
            }
        }
        drv.sync_stats();
        drv
    }

    fn next_dest_addr(&mut self) -> SocketAddr {
        if let Some(ref hp) = self.hop_ports {
            let port = hp.pick_different(self.last_dest_port);
            self.last_dest_port = port;
            SocketAddr::new(self.peer_addr.ip(), port)
        } else {
            self.peer_addr
        }
    }

    fn spawn_extra_carrier(&mut self, retire_oldest: bool) {
        let Some(factory) = self.carrier_factory.clone() else {
            return;
        };
        let dst = self.next_dest_addr();
        let tx = self.new_carrier_tx.clone();
        let cid = self.cid;
        tokio::spawn(async move {
            match factory(dst).await {
                Ok(carrier) => {
                    let _ = tx.send(NewClientCarrier {
                        peer_addr: dst,
                        carrier,
                        retire_oldest,
                    });
                }
                Err(e) => {
                    tracing::debug!(cid, dst = %dst, error = %e, "adtp extra carrier bind failed");
                }
            }
        });
    }

    pub(super) async fn send_path_action(&mut self, action: PathAction) {
        match action {
            PathAction::SendChallenge {
                path_id,
                peer_addr,
                carrier,
                data,
            } => {
                self.tx_plain_buf.clear();
                Frame::PathChallenge { data }.encode(&mut self.tx_plain_buf);
                let pn = self.arq.alloc_pn();
                let flags = FLAG_ACK_ELICITING | if self.spin_bit { FLAG_SPIN } else { 0 };
                if seal_short_packet_into(
                    &self.tx_keys,
                    self.cid,
                    pn,
                    flags,
                    &self.tx_plain_buf,
                    &mut self.tx_wire_buf,
                )
                .is_ok()
                {
                    let wire_len = self.tx_wire_buf.len();
                    if !self.paths.allow_ctrl_tx(path_id, wire_len) {
                        return;
                    }
                    if send_carrier_packet(&carrier, peer_addr, &self.tx_wire_buf)
                        .await
                        .is_ok()
                    {
                        self.packets_sent += 1;
                    }
                }
            }
            PathAction::SendAbandon {
                path_id: _,
                peer_addr,
                carrier,
            } => {
                self.tx_plain_buf.clear();
                Frame::PathAbandon.encode(&mut self.tx_plain_buf);
                let pn = self.arq.alloc_pn();
                let flags = if self.spin_bit { FLAG_SPIN } else { 0 };
                if seal_short_packet_into(
                    &self.tx_keys,
                    self.cid,
                    pn,
                    flags,
                    &self.tx_plain_buf,
                    &mut self.tx_wire_buf,
                )
                .is_ok()
                    && send_carrier_packet(&carrier, peer_addr, &self.tx_wire_buf)
                        .await
                        .is_ok()
                {
                    self.packets_sent += 1;
                }
            }
        }
    }

    pub(super) async fn flush_path_ctrl(&mut self) {
        while let Some((path_id, peer_addr, carrier, frame)) = self.paths.pending_ctrl.pop_front() {
            self.tx_plain_buf.clear();
            frame.encode(&mut self.tx_plain_buf);
            let pn = self.arq.alloc_pn();
            let mut flags = if self.spin_bit { FLAG_SPIN } else { 0 };
            if frame.is_ack_eliciting() {
                flags |= FLAG_ACK_ELICITING;
            }
            if seal_short_packet_into(
                &self.tx_keys,
                self.cid,
                pn,
                flags,
                &self.tx_plain_buf,
                &mut self.tx_wire_buf,
            )
            .is_ok()
            {
                let wire_len = self.tx_wire_buf.len();
                if !self.paths.allow_ctrl_tx(path_id, wire_len) {
                    continue;
                }
                if send_carrier_packet(&carrier, peer_addr, &self.tx_wire_buf)
                    .await
                    .is_ok()
                {
                    self.packets_sent += 1;
                }
            }
        }
    }

    pub(super) fn max_frame_budget(&self) -> usize {
        usize::from(self.current_mtu)
            .saturating_sub(BASE_HDR_LEN + self.tx_keys.suite.tag_len())
            .max(256)
    }

    /// Room for frames in a protected packet. Its number, and all of it as a repair symbol,
    /// must fit a packet as well.
    pub(super) fn protected_budget(&self) -> usize {
        const NUMBER: usize = 1 + 8;
        const REPAIR: usize = 1 + 8 + 1 + 2 + 2 + 2 + 4;
        self.max_frame_budget() - NUMBER - REPAIR
    }

    /// Whether every packet with data gets covered by repairs.
    pub(super) fn protects(&self) -> bool {
        matches!(&self.ctrl, ModeController::Fec { fec_enc, .. } if fec_enc.active())
    }

    pub(super) fn auto_fec_enabled(&self) -> bool {
        matches!(
            &self.ctrl,
            ModeController::Fec {
                fec_policy: FecPolicy::Auto,
                ..
            }
        )
    }

    pub(super) fn take_fec_feedback_frame(&mut self, now: Instant) -> Option<Frame> {
        if let ModeController::Fec { fec_dec, .. } = &mut self.ctrl {
            let min_iv = Duration::from_micros((self.arq.rtt.srtt_us / 8).clamp(8_000, 20_000));
            fec_dec
                .take_feedback_at(now, min_iv)
                .map(|(first_sn, len, needed)| Frame::FecFeedback {
                    first_sn,
                    len,
                    needed,
                })
        } else {
            None
        }
    }

    fn fec_tail_at(&self) -> Option<Instant> {
        let tail = match &self.ctrl {
            ModeController::Fec { fec_enc, .. } => fec_enc.tail_at(),
            ModeController::Retransmit { .. } => None,
        };
        let stagger = (!self.pending_repairs.is_empty())
            .then_some(self.repair_stagger_at)
            .flatten();
        match (tail, stagger) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (a, b) => a.or(b),
        }
    }

    /// Queue what must be sent again from a lost packet.
    pub(super) fn recover_lost(&mut self, frames: Vec<Frame>, next_gen: u8) {
        let rgen = next_gen.clamp(1, 15);
        for f in frames {
            match f {
                Frame::Datagram { .. }
                | Frame::Padding
                | Frame::Ping
                | Frame::RetxAck { .. }
                | Frame::FecAck { .. }
                | Frame::FecRepair(_)
                | Frame::FecSource { .. }
                | Frame::FecFeedback { .. } => {}
                f => {
                    self.retransmit_queue.push_back((f, rgen));
                    self.retransmissions += 1;
                }
            }
        }
    }

    /// Persist the current learned path profile to `path_cache` for `ip` if valid.
    pub(super) fn save_path_profile(&mut self, ip: std::net::IpAddr) {
        if let ModeController::Fec { ref optimizer, .. } = self.ctrl
            && let Some(ref cache) = self.path_cache
        {
            cache.save_fec_with_delta(ip, optimizer, &mut self.last_saved_samples_rtts);
        } else if let ModeController::Retransmit { cc, .. } = &self.ctrl
            && let Some(generation) = self.retx_generation
            && let Some(cache) = &self.path_cache
            && let Some(path) = cc
                .learned_path()
                .or_else(|| self.rx_sampler.as_ref()?.hint(&self.arq.rtt))
            && generation == calibox_transport::net::network_generation()
        {
            let confirmed = if cc.confirmed_decline() {
                self.retx_peak_weak.as_ref()
            } else {
                None
            };
            cache.put_retx(ip, generation, path, confirmed);
        }
    }

    /// Update `peer_addr` on active/passive migration, guarding `PathProfileCache` against
    /// poisoning the new IP with metrics learned on the old IP.
    pub(super) fn update_peer_addr(&mut self, new_peer: SocketAddr) {
        let old_ip = self.peer_addr.ip();
        if new_peer.ip() != old_ip {
            if !self.peer_ip_migrated {
                self.save_path_profile(old_ip);
            }
            self.peer_ip_migrated = true;
            self.retx_peak = None;
            self.retx_peak_weak = None;
            self.rx_sampler = None;
            if let ModeController::Retransmit { cc, .. } = &mut self.ctrl {
                cc.cancel_resume();
                cc.set_ml_startup(false);
            }
            // The MTU discovered on the old path says nothing about the new one.
            self.fallback_to_initial_mtu(Instant::now());
        }
        self.peer_addr = new_peer;
        self.paths.update_single_peer_addr(new_peer);
    }

    /// Drop back to the base MTU and restart discovery (path MTU shrank or path changed).
    pub(super) fn fallback_to_initial_mtu(&mut self, now: Instant) {
        self.mtu_blackhole_losses = 0;
        self.pmtud_probe_pn = None;
        self.last_pmtud_probe = now;
        if self.current_mtu > self.initial_mtu {
            tracing::debug!(
                cid = self.cid,
                from = self.current_mtu,
                to = self.initial_mtu,
                "adtp path MTU fallback"
            );
            self.current_mtu = self.initial_mtu;
        }
    }

    /// Track losses of packets larger than the base MTU. A run of them with no such packet
    /// getting through means the larger MTU stopped working (PMTU blackhole).
    pub(super) fn note_large_packet_loss(&mut self, wire_bytes: usize, now: Instant) {
        if self.current_mtu <= self.initial_mtu || wire_bytes <= usize::from(self.initial_mtu) {
            return;
        }
        self.mtu_blackhole_losses += 1;
        if self.mtu_blackhole_losses >= MTU_BLACKHOLE_LOSSES {
            self.fallback_to_initial_mtu(now);
        }
    }

    /// React to a failed carrier send. `EMSGSIZE` means the local path cannot carry the
    /// current packet size at all, so shrink immediately instead of waiting for loss.
    pub(super) fn on_send_error(&mut self, e: &std::io::Error, now: Instant) {
        if is_msg_too_big(e) {
            self.fallback_to_initial_mtu(now);
        }
        tracing::debug!(cid = self.cid, error = %e, "adtp carrier send failed");
    }

    /// Put frames taken out of the queues / mux back after their packet could not be sealed
    /// or handed to the carrier. Stream offsets already advanced, so reliable frames go to
    /// the front of the retransmit queue (they carry explicit offsets); datagrams go back to
    /// their queue; ACK / PING / PADDING are regenerated on demand and can be dropped.
    pub(super) fn requeue_unsent(&mut self, frames: Vec<Frame>, retx_gen: u8) {
        let rgen = if retx_gen > 0 { retx_gen } else { 1 };
        for f in frames.into_iter().rev() {
            match f {
                Frame::Datagram { data } => self.datagram_queue.push_front(data),
                Frame::Padding
                | Frame::Ping
                | Frame::RetxAck { .. }
                | Frame::FecAck { .. }
                | Frame::FecRepair(_)
                | Frame::FecSource { .. }
                | Frame::FecFeedback { .. } => {}
                other => self.retransmit_queue.push_front((other, rgen)),
            }
        }
    }

    pub(super) async fn run(
        mut self,
        mut inbound_rx: mpsc::UnboundedReceiver<InboundPkt>,
        mut cmd_rx: mpsc::UnboundedReceiver<ConnCommand>,
    ) {
        let mut tick = tokio::time::interval(Duration::from_millis(5));
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        let mut cmd_closed = false;

        loop {
            if self.closed {
                self.flush_ctrl_only().await;
                break;
            }
            // Flush outbound packets whenever possible
            self.flush_tx().await;
            let fec_tail = self.fec_tail_at();

            tokio::select! {
                biased;
                maybe_pkt = inbound_rx.recv() => {
                    match maybe_pkt {
                        Some(pkt) => {
                            self.on_raw_packet(pkt).await;
                            while let Ok(pkt2) = inbound_rx.try_recv() {
                                self.on_raw_packet(pkt2).await;
                                if self.closed { break; }
                                if self.packets_recv <= 80
                                    && self.ack_rx.ack_eliciting_since_ack() >= 2
                                    && let Some(ack) = self.build_ack_frame(Instant::now())
                                {
                                    self.ctrl_queue.push_back(ack);
                                    self.flush_ctrl_only().await;
                                }
                            }
                            self.flush_path_ctrl().await;
                            self.sync_stats_throttled(Instant::now());
                        }
                        None => break,
                    }
                }
                maybe_new = self.new_carrier_rx.recv() => {
                    if let Some(new_c) = maybe_new
                        && let Some(ref inbound_tx) = self.inbound_tx_mp
                    {
                        let local_id = self.paths.alloc_local_id();
                        let (stop_tx, stop_rx) = watch::channel(false);
                        spawn_client_rx_loop(
                            Arc::clone(&new_c.carrier),
                            local_id,
                            self.cid,
                            inbound_tx.clone(),
                            stop_rx,
                        );
                        let mut token = [0u8; 8];
                        rand::thread_rng().fill_bytes(&mut token);
                        if let Some(action) = self.paths.add_client_validating(
                            local_id,
                            new_c.peer_addr,
                            new_c.carrier,
                            Some(stop_tx),
                            token,
                            new_c.retire_oldest,
                            Instant::now(),
                        ) {
                            self.send_path_action(action).await;
                        }
                    }
                }
                maybe_cmd = cmd_rx.recv(), if !cmd_closed => {
                    match maybe_cmd {
                        Some(cmd) => self.handle_command(cmd),
                        None => cmd_closed = true,
                    }
                }
                _ = self.tx_notify.notified() => {}
                _ = async {
                    if let Some(dl) = self.pacer_deadline {
                        tokio::time::sleep_until(dl).await;
                    }
                }, if self.pacer_deadline.is_some() => {
                    self.pacer_deadline = None;
                }
                _ = async {
                    if let Some(at) = fec_tail {
                        tokio::time::sleep_until(at).await;
                    }
                }, if fec_tail.is_some() => {}
                _ = tick.tick() => {
                    self.on_timer().await;
                }
            }
        }

        // Persist learned per-IP path profile on connection close for future warm-starts,
        // unless the peer IP migrated mid-connection (avoiding cross-IP cache poisoning).
        if !self.peer_ip_migrated {
            self.save_path_profile(self.peer_addr.ip());
        }

        self.paths.stop_all();
        self.sync_stats();
        self.mux.close_all(self.close_reason);
        if let Some(cb) = self.on_close.take() {
            cb(self.cid);
        }
    }

    pub(super) fn handle_command(&mut self, cmd: ConnCommand) {
        match cmd {
            ConnCommand::OpenStream { reply } => {
                if self.mux.local_stream_limit_reached() {
                    let _ = reply.send(Err(AdtpError::StreamLimit));
                    return;
                }
                let s = self.mux.open_stream();
                self.stats.write().unwrap().active_streams = self.mux.active_stream_count();
                let _ = reply.send(Ok(s));
            }
            ConnCommand::SendDatagram(data) => {
                self.datagram_queue.push_back(data);
            }
            ConnCommand::SetDial(dial) => {
                if let ModeController::Fec {
                    optimizer,
                    dial_seq,
                    ..
                } = &mut self.ctrl
                {
                    optimizer.set_dial(dial);
                    *dial_seq = dial_seq.wrapping_add(1).max(1);
                    self.ctrl_queue.push_back(Frame::DialUpdate {
                        seq: *dial_seq,
                        dial,
                    });
                    self.sync_stats();
                }
            }
            ConnCommand::MigratePeer(new_peer) => {
                self.update_peer_addr(new_peer);
                let mut token = [0u8; 8];
                rand::thread_rng().fill_bytes(&mut token);
                self.ctrl_queue
                    .push_back(Frame::PathChallenge { data: token });
                self.sync_stats();
            }
            ConnCommand::Probe => self.ctrl_queue.push_back(Frame::Ping),
            ConnCommand::Abandon(reason) => {
                self.ctrl_queue.clear();
                self.close_reason = reason;
                self.closed = true;
            }
            ConnCommand::Close { code, reason } => {
                self.ctrl_queue.push_back(Frame::Close {
                    error_code: code,
                    reason,
                });
                self.closed = true;
            }
        }
    }

    async fn on_timer(&mut self) {
        let now = Instant::now();
        if now.saturating_duration_since(self.last_activity) >= self.idle_timeout {
            self.close_reason = "idle timeout";
            self.closed = true;
            return;
        }
        let patience = patience(&self.arq.rtt);
        if self
            .liveness
            .as_mut()
            .is_some_and(|l| l.tick(now, patience))
        {
            self.ctrl_queue.push_back(Frame::Ping);
        }
        // TLP / PTO tail-loss check
        if let Some(probes) = self.arq.check_tlp_timeout(now) {
            if let ModeController::Retransmit { cc, .. } = &mut self.ctrl {
                cc.cancel_resume();
                self.retx_peak = None;
            }
            for pkt in probes {
                if !pkt.is_pmtud_probe {
                    self.note_large_packet_loss(pkt.bytes, now);
                }
                self.recover_lost(pkt.frames, pkt.retx_gen.saturating_add(1));
            }
        }
        // Delayed ACK flush
        if self.ack_rx.has_pending_ack()
            && let Some(ack) = self.build_ack_frame(now)
        {
            if let Some(fb) = self.take_fec_feedback_frame(now) {
                self.ctrl_queue.push_back(fb);
            }
            self.ctrl_queue.push_back(ack);
        } else if self.ack_echo_left > 0
            && let Some(last_rx) = self.last_rx_ack_eliciting_at
            && now.saturating_duration_since(last_rx) >= Duration::from_millis(12)
        {
            self.ack_echo_left -= 1;
            self.last_rx_ack_eliciting_at = Some(now);
            let (d_avg, d_p95) = self.arq.rtt.measured_avg_p95_us();
            if let Some(ack) = self
                .ack_rx
                .build_echo_ack(d_avg, d_p95, self.mode.is_fec(), now)
            {
                self.ctrl_queue.push_back(ack);
            }
        }
        // Keepalive PING
        if now.saturating_duration_since(self.last_send) >= self.keepalive {
            self.ctrl_queue.push_back(Frame::Ping);
        }
        // DPLPMTUD via PING + PADDING (every 10s if current_mtu < max_mtu).
        // Expire unacknowledged tail PMTUD probes after 5s so lost tail probes reaped by TLP
        // never block future MTU discovery.
        if self.pmtud_probe_pn.is_some()
            && now.saturating_duration_since(self.last_pmtud_probe) >= Duration::from_secs(5)
        {
            self.pmtud_probe_pn = None;
        }
        if self.current_mtu < self.max_mtu
            && self.pmtud_probe_pn.is_none()
            && now.saturating_duration_since(self.last_pmtud_probe) >= Duration::from_secs(10)
        {
            self.last_pmtud_probe = now;
            let probe_mtu = (self.current_mtu + 40).min(self.max_mtu);
            let target_payload =
                usize::from(probe_mtu).saturating_sub(BASE_HDR_LEN + self.tx_keys.suite.tag_len());
            let probe_plain = encode_pmtud_ping_padding(target_payload);
            let pn = self.arq.alloc_pn();
            let flags = FLAG_ACK_ELICITING | if self.spin_bit { FLAG_SPIN } else { 0 };
            if seal_short_packet_into(
                &self.tx_keys,
                self.cid,
                pn,
                flags,
                &probe_plain,
                &mut self.tx_wire_buf,
            )
            .is_ok()
            {
                let wire_len = self.tx_wire_buf.len();
                let route = self.paths.primary_route();
                match send_carrier_packet(&route.carrier, route.peer_addr, &self.tx_wire_buf).await
                {
                    Ok(()) => {
                        self.arq.on_packet_sent(SentPacket {
                            pn,
                            sent_at: now,
                            bytes: wire_len,
                            ack_eliciting: true,
                            is_pmtud_probe: true,
                            is_fec_repair: false,
                            retx_gen: 0,
                            path_id: route.path_id,
                            frames: vec![Frame::Ping],
                        });
                        self.pmtud_probe_pn = Some((pn, probe_mtu));
                        // Not `last_send`: a probe may be too large to arrive, so it must not
                        // replace the keepalive.
                        self.packets_sent += 1;
                    }
                    Err(e) => {
                        // Nothing left the host: do not track the probe. `EMSGSIZE` is a
                        // definite local answer that this size cannot be sent, so stop probing above the current MTU.
                        if is_msg_too_big(&e) {
                            self.max_mtu = self.current_mtu;
                        }
                        tracing::debug!(cid = self.cid, error = %e, "adtp PMTUD probe send failed");
                    }
                }
            }
        }
        if self.paths.is_enabled() {
            let (actions, retired) =
                self.paths
                    .on_timer(self.arq.rtt.srtt_us, self.arq.rtt.pto(), now);
            for pid in retired {
                self.arq.forget_path(pid);
            }
            for action in actions {
                self.send_path_action(action).await;
            }
            if self.is_client {
                if self.paths.total_live_count() < self.paths.desired_active {
                    self.spawn_extra_carrier(false);
                } else if let Some(hop_iv) = self.hop_interval
                    && now.saturating_duration_since(self.last_hop_at) >= hop_iv
                    && !self.paths.has_validating_hop()
                {
                    self.last_hop_at = now;
                    self.spawn_extra_carrier(true);
                }
            }
        }
        self.mux.gc_closed_streams();
        let budget = self.max_frame_budget();
        let cwnd = self.ctrl.cwnd_bytes().max((budget * 4) as u64);
        if self.arq.bytes_in_flight < cwnd
            && self.ctrl_queue.is_empty()
            && self.pending_repairs.is_empty()
            && self.retransmit_queue.is_empty()
            && self.datagram_queue.is_empty()
            && !self.mux.has_sendable_data()
            && self.pacer_deadline.is_none()
        {
            self.arq.mark_app_limited();
        }
        self.sync_stats();
    }

    pub(super) fn build_ack_frame(&mut self, now: Instant) -> Option<Frame> {
        match &mut self.ctrl {
            ModeController::Retransmit { .. } => self.ack_rx.build_retx_ack(now),
            ModeController::Fec {
                fec_dec,
                last_unrec_count,
                ..
            } => {
                let (d_avg, d_p95) = self.arq.rtt.measured_avg_p95_us();
                let unrec = fec_dec.unrecoverable_count;
                let deficit = unrec.saturating_sub(*last_unrec_count).min(u16::MAX as u64) as u16;
                *last_unrec_count = unrec;
                self.ack_rx.build_fec_ack(d_avg, d_p95, deficit, now)
            }
        }
    }

    #[inline]
    pub(super) fn sync_stats_throttled(&mut self, now: Instant) {
        if now.saturating_duration_since(self.last_stats_sync) >= Duration::from_millis(2) {
            self.sync_stats();
        } else {
            self.stats_dirty = true;
        }
    }

    pub(super) fn sync_stats(&mut self) {
        self.last_stats_sync = Instant::now();
        self.stats_dirty = false;
        let mut st = self.stats.write().unwrap();
        st.srtt_us = self.arq.rtt.srtt_us;
        st.min_rtt_us = self.arq.rtt.min_rtt_us;
        let (d_avg, d_p95) = self.arq.rtt.window_avg_p95_us();
        st.d_avg_us = d_avg;
        st.d_p95_us = d_p95;
        st.current_mtu = self.current_mtu;
        st.cwnd_bytes = self.ctrl.cwnd_bytes();
        st.pacing_rate_bps = self.pacer.rate(self.ctrl.pacing_rate_bps());
        st.packets_sent = self.packets_sent;
        st.packets_recv = self.packets_recv;
        st.fec_recovered = self.fec_recovered;
        st.fec_recovered_peer = self.arq.total_fec_recovered;
        st.retransmissions = self.retransmissions;
        st.fec_frames_rejected = self.fec_frames_rejected;
        st.path_cache_hit = self.path_cache_hit;
        if self.retx_resumed_rate > 0 {
            st.warm_start_peak_bps = self.retx_resumed_rate;
            st.rx_warm_started = self.retx_resumed_reverse;
        }
        st.active_streams = self.mux.active_stream_count();
        st.peer_addr = self.peer_addr;
        st.active_paths = self.paths.active_count();
        st.path_switches = self.paths.path_switches;
        match &self.ctrl {
            ModeController::Fec {
                optimizer,
                last_redundancy_bps,
                ..
            } => {
                let d = optimizer.decision();
                st.dial = optimizer.dial();
                st.fec_allocated = true;
                st.fec_redundancy_bps = *last_redundancy_bps;
                if optimizer.resumed_full_rate {
                    st.startup_profile = "fec-full";
                }
                st.optimizer_x = d.x;
                st.optimizer_y = d.y;
                st.optimizer_utility = d.utility;
                st.cc_algo = None;
            }
            ModeController::Retransmit { cc_algo, cc } => {
                st.startup_profile = cc.startup_profile();
                st.fec_allocated = false;
                st.fec_redundancy_bps = 0;
                st.optimizer_x = 0.0;
                st.optimizer_y = 0.0;
                st.optimizer_utility = 0.0;
                st.cc_algo = Some(*cc_algo);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::carrier::CarrierFuture;
    use crate::cc::{INITIAL_CWND_BYTES, RetxPath};
    use crate::config::ClientConfig;
    use crate::config::{
        AdtpPerf, CongestionConfig, FecConfig, MtuConfig, Startup, StartupOverrides,
    };
    use crate::engine::types::client_capabilities;

    struct DummyCarrier;

    impl PacketCarrier for DummyCarrier {
        fn max_inner_payload(&self, link_mtu: usize, _is_ipv6: bool) -> usize {
            link_mtu.saturating_sub(28)
        }
        fn local_addr(&self) -> std::io::Result<SocketAddr> {
            Ok("127.0.0.1:40000".parse().unwrap())
        }
        fn send_inner<'a>(&'a self, _dst: SocketAddr, _packet: &'a [u8]) -> CarrierFuture<'a, ()> {
            Box::pin(async { Ok(()) })
        }
        fn recv_inner<'a>(&'a self, _buf: &'a mut [u8]) -> CarrierFuture<'a, (usize, SocketAddr)> {
            Box::pin(async { std::future::pending::<std::io::Result<(usize, SocketAddr)>>().await })
        }
    }

    fn make_retx_driver(
        peer: SocketAddr,
        cache: Arc<PathProfileCache>,
    ) -> (
        ConnDriver,
        mpsc::UnboundedReceiver<AdtpStream>,
        mpsc::Receiver<Bytes>,
    ) {
        let (accept_stream_tx, accept_stream_rx) = mpsc::unbounded_channel();
        let (datagram_tx, datagram_rx) = mpsc::channel(16);
        let stats = Arc::new(RwLock::new(ConnectionStats::default()));
        let mut cfg = ClientConfig::default();
        cfg.mode = AdtpMode::Retransmit;
        let drv = ConnDriver::new(ConnInitParams {
            cid: 3,
            is_client: true,
            mode: AdtpMode::Retransmit,
            dial: 0,
            peer_addr: peer,
            carrier: Arc::new(DummyCarrier),
            tx_keys: DirectionKeys::none(),
            rx_keys: DirectionKeys::none(),
            fec_cfg: FecConfig::default(),
            startup: Startup::Normal,
            startup_overrides: StartupOverrides::default(),
            cc_cfg: CongestionConfig::default(),
            mtu_cfg: MtuConfig::default(),
            perf: AdtpPerf::default(),
            peer_caps: client_capabilities(&cfg),
            keepalive: Duration::from_secs(15),
            idle_timeout: Duration::from_secs(120),
            initial_frames_in: Vec::new(),
            stats,
            accept_stream_tx,
            datagram_tx,
            local_max_streams: 64,
            on_close: None,
            path_cache: Some(cache),
            rate_cap: None,
            inbound_tx_mp: None,
            carrier_factory: None,
            initial_stop_tx: None,
            target_sockets: 1,
            hop_interval: None,
            hop_ports: None,
            local_max_paths: 8,
            doubt: None,
            opened: None,
            early_rx: None,
        });
        (drv, accept_stream_rx, datagram_rx)
    }

    #[test]
    fn retx_lease_releases_after_resume_while_peak_probe_still_downgrades_via_weak() {
        let peer: SocketAddr = "198.51.100.20:443".parse().unwrap();
        let ip = peer.ip();
        let generation = calibox_transport::net::network_generation();
        let cache = Arc::new(PathProfileCache::default());
        let start = Instant::now();
        cache.put_retx(
            ip,
            generation,
            RetxPath {
                reverse: false,
                rate: 12_000_000,
                rtt_us: 100_000,
                observed: start,
            },
            None,
        );

        let (mut drv, _s_rx, _d_rx) = make_retx_driver(peer, Arc::clone(&cache));
        assert!(drv.retx_peak.is_some());
        assert!(drv.retx_peak_weak.is_some());
        // While resuming, concurrent borrow is blocked.
        assert!(cache.borrow_retx(ip, generation).is_none());

        // Mark tx_started on rx_sampler and send enough bytes at peak rate so PeakProbe marks attempted.
        if let Some(rx) = &mut drv.rx_sampler {
            rx.tx_started = true;
        }
        let ModeController::Retransmit { cc, .. } = &mut drv.ctrl else {
            panic!("expected retransmit controller");
        };
        cc.on_packet_sent(INITIAL_CWND_BYTES, start);
        for ms in 1..=10 {
            cc.on_packet_sent(12_000, start + Duration::from_millis(ms));
        }

        // Send a packet and ACK it with 125ms RTT (high queueing delay = 25ms) so Resume cancels immediately!
        // First register a baseline RTT packet in ARQ so min_rtt = 100ms, then a queued packet with RTT = 135ms.
        let p0 = drv.arq.alloc_pn();
        drv.arq.on_packet_sent(SentPacket {
            pn: p0,
            sent_at: start,
            bytes: 400_000,
            ack_eliciting: true,
            is_pmtud_probe: false,
            is_fec_repair: false,
            retx_gen: 0,
            path_id: 0,
            frames: Vec::new(),
        });
        // Establish 100ms min_rtt and trigger Resume revert via loss (or delay).
        // Deliver RTT 1 at t = start + 100ms with 100ms min_rtt, then RTT 2 at start + 235ms (35ms queue).
        drv.arq.rtt.update(100_000, 0);
        // Packet 1 sent at start + 5ms, ACKed at start + 140ms -> RTT = 135ms, min_rtt = 100ms, queue = 35ms!
        let p1 = drv.arq.alloc_pn();
        drv.arq.on_packet_sent(SentPacket {
            pn: p1,
            sent_at: start + Duration::from_millis(5),
            bytes: 400_000,
            ack_eliciting: true,
            is_pmtud_probe: false,
            is_fec_repair: false,
            retx_gen: 0,
            path_id: 0,
            frames: Vec::new(),
        });
        drv.on_ack(
            p1,
            0,
            &[(p1, 1)],
            &[],
            0,
            0,
            0,
            start + Duration::from_millis(140),
        );

        // 1) Resume finished (reverted by 35ms queue): retx_peak Arc lease MUST be released NOW!
        assert!(
            drv.retx_peak.is_none(),
            "retx_peak lease must be released when Resume ends"
        );
        assert!(
            drv.retx_peak_weak.is_some(),
            "retx_peak_weak identity token must stay alive"
        );
        // Concurrent pool connection can IMMEDIATELY borrow_retx!
        let concurrent_lease = cache
            .borrow_retx(ip, generation)
            .expect("concurrent borrow_retx must succeed once Resume completes");
        assert_eq!(concurrent_lease.rate, 12_000_000);
        drop(concurrent_lease);

        // sync_stats still reports the warm-start peak after lease release.
        drv.sync_stats();
        assert_eq!(drv.stats.read().unwrap().warm_start_peak_bps, 12_000_000);

        // 2) 2+ RTTs AFTER lease release: second bulk pressured window confirms decline via PeakProbe
        //    and downgrades the cached peak using `retx_peak_weak`!
        let p2 = drv.arq.alloc_pn();
        drv.arq.on_packet_sent(SentPacket {
            pn: p2,
            sent_at: start + Duration::from_millis(140),
            bytes: 400_000,
            ack_eliciting: true,
            is_pmtud_probe: false,
            is_fec_repair: false,
            retx_gen: 0,
            path_id: 0,
            frames: Vec::new(),
        });
        drv.on_ack(
            p2,
            0,
            &[(p2, 1)],
            &[],
            0,
            0,
            0,
            start + Duration::from_millis(275),
        );

        let downgraded = cache.borrow_retx(ip, generation).unwrap();
        assert!(
            downgraded.rate < 6_000_000,
            "PeakProbe decline confirmation after lease release must downgrade cache via retx_peak_weak, got {}",
            downgraded.rate
        );
    }

    #[test]
    fn resent_window_update_does_not_start_data() {
        let cache = Arc::new(PathProfileCache::default());
        let (mut drv, _s_rx, _d_rx) = make_retx_driver("198.51.100.31:443".parse().unwrap(), cache);
        for (has_new_data, started) in [(false, false), (true, true), (false, true)] {
            let packet = SentPacket {
                pn: drv.arq.alloc_pn(),
                sent_at: Instant::now(),
                bytes: 100,
                ack_eliciting: true,
                is_pmtud_probe: false,
                is_fec_repair: false,
                retx_gen: 0,
                path_id: 0,
                frames: Vec::new(),
            };
            drv.record_sent(packet, true, has_new_data, u64::MAX);
            assert_eq!(drv.rx_sampler.as_ref().unwrap().tx_started, started);
        }
    }

    #[test]
    fn retx_16_rtt_periodic_save_publishes_learned_path_before_close() {
        let peer: SocketAddr = "198.51.100.30:443".parse().unwrap();
        let ip = peer.ip();
        let generation = calibox_transport::net::network_generation();
        let cache = Arc::new(PathProfileCache::default());
        let (mut drv, _s_rx, _d_rx) = make_retx_driver(peer, Arc::clone(&cache));
        if let Some(rx) = &mut drv.rx_sampler {
            rx.tx_started = true;
        }

        let start = Instant::now();
        drv.retx_rtt_window_start = start;
        if let ModeController::Retransmit { cc, .. } = &mut drv.ctrl {
            cc.on_packet_sent(INITIAL_CWND_BYTES, start);
        }

        // Simulate 17 clean 50ms bulk RTTs without closing the connection.
        for round in 1..=17u64 {
            let sent_at = start + Duration::from_millis((round - 1) * 50);
            let ack_at = start + Duration::from_millis(round * 50);
            let pn = drv.arq.alloc_pn();
            drv.arq.on_packet_sent(SentPacket {
                pn,
                sent_at,
                bytes: 250_000,
                ack_eliciting: true,
                is_pmtud_probe: false,
                is_fec_repair: false,
                retx_gen: 0,
                path_id: 0,
                frames: Vec::new(),
            });
            drv.on_ack(pn, 0, &[(pn, 1)], &[], 0, 0, 0, ack_at);
        }

        // Even before connection close, 16-RTT periodic save must have published the learned path!
        let published = cache
            .borrow_retx(ip, generation)
            .expect("16-RTT periodic retx save must publish learned path before close");
        assert!(!published.reverse);
        assert!(published.rate >= 4_000_000, "got rate={}", published.rate);
    }
}
