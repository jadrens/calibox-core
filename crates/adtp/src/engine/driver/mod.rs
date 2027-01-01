mod paths;
mod rx;
mod shared;
mod tx;
mod tx_plan;

use std::collections::VecDeque;
use std::net::SocketAddr;
use std::sync::{Arc, RwLock};
use std::time::Duration;

use crate::clock::Instant;

use bytes::Bytes;
use rand::RngCore;
use tokio::sync::{Notify, mpsc, watch};

use crate::arq::SentPacket;
use crate::carrier::PacketCarrier;
use crate::cc::RateCap;
use crate::config::{AdtpMode, FecPolicy, HopPorts};
use crate::crypto::{BASE_HDR_LEN, DirectionKeys};
use crate::error::AdtpError;
use crate::mux::{AdtpStream, StreamMuxer};
use crate::path_cache::PathProfileCache;
use crate::wire::decode_frames_bytes;
use crate::wire::{
    Capabilities, FLAG_ACK_ELICITING, FLAG_SPIN, Frame, encode_pmtud_ping_padding,
    seal_short_packet_into,
};

use super::controller::ModeController;
use super::datagram::{DatagramQueue, QueuedDatagram};
use super::liveness::{Liveness, patience};
use super::opening::Opened;
use super::pool::{CarrierFactory, spawn_client_rx_loop};
use super::trace::{ConnTrace, StallInputs, TraceRow};
use super::types::{
    ConnCommand, ConnectionStats, InboundPkt, MTU_BLACKHOLE_LOSSES, is_msg_too_big,
};
use paths::{Link, Path, PathConfig, StopReader};
use shared::{QueueWatch, Seen};

struct NewClientCarrier {
    path: u8,
    peer_addr: SocketAddr,
    carrier: Arc<dyn PacketCarrier>,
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
    pub(super) datagram_queue: Arc<DatagramQueue>,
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
    pub(super) initial_rtt_us: Option<u64>,
}

pub(super) struct ConnDriver {
    pub(super) cid: u32,
    pub(super) is_client: bool,
    pub(super) mode: AdtpMode,
    pub(super) peer_addr: SocketAddr,
    pub(super) carrier: Arc<dyn PacketCarrier>,
    /// The path being worked on. The others wait in `parked`, see [`Self::select`].
    path: Box<Path>,
    #[allow(clippy::vec_box)]
    parked: Vec<Box<Path>>,
    /// The 5-tuple of the packet being processed.
    rx_link: Link,
    path_cfg: PathConfig,
    /// Paths a peer may open, and how many the client keeps open.
    max_paths: usize,
    want_paths: usize,
    path_switches: u64,
    inbound_tx_mp: Option<mpsc::UnboundedSender<InboundPkt>>,
    carrier_factory: Option<CarrierFactory>,
    new_carrier_tx: mpsc::UnboundedSender<NewClientCarrier>,
    new_carrier_rx: mpsc::UnboundedReceiver<NewClientCarrier>,
    next_local_id: u16,
    hop_interval: Option<Duration>,
    hop_ports: Option<HopPorts>,
    last_hop_at: Instant,
    last_dest_port: u16,
    /// When to look for paths that never got a socket.
    redial_missing_at: Instant,
    queue_watch: QueueWatch,
    next_queue_check: Instant,
    dial_seq: u32,
    peer_dial_seq: u32,
    pub(super) tx_keys: DirectionKeys,
    pub(super) rx_keys: DirectionKeys,
    pub(super) early_rx: Option<DirectionKeys>,
    pub(super) mux: StreamMuxer,
    pub(super) tx_notify: Arc<Notify>,
    pub(super) retransmit_queue: VecDeque<(Frame, u8)>,
    pub(super) datagram_queue: Arc<DatagramQueue>,
    pub(super) stream_tx_credit: usize,
    pub(super) tx_popped_dgrams: Vec<QueuedDatagram>,
    pub(super) tx_dgram_times: Vec<Instant>,
    pub(super) stats: Arc<RwLock<ConnectionStats>>,
    pub(super) keepalive: Duration,
    pub(super) idle_timeout: Duration,
    pub(super) last_activity: Instant,
    pub(super) closed: bool,
    pub(super) close_reason: &'static str,
    pub(super) liveness: Option<Liveness>,
    pub(super) datagram_tx: mpsc::Sender<Bytes>,
    pub(super) on_close: Option<Box<dyn FnOnce(u32) + Send>>,
    pub(super) peer_ip_migrated: bool,
    // Local telemetry counters flushed in batches inside `sync_stats()` to avoid
    // per-packet `RwLock::write()` contention on the TX/RX hot path.
    pub(super) packets_sent: u64,
    pub(super) retransmissions: u64,
    pub(super) fec_frames_rejected: u64,
    pub(super) send_batch_errors: u64,
    pub(super) trace: Option<Box<ConnTrace>>,
    pub(super) last_stats_sync: Instant,
    pub(super) stats_dirty: bool,
    // Reusable scratch buffers eliminating per-packet heap allocations on TX.
    pub(super) tx_plain_buf: Vec<u8>,
    pub(super) tx_wire_buf: Vec<u8>,
    pub(super) tx_tmp_buf: Vec<u8>,
    pub(super) batch: Vec<SentPacket>,
    pub(super) batch_wire: Vec<u8>,
}

/// Stripes listed in an acknowledgement. It has to fit a packet.
const MAX_REPORTED_STRIPES: usize = 64;
/// Packets handled before it is time again to acknowledge and to send.
const MAX_RX_BATCH: usize = 64;

impl ConnDriver {
    pub(super) fn new(p: ConnInitParams) -> Self {
        let now = Instant::now();
        let (mut mux, tx_notify, opened) = match p.opened {
            Some(mut o) => {
                o.mux
                    .update_peer_windows(p.peer_caps.max_data, p.peer_caps.max_stream_data);
                let early = (o.sent, o.refused, o.next_pn);
                (o.mux, o.tx_notify, Some(early))
            }
            None => {
                let tx_notify = Arc::clone(p.datagram_queue.tx_notify());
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
        if p.target_sockets.max(p.peer_caps.target_sockets) > 1 {
            mux.grow_windows_slowly();
        }
        let (new_carrier_tx, new_carrier_rx) = mpsc::unbounded_channel();
        // A client that hops asks for one path more than it has sockets, so both ends know that
        // the 5-tuple of a path can change.
        let (max_paths, want_paths) = if p.is_client {
            let sockets = p
                .target_sockets
                .saturating_add(u8::from(p.hop_interval.is_some()));
            (
                sockets.min(p.peer_caps.max_paths).clamp(1, 8),
                p.target_sockets.min(p.peer_caps.max_paths).clamp(1, 8),
            )
        } else {
            (p.local_max_paths.min(p.peer_caps.max_paths).clamp(1, 8), 1)
        };
        let path_cfg = PathConfig {
            epoch: now,
            multi: max_paths > 1,
            mode: p.mode,
            dial: p.dial,
            fec: p.fec_cfg,
            startup: p.startup,
            startup_overrides: p.startup_overrides,
            cc: p.cc_cfg,
            mtu: p.mtu_cfg,
            perf: p.perf,
            rate_cap: p.rate_cap,
        };
        let link = Link {
            local_id: 0,
            peer: p.peer_addr,
            carrier: Arc::clone(&p.carrier),
            _reader: p.initial_stop_tx.map(|tx| Arc::new(StopReader(tx))),
        };
        let mut path = Path::new(&path_cfg, 0, link.clone(), p.path_cache, now);
        path.validated = true;
        let mut drv = Self {
            cid: p.cid,
            is_client: p.is_client,
            mode: p.mode,
            peer_addr: p.peer_addr,
            carrier: p.carrier,
            path,
            parked: Vec::new(),
            rx_link: link,
            path_cfg,
            max_paths: usize::from(max_paths),
            want_paths: usize::from(want_paths),
            path_switches: 0,
            inbound_tx_mp: p.inbound_tx_mp,
            carrier_factory: p.carrier_factory,
            new_carrier_tx,
            new_carrier_rx,
            next_local_id: 1,
            hop_interval: p.hop_interval,
            hop_ports: p.hop_ports,
            last_hop_at: now,
            last_dest_port: p.peer_addr.port(),
            redial_missing_at: now + Duration::from_secs(5),
            queue_watch: QueueWatch::new(now),
            next_queue_check: now,
            dial_seq: 0,
            peer_dial_seq: 0,
            tx_keys: p.tx_keys,
            rx_keys: p.rx_keys,
            early_rx: p.early_rx,
            mux,
            tx_notify,
            retransmit_queue: VecDeque::new(),
            datagram_queue: p.datagram_queue,
            stream_tx_credit: 0,
            tx_popped_dgrams: Vec::new(),
            tx_dgram_times: Vec::new(),
            stats: p.stats,
            keepalive: p.keepalive,
            idle_timeout: p.idle_timeout,
            last_activity: now,
            closed: false,
            close_reason: "closed",
            liveness: None,
            datagram_tx: p.datagram_tx,
            on_close: p.on_close,
            peer_ip_migrated: false,
            packets_sent: 0,
            retransmissions: 0,
            fec_frames_rejected: 0,
            send_batch_errors: 0,
            trace: ConnTrace::from_env(now),
            last_stats_sync: now,
            stats_dirty: false,
            tx_plain_buf: Vec::with_capacity(usize::from(p.mtu_cfg.max).max(1500)),
            tx_wire_buf: Vec::with_capacity(usize::from(p.mtu_cfg.max).max(1500) + 32),
            tx_tmp_buf: Vec::with_capacity(256),
            batch: Vec::new(),
            batch_wire: Vec::new(),
        };
        if let Some((sent, refused, next_pn)) = opened {
            drv.path.arq.start_at_pn(next_pn);
            for packet in sent {
                let sent_at = packet.sent_at;
                drv.record_sent_at(packet, true, true, u64::MAX, sent_at);
            }
            // The SERVER_HELLO shows that the path works.
            drv.path.arq.restart_timers(now);
            drv.requeue_unsent(refused, 0);
        }
        drv.datagram_queue.start_driver(now, p.initial_rtt_us);
        drv.liveness = p.doubt.map(Liveness::new);
        for f in p.initial_frames_in {
            drv.handle_frame(f, now);
        }
        for id in 1..drv.want_paths {
            drv.dial_path(id as u8);
        }
        drv.sync_stats();
        if drv.trace.is_some() {
            drv.maybe_trace(now, true);
        }
        drv
    }

    #[inline]
    pub(super) fn multi(&self) -> bool {
        self.path_cfg.multi
    }

    fn paths(&self) -> impl Iterator<Item = &Path> {
        std::iter::once(&*self.path).chain(self.parked.iter().map(|p| &**p))
    }

    fn paths_mut(&mut self) -> impl Iterator<Item = &mut Path> {
        std::iter::once(&mut *self.path).chain(self.parked.iter_mut().map(|p| &mut **p))
    }

    /// Make path `id` the one all methods work on.
    pub(super) fn select(&mut self, id: u8) -> bool {
        if self.path.id == id {
            return true;
        }
        let Some(other) = self.parked.iter_mut().find(|p| p.id == id) else {
            return false;
        };
        std::mem::swap(&mut self.path, other);
        true
    }

    fn select_fastest(&mut self) {
        if self.multi()
            && let Some(&(id, _)) = paths::schedule(self.paths()).first()
        {
            self.select(id);
        }
    }

    /// Let `f` work on every path in turn.
    fn for_each_path(&mut self, mut f: impl FnMut(&mut Self)) {
        let mut done = 0u16;
        loop {
            done |= 1 << self.path.id;
            f(self);
            let Some(id) = self.paths().map(|p| p.id).find(|id| done & (1 << id) == 0) else {
                return;
            };
            self.select(id);
        }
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

    /// Open another client socket for path `id`, in the background.
    fn dial_path(&mut self, id: u8) {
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
                        path: id,
                        peer_addr: dst,
                        carrier,
                    });
                }
                Err(e) => {
                    tracing::debug!(cid, path = id, dst = %dst, error = %e, "adtp extra carrier bind failed");
                }
            }
        });
    }

    fn on_new_carrier(&mut self, new: NewClientCarrier) {
        let Some(inbound_tx) = &self.inbound_tx_mp else {
            return;
        };
        let local_id = self.next_local_id;
        self.next_local_id = self.next_local_id.wrapping_add(1).max(1);
        let (stop_tx, stop_rx) = watch::channel(false);
        spawn_client_rx_loop(
            Arc::clone(&new.carrier),
            local_id,
            self.cid,
            inbound_tx.clone(),
            stop_rx,
        );
        let link = Link {
            local_id,
            peer: new.peer_addr,
            carrier: new.carrier,
            _reader: Some(Arc::new(StopReader(stop_tx))),
        };
        self.probe_link(new.path, link, Instant::now());
    }

    /// Have the peer prove that `link` works for path `id`, which is opened if it is new.
    fn probe_link(&mut self, id: u8, link: Link, now: Instant) {
        if !self.select(id) {
            let path = Path::new(&self.path_cfg, id, link.clone(), None, now);
            self.parked.push(path);
            self.select(id);
        }
        let mut challenge = [0u8; 8];
        rand::thread_rng().fill_bytes(&mut challenge);
        self.path.start_probe(link, challenge, now);
    }

    pub(super) fn sync_datagram_srtt(&self) {
        let srtt_us = if self.multi() {
            self.paths()
                .filter(|p| p.usable() && p.arq.rtt.has_sample())
                .map(|p| p.arq.rtt.srtt_us)
                .max()
        } else {
            self.path
                .arq
                .rtt
                .has_sample()
                .then_some(self.path.arq.rtt.srtt_us)
        };
        if let Some(us) = srtt_us {
            self.datagram_queue.set_srtt_us(us);
        }
    }

    pub(super) fn on_path_response(&mut self, data: [u8; 8], now: Instant) {
        if self.path.on_path_response(data, &self.path_cfg, now) {
            self.sync_datagram_srtt();
            self.path_switches += 1;
            self.queue_watch.reset(self.path.id, now);
            tracing::debug!(cid = self.cid, path = self.path.id, peer = %self.path.link.peer, "adtp path validated");
        }
    }

    /// Send the path frames that belong to a certain 5-tuple of the selected path.
    pub(super) async fn flush_link_queue(&mut self) {
        while let Some((link, frame)) = self.path.link_queue.pop_front() {
            self.tx_plain_buf.clear();
            frame.encode(&mut self.tx_plain_buf);
            let pn = self.path.arq.alloc_pn();
            let flags = FLAG_ACK_ELICITING | if self.path.spin_bit { FLAG_SPIN } else { 0 };
            if seal_short_packet_into(
                &self.tx_keys,
                self.cid,
                self.path.full_pn(pn),
                flags,
                &self.tx_plain_buf,
                &mut self.tx_wire_buf,
            )
            .is_err()
                || !self
                    .path
                    .may_send_to(&link, self.tx_wire_buf.len(), self.is_client)
            {
                continue;
            }
            if send_carrier_packet(&link.carrier, link.peer, &self.tx_wire_buf)
                .await
                .is_ok()
            {
                self.packets_sent += 1;
            }
        }
    }

    pub(super) fn max_frame_budget(&self) -> usize {
        usize::from(self.path.current_mtu)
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

    /// How likely the repairs of a stripe may turn out to be too few. While there is more to send
    /// a second round of them costs no time, but nothing hides it at the end.
    pub(super) fn stripe_risk(&self) -> f64 {
        if self.retransmits_waiting() || self.mux.has_sendable_data(self.path.hold) {
            0.5
        } else {
            self.path.ctrl.tail_risk()
        }
    }

    pub(super) fn owes_stripe_repair(&mut self) -> bool {
        if !self.mode.is_fec() {
            return false;
        }
        let risk = self.stripe_risk();
        match &mut self.path.ctrl {
            ModeController::Fec { stripes_tx, .. } => stripes_tx.owes_piece(risk),
            ModeController::Retransmit { .. } => false,
        }
    }

    fn covers_datagrams(&self) -> bool {
        matches!(&self.path.ctrl, ModeController::Fec { fec_enc, .. } if fec_enc.active())
    }

    pub(super) fn auto_fec_enabled(&self) -> bool {
        matches!(
            &self.path.ctrl,
            ModeController::Fec {
                fec_policy: FecPolicy::Auto,
                ..
            }
        )
    }

    pub(super) fn take_fec_feedback_frame(&mut self, now: Instant) -> Option<Frame> {
        if let ModeController::Fec { fec_dec, .. } = &mut self.path.ctrl {
            let min_iv =
                Duration::from_micros((self.path.arq.rtt.srtt_us / 8).clamp(8_000, 20_000));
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
                | Frame::StripeSkip { .. }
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

    /// Send what the stripes of this path still hold as if it were lost, on whatever path.
    pub(super) fn give_up_stripes(&mut self) {
        let ModeController::Fec { stripes_tx, .. } = &mut self.path.ctrl else {
            return;
        };
        for piece in stripes_tx.take_unfinished() {
            if let Ok(frames) = decode_frames_bytes(&piece) {
                self.recover_lost(frames, 1);
            }
        }
    }

    /// Persist the current learned path profile to `path_cache` for `ip` if valid.
    pub(super) fn save_path_profile(&mut self, ip: std::net::IpAddr) {
        if let ModeController::Fec { rate, .. } = &self.path.ctrl {
            if let (Some(cache), Some(profile)) = (&self.path.path_cache, rate.profile()) {
                cache.put(ip, profile);
            }
        } else if let ModeController::Retransmit { cc, .. } = &self.path.ctrl
            && let Some(generation) = self.path.retx_generation
            && let Some(cache) = &self.path.path_cache
            && let Some(path) = cc
                .learned_path()
                .or_else(|| self.path.rx_sampler.as_ref()?.hint(&self.path.arq.rtt))
            && generation == calibox_transport::net::network_generation()
        {
            let confirmed = if cc.confirmed_decline() {
                self.path.retx_peak_weak.as_ref()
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
            self.path.retx_peak = None;
            self.path.retx_peak_weak = None;
            self.path.rx_sampler = None;
            if let ModeController::Retransmit { cc, .. } = &mut self.path.ctrl {
                cc.cancel_resume();
                cc.set_ml_startup(false);
            }
            // The MTU discovered on the old path says nothing about the new one.
            self.fallback_to_initial_mtu(Instant::now());
        }
        self.peer_addr = new_peer;
        for path in self.paths_mut() {
            path.move_peer(new_peer);
        }
    }

    /// Drop back to the base MTU and restart discovery (path MTU shrank or path changed).
    pub(super) fn fallback_to_initial_mtu(&mut self, now: Instant) {
        self.path.mtu_blackhole_losses = 0;
        self.path.pmtud_probe_pn = None;
        self.path.last_pmtud_probe = now;
        if self.path.current_mtu > self.path.initial_mtu {
            tracing::debug!(
                cid = self.cid,
                from = self.path.current_mtu,
                to = self.path.initial_mtu,
                "adtp path MTU fallback"
            );
            self.path.current_mtu = self.path.initial_mtu;
            if let Some(ref mut tr) = self.trace {
                tr.interval_mtu_fallback = true;
            }
        }
    }

    /// Track losses of packets larger than the base MTU. A run of them with no such packet
    /// getting through means the larger MTU stopped working (PMTU blackhole).
    pub(super) fn note_large_packet_loss(&mut self, wire_bytes: usize, now: Instant) {
        if self.path.current_mtu <= self.path.initial_mtu
            || wire_bytes <= usize::from(self.path.initial_mtu)
        {
            return;
        }
        self.path.mtu_blackhole_losses += 1;
        if self.path.mtu_blackhole_losses >= MTU_BLACKHOLE_LOSSES {
            self.fallback_to_initial_mtu(now);
        }
    }

    /// React to a failed carrier send. `EMSGSIZE` means the local path cannot carry the
    /// current packet size at all, so shrink immediately instead of waiting for loss.
    pub(super) fn on_send_error(&mut self, e: &std::io::Error, now: Instant) {
        self.send_batch_errors = self.send_batch_errors.saturating_add(1);
        if let Some(ref mut tr) = self.trace {
            tr.interval_send_err = true;
        }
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
        let now = Instant::now();
        for f in frames.into_iter().rev() {
            match f {
                Frame::Datagram { data } => {
                    let queued_at = self.tx_dgram_times.pop().unwrap_or(now);
                    self.datagram_queue.requeue_front(data, queued_at, now);
                }
                Frame::Padding
                | Frame::Ping
                | Frame::RetxAck { .. }
                | Frame::FecAck { .. }
                | Frame::StripeSkip { .. }
                | Frame::FecRepair(_)
                | Frame::FecSource { .. }
                | Frame::FecFeedback { .. } => {}
                other => self.retransmit_queue.push_front((other, rgen)),
            }
        }
        self.tx_dgram_times.clear();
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
                self.flush_close().await;
                break;
            }
            // Flush outbound packets whenever possible
            self.flush_tx().await;
            if self.trace.is_some() {
                self.maybe_trace(Instant::now(), false);
            }
            let fec_tail = self.paths().filter_map(Path::fec_tail_at).min();
            let pacer_deadline = self.paths().filter_map(|p| p.pacer_deadline).min();
            if fec_tail.is_some() || pacer_deadline.is_some() {
                calibox_transport::timer::expect_short_sleep();
            }

            tokio::select! {
                biased;
                // Packets may arrive faster than they are handled, so all else goes first.
                _ = tick.tick() => {
                    self.on_timer().await;
                }
                maybe_pkt = inbound_rx.recv() => {
                    match maybe_pkt {
                        Some(pkt) => {
                            self.on_raw_packet(pkt).await;
                            for _ in 1..MAX_RX_BATCH {
                                let Ok(pkt2) = inbound_rx.try_recv() else { break };
                                self.on_raw_packet(pkt2).await;
                                if self.closed { break; }
                                if self.path.packets_recv <= 80
                                    && self.path.ack_rx.ack_eliciting_since_ack() >= 2
                                    && let Some(ack) = self.build_ack_frame(Instant::now())
                                {
                                    self.path.ctrl_queue.push_back(ack);
                                    self.flush_ctrl_only().await;
                                }
                            }
                            self.sync_stats_throttled(Instant::now());
                        }
                        None => break,
                    }
                }
                Some(new) = self.new_carrier_rx.recv() => self.on_new_carrier(new),
                maybe_cmd = cmd_rx.recv(), if !cmd_closed => {
                    match maybe_cmd {
                        Some(cmd) => {
                            self.handle_command(cmd);
                            while let Ok(more) = cmd_rx.try_recv() {
                                self.handle_command(more);
                                if self.closed {
                                    break;
                                }
                            }
                        }
                        None => cmd_closed = true,
                    }
                }
                _ = self.tx_notify.notified() => {}
                _ = async {
                    if let Some(dl) = pacer_deadline {
                        tokio::time::sleep_until(dl).await;
                    }
                }, if pacer_deadline.is_some() => {}
                _ = async {
                    if let Some(at) = fec_tail {
                        tokio::time::sleep_until(at).await;
                    }
                }, if fec_tail.is_some() => {}
            }
        }

        // Persist learned per-IP path profile on connection close for future warm-starts,
        // unless the peer IP migrated mid-connection (avoiding cross-IP cache poisoning).
        self.select(0);
        if !self.peer_ip_migrated {
            self.save_path_profile(self.peer_addr.ip());
        }

        self.sync_stats();
        if self.trace.is_some() {
            self.maybe_trace(Instant::now(), true);
        }
        self.datagram_queue.clear();
        self.mux.close_all(self.close_reason);
        self.carrier.notify_close(self.peer_addr);
        if let Some(cb) = self.on_close.take() {
            cb(self.cid);
        }
    }

    pub(super) fn handle_command(&mut self, cmd: ConnCommand) {
        self.select_fastest();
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
            ConnCommand::SetDial(dial) => {
                if self.mode.is_fec() {
                    self.set_dial(dial);
                    self.dial_seq = self.dial_seq.wrapping_add(1).max(1);
                    self.path.ctrl_queue.push_back(Frame::DialUpdate {
                        seq: self.dial_seq,
                        dial,
                    });
                    self.sync_stats();
                }
            }
            ConnCommand::MigratePeer(new_peer) => {
                self.update_peer_addr(new_peer);
                let mut token = [0u8; 8];
                rand::thread_rng().fill_bytes(&mut token);
                self.path
                    .ctrl_queue
                    .push_back(Frame::PathChallenge { data: token });
                self.sync_stats();
            }
            ConnCommand::Probe => self.ping_all_paths(),
            ConnCommand::Abandon(reason) => {
                self.path.ctrl_queue.clear();
                self.close_reason = reason;
                self.closed = true;
            }
            ConnCommand::Close { code, reason } => {
                self.path.ctrl_queue.push_back(Frame::Close {
                    error_code: code,
                    reason,
                });
                self.closed = true;
            }
        }
    }

    pub(super) fn set_dial(&mut self, dial: i8) {
        self.path_cfg.dial = dial;
        for path in self.paths_mut() {
            if let ModeController::Fec { dial: d, .. } = &mut path.ctrl {
                *d = dial;
            }
        }
    }

    /// Have only one of several paths behind the same queue carry data, so that the connection
    /// takes no more of it than a single flow does.
    fn watch_queues(&mut self, now: Instant) {
        if now < self.next_queue_check {
            return;
        }
        self.next_queue_check = now + shared::TEST_PING;
        let mut watch = std::mem::replace(&mut self.queue_watch, QueueWatch::new(now));
        let mut seen: Vec<_> = self
            .paths()
            .filter(|p| p.usable())
            .map(|p| Seen {
                id: p.id,
                delays: &p.delays,
                srtt: Duration::from_micros(p.arq.rtt.srtt_us),
                capacity: p.capacity(),
            })
            .collect();
        watch.update(&mut seen, now);
        for path in self.paths_mut() {
            let rested = std::mem::replace(&mut path.resting, watch.rests(path.id));
            if rested && !path.resting {
                path.arq.forget_timeouts();
            }
            if watch.is_testing(path.id) && path.ctrl_queue.is_empty() {
                path.ctrl_queue.push_back(Frame::Ping);
            }
        }
        self.queue_watch = watch;
    }

    /// Notice routes that died, and give each a new 5-tuple. Data in flight there goes to the
    /// other paths at once.
    fn check_routes(&mut self, now: Instant) {
        let answering = self.paths().any(Path::is_answering);
        let in_use = now.saturating_duration_since(self.last_activity) < Duration::from_secs(1);
        let keepalive = self.keepalive;
        self.for_each_path(|c| {
            if c.path.is_dead(now) && answering {
                c.path.set_stalled(now);
                if let Some(ref mut tr) = c.trace {
                    tr.interval_path_stalled = true;
                }
                c.path_switches += 1;
                let queued = std::mem::take(&mut c.path.ctrl_queue);
                for pkt in c.path.arq.abandon_in_flight(now) {
                    c.recover_lost(pkt.frames, pkt.retx_gen.saturating_add(1));
                }
                c.recover_lost(queued.into(), 1);
                c.give_up_stripes();
            }
            c.path.on_probe_timer(now);
            if c.path.wants_ping(in_use, keepalive, now) {
                c.path.ctrl_queue.push_back(Frame::Ping);
            }
            if c.is_client && c.path.wants_redial(now) {
                c.dial_path(c.path.id);
            }
        });
        self.watch_queues(now);
        if !self.is_client {
            return;
        }
        if now >= self.redial_missing_at {
            self.redial_missing_at = now + Duration::from_secs(10);
            for id in 1..self.want_paths as u8 {
                if self.paths().all(|p| p.id != id) {
                    self.dial_path(id);
                }
            }
        }
        if let Some(every) = self.hop_interval
            && now.saturating_duration_since(self.last_hop_at) >= every
            && let Some(oldest) = self
                .paths()
                .filter(|p| p.usable() && !p.is_probing())
                .min_by_key(|p| p.link_since)
                .map(|p| p.id)
        {
            self.last_hop_at = now;
            self.dial_path(oldest);
        }
    }

    async fn on_timer(&mut self) {
        let now = Instant::now();
        if now.saturating_duration_since(self.last_activity) >= self.idle_timeout {
            self.close_reason = "idle timeout";
            self.closed = true;
            return;
        }
        self.datagram_queue.purge_expired(now);
        let validated = self.paths().filter(|p| p.validated);
        let patience = validated.map(|p| patience(&p.arq.rtt)).max();
        if let (Some(live), Some(patience)) = (&mut self.liveness, patience)
            && live.tick(now, patience)
        {
            self.ping_all_paths();
        }
        self.for_each_path(|c| c.on_path_timer(now));
        if self.multi() {
            self.check_routes(now);
        }
        self.probe_mtu(now).await;
        self.mux.gc_closed_streams();
        self.for_each_path(|c| c.note_app_limited(c.max_frame_budget()));
        self.sync_stats();
        if self.trace.is_some() {
            self.maybe_trace(now, false);
        }
    }

    /// Make the peer answer if any route still reaches it.
    fn ping_all_paths(&mut self) {
        for path in self.paths_mut().filter(|p| p.validated) {
            path.ctrl_queue.push_back(Frame::Ping);
        }
    }

    /// Mark the selected path as limited by the application if it could send but has nothing to.
    pub(super) fn note_app_limited(&mut self, budget: usize) {
        let floor = (budget * 4) as u64;
        let cwnd = self.path.ctrl.cwnd_bytes().max(floor);
        let fc_blocked = self.mux.is_flow_control_blocked();
        let has_sendable = self.owes_stripe_repair()
            || self.retransmits_waiting()
            || self.datagrams_waiting()
            || self.mux.has_sendable_data(self.path.hold);
        let pacer_waiting = self.path.pacer_deadline.is_some();
        let in_flight = self.path.arq.bytes_in_flight;

        let clearly_below_cwnd = in_flight.saturating_mul(4) < cwnd.saturating_mul(3);
        if clearly_below_cwnd
            && !has_sendable
            && !fc_blocked
            && self.path.ctrl_queue.is_empty()
            && self.path.pending_repairs.is_empty()
            && !pacer_waiting
        {
            self.path.arq.mark_app_limited();
        }
    }

    fn on_path_timer(&mut self, now: Instant) {
        // TLP / PTO tail-loss check
        if let Some(probes) = self.path.arq.check_tlp_timeout(now) {
            if let Some(ref mut tr) = self.trace {
                tr.note_rto(now, self.path.arq.unanswered_timeouts());
            }
            if let ModeController::Retransmit { cc, .. } = &mut self.path.ctrl {
                cc.cancel_resume();
                self.path.retx_peak = None;
            }
            if self.multi() {
                // The data may go out on another path. This one has to be probed all the same.
                self.path.ctrl_queue.push_back(Frame::Ping);
            }
            for pkt in probes {
                if let ModeController::Fec { stripes_tx, .. } = &mut self.path.ctrl
                    && let Some(stripe) = pkt.stripe
                {
                    stripes_tx.on_piece_settled(stripe, false);
                }
                if !pkt.is_pmtud_probe {
                    self.note_large_packet_loss(pkt.bytes, now);
                }
                self.recover_lost(pkt.frames, pkt.retx_gen.saturating_add(1));
            }
        }
        // Delayed ACK flush
        if self.path.ack_rx.has_pending_ack()
            && let Some(ack) = self.build_ack_frame(now)
        {
            if let Some(fb) = self.take_fec_feedback_frame(now) {
                self.path.ctrl_queue.push_back(fb);
            }
            self.path.ctrl_queue.push_back(ack);
        } else if self.path.ack_echo_left > 0
            && let Some(last_rx) = self.path.last_rx_ack_eliciting_at
            && now.saturating_duration_since(last_rx) >= Duration::from_millis(12)
        {
            self.path.ack_echo_left -= 1;
            self.path.last_rx_ack_eliciting_at = Some(now);
            let ack = self.path.ack_rx.build_echo_ack(self.mode.is_fec(), now);
            if let Some(mut ack) = ack {
                if let Frame::FecAck { stripes, .. } = &mut ack
                    && let ModeController::Fec { stripes_rx, .. } = &self.path.ctrl
                {
                    *stripes = stripes_rx.report(MAX_REPORTED_STRIPES);
                }
                self.path.ctrl_queue.push_back(ack);
            }
        }
        // Keepalive PING
        if self.path.validated
            && now.saturating_duration_since(self.path.last_send) >= self.keepalive
        {
            self.path.ctrl_queue.push_back(Frame::Ping);
        }
    }

    async fn probe_mtu(&mut self, now: Instant) {
        for id in 0..self.max_paths as u8 {
            if self.select(id) && self.path.usable() {
                self.probe_path_mtu(now).await;
            }
        }
    }

    async fn probe_path_mtu(&mut self, now: Instant) {
        self.path.sync_mtu(&self.path_cfg);
        // DPLPMTUD via PING + PADDING (every 10s if current_mtu < max_mtu).
        // Expire unacknowledged tail PMTUD probes after 5s so lost tail probes reaped by TLP
        // never block future MTU discovery.
        if self.path.pmtud_probe_pn.is_some()
            && now.saturating_duration_since(self.path.last_pmtud_probe) >= Duration::from_secs(5)
        {
            self.path.pmtud_probe_pn = None;
        }
        if self.path.current_mtu < self.path.max_mtu
            && self.path.pmtud_probe_pn.is_none()
            && now.saturating_duration_since(self.path.last_pmtud_probe) >= Duration::from_secs(10)
        {
            self.path.last_pmtud_probe = now;
            let probe_mtu = (self.path.current_mtu + 40).min(self.path.max_mtu);
            let target_payload =
                usize::from(probe_mtu).saturating_sub(BASE_HDR_LEN + self.tx_keys.suite.tag_len());
            let probe_plain = encode_pmtud_ping_padding(target_payload);
            let pn = self.path.arq.alloc_pn();
            let flags = FLAG_ACK_ELICITING | if self.path.spin_bit { FLAG_SPIN } else { 0 };
            if seal_short_packet_into(
                &self.tx_keys,
                self.cid,
                self.path.full_pn(pn),
                flags,
                &probe_plain,
                &mut self.tx_wire_buf,
            )
            .is_ok()
            {
                let wire_len = self.tx_wire_buf.len();
                let link = self.path.link.clone();
                match send_carrier_packet(&link.carrier, link.peer, &self.tx_wire_buf).await {
                    Ok(()) => {
                        self.path.arq.on_packet_sent(SentPacket {
                            pn,
                            sent_at: now,
                            bytes: wire_len,
                            ack_eliciting: true,
                            is_pmtud_probe: true,
                            is_fec_repair: false,
                            retx_gen: 0,
                            stripe: None,
                            frames: vec![Frame::Ping],
                        });
                        self.path.pmtud_probe_pn = Some((pn, probe_mtu));
                        // Not `last_send`: a probe may be too large to arrive, so it must not
                        // replace the keepalive.
                        self.packets_sent += 1;
                    }
                    Err(e) => {
                        // Nothing left the host: do not track the probe. `EMSGSIZE` is a
                        // definite local answer that this size cannot be sent, so stop probing above the current MTU.
                        if is_msg_too_big(&e) {
                            self.path.probe_ceiling = self.path.current_mtu;
                            self.path.max_mtu = self.path.current_mtu;
                        }
                        tracing::debug!(cid = self.cid, error = %e, "adtp PMTUD probe send failed");
                    }
                }
            }
        }
    }

    pub(super) fn build_ack_frame(&mut self, now: Instant) -> Option<Frame> {
        match &mut self.path.ctrl {
            ModeController::Retransmit { .. } => self.path.ack_rx.build_retx_ack(now),
            ModeController::Fec { stripes_rx, .. } => {
                let mut ack = self.path.ack_rx.build_fec_ack(now);
                if let Some(Frame::FecAck { stripes, .. }) = &mut ack {
                    *stripes = stripes_rx.report(MAX_REPORTED_STRIPES);
                }
                ack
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
        let id = if self.multi() {
            paths::schedule(self.paths()).first().map_or(0, |p| p.0)
        } else {
            self.path.id
        };
        let path = self.paths().find(|p| p.id == id).unwrap_or(&self.path);
        let mut st = self.stats.write().unwrap();
        st.srtt_us = path.arq.rtt.srtt_us;
        st.min_rtt_us = path.arq.rtt.min_rtt_us;
        let (d_avg, d_p95) = path.arq.rtt.window_avg_p95_us();
        st.d_avg_us = d_avg;
        st.d_p95_us = d_p95;
        st.current_mtu = path.current_mtu;
        st.cwnd_bytes = path.ctrl.cwnd_bytes();
        st.pacing_rate_bps = path.pacer.rate(path.ctrl.pacing_rate_bps());
        st.packets_sent = self.packets_sent;
        st.packets_recv = path.packets_recv;
        st.fec_recovered = path.fec_recovered;
        st.fec_recovered_peer = path.arq.total_fec_recovered;
        st.active_paths = 1;
        if self.multi() {
            st.paths.clear();
            st.paths.extend(self.paths().map(Path::stats));
            st.paths.sort_unstable_by_key(|p| p.id);
            let up = || self.paths().filter(|p| p.usable());
            st.active_paths = up().count();
            st.current_mtu = up().map(|p| p.current_mtu).min().unwrap_or(st.current_mtu);
            st.cwnd_bytes = up().map(|p| p.ctrl.cwnd_bytes()).sum();
            let rate = up().map(|p| p.ctrl.pacing_rate_bps()).sum();
            st.pacing_rate_bps = path.pacer.rate(rate);
            st.packets_recv = self.paths().map(|p| p.packets_recv).sum();
            st.fec_recovered = self.paths().map(|p| p.fec_recovered).sum();
            st.fec_recovered_peer = self.paths().map(|p| p.arq.total_fec_recovered).sum();
        }
        st.retransmissions = self.retransmissions;
        st.fec_frames_rejected = self.fec_frames_rejected;
        for first in self.paths().filter(|p| p.id == 0) {
            st.path_cache_hit = first.path_cache_hit;
            if first.retx_resumed_rate > 0 {
                st.warm_start_peak_bps = first.retx_resumed_rate;
                st.rx_warm_started = first.retx_resumed_reverse;
            }
        }
        st.active_streams = self.mux.active_stream_count();
        st.peer_addr = self.peer_addr;
        st.path_switches = self.path_switches;
        match &path.ctrl {
            ModeController::Fec {
                rate,
                dial,
                last_redundancy_bps,
                ..
            } => {
                st.dial = *dial;
                st.fec_allocated = true;
                st.fec_redundancy_bps = *last_redundancy_bps;
                st.bandwidth_bps = rate.bandwidth() as u64;
                st.congestion_state = rate.state();
                st.cc_algo = None;
            }
            ModeController::Retransmit { cc_algo, cc } => {
                st.startup_profile = cc.startup_profile();
                st.fec_allocated = false;
                st.fec_redundancy_bps = 0;
                st.bandwidth_bps = cc.est_bw_bps();
                st.congestion_state = cc.state_name();
                st.cc_algo = Some(*cc_algo);
            }
        }
    }

    pub(super) fn maybe_trace(&mut self, now: Instant, force: bool) {
        let Some(ref mut tr) = self.trace else {
            return;
        };
        if !tr.should_emit(now, force) {
            return;
        }
        let id = if self.multi() {
            paths::schedule(self.paths()).first().map_or(0, |p| p.0)
        } else {
            self.path.id
        };
        let path = self.paths().find(|p| p.id == id).unwrap_or(&self.path);
        let mux_snap = self.mux.trace_snapshot();
        let retx_bytes: usize = self
            .retransmit_queue
            .iter()
            .map(|(f, _)| match f {
                Frame::Stream { data, .. } => data.len(),
                _ => 16,
            })
            .sum();
        let dgram_bytes = self.datagram_queue.queued_bytes();
        let repair_bytes: usize = path.pending_repairs.iter().map(|r| r.payload.len()).sum();
        let tx_queue_bytes = mux_snap
            .stream_queued_bytes
            .saturating_add(retx_bytes)
            .saturating_add(dgram_bytes)
            .saturating_add(repair_bytes);

        let cwnd_bytes = path.ctrl.cwnd_bytes();
        let pacing_bps = path.pacer.rate(path.ctrl.pacing_rate_bps());
        let (bw_est_bps, state, loss_est, repair_ratio, path_loss) = match &path.ctrl {
            ModeController::Fec {
                rate,
                last_redundancy_bps,
                ..
            } => (
                rate.bandwidth() as u64,
                rate.state(),
                rate.loss().rate(),
                f64::from(*last_redundancy_bps) / 10_000.0,
                rate.path_loss(),
            ),
            ModeController::Retransmit { cc, .. } => {
                let total =
                    path.arq.total_phys_acked + path.arq.total_fec_recovered + path.arq.total_lost;
                let arq_loss = if total > 0 {
                    path.arq.total_lost as f64 / total as f64
                } else {
                    0.0
                };
                let est = cc.est_loss_rate().unwrap_or(arq_loss);
                (cc.est_bw_bps(), cc.state_name(), est, 0.0, arq_loss)
            }
        };

        let in_flight_bytes = path.arq.bytes_in_flight;
        let pacer_waiting = path.pacer_deadline.is_some();
        let path_stalled = path.stalled.is_some();
        let path_doubt = path.doubt.is_some();
        let app_limited = path.arq.is_app_limited();
        let path_id = path.id;
        let srtt_us = path.arq.rtt.srtt_us;
        let min_rtt_us = path.arq.rtt.min_rtt_us;
        let packets_recv = path.packets_recv;
        let packets_lost = path.arq.total_lost;
        let fec_recovered_peer = path.arq.total_fec_recovered;
        let batch_errors = self
            .send_batch_errors
            .saturating_add(path.link.carrier.aux_batch_errors());
        let role = if self.is_client { "cli" } else { "srv" };
        let cid = self.cid;
        let packets_sent = self.packets_sent;
        let retransmissions = self.retransmissions;

        let Some(ref mut tr) = self.trace else {
            return;
        };
        let sink = Arc::clone(&tr.sink);
        let stall_reason = tr.format_reason(
            now,
            &StallInputs {
                mux: mux_snap,
                tx_queue_bytes,
                in_flight_bytes,
                cwnd_bytes,
                pacer_waiting,
                path_stalled,
                path_doubt,
                app_limited,
            },
        );
        sink.write_row(
            now,
            &TraceRow {
                cwnd_bytes,
                pacing_bps,
                bw_est_bps,
                state,
                in_flight_bytes,
                loss_est,
                repair_ratio,
                fc_headroom: mux_snap.fc_headroom,
                tx_queue_bytes,
                stall_reason,
                batch_errors,
                cid,
                role,
                path_id,
                srtt_us,
                min_rtt_us,
                path_loss,
                packets_sent,
                packets_recv,
                packets_lost,
                retransmissions,
                fec_recovered_peer,
            },
        );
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
        make_driver(peer, cache, AdtpMode::Retransmit)
    }

    fn make_driver(
        peer: SocketAddr,
        cache: Arc<PathProfileCache>,
        mode: AdtpMode,
    ) -> (
        ConnDriver,
        mpsc::UnboundedReceiver<AdtpStream>,
        mpsc::Receiver<Bytes>,
    ) {
        let (accept_stream_tx, accept_stream_rx) = mpsc::unbounded_channel();
        let (datagram_tx, datagram_rx) = mpsc::channel(16);
        let datagram_queue = Arc::new(DatagramQueue::new(
            AdtpPerf::default().conn_window,
            Arc::new(Notify::new()),
        ));
        let stats = Arc::new(RwLock::new(ConnectionStats::default()));
        let mut cfg = ClientConfig::default();
        cfg.mode = mode;
        let drv = ConnDriver::new(ConnInitParams {
            cid: 2 | u32::from(mode.as_u8()),
            is_client: true,
            mode,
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
            datagram_queue,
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
            initial_rtt_us: None,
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
        assert!(drv.path.retx_peak.is_some());
        assert!(drv.path.retx_peak_weak.is_some());
        // While resuming, concurrent borrow is blocked.
        assert!(cache.borrow_retx(ip, generation).is_none());

        // Mark tx_started on rx_sampler and send enough bytes at peak rate so PeakProbe marks attempted.
        if let Some(rx) = &mut drv.path.rx_sampler {
            rx.tx_started = true;
        }
        let ModeController::Retransmit { cc, .. } = &mut drv.path.ctrl else {
            panic!("expected retransmit controller");
        };
        cc.on_packet_sent(INITIAL_CWND_BYTES, start);
        for ms in 1..=10 {
            cc.on_packet_sent(12_000, start + Duration::from_millis(ms));
        }

        // Send a packet and ACK it with 125ms RTT (high queueing delay = 25ms) so Resume cancels immediately!
        // First register a baseline RTT packet in ARQ so min_rtt = 100ms, then a queued packet with RTT = 135ms.
        let p0 = drv.path.arq.alloc_pn();
        drv.path.arq.on_packet_sent(SentPacket {
            pn: p0,
            sent_at: start,
            bytes: 400_000,
            ack_eliciting: true,
            is_pmtud_probe: false,
            is_fec_repair: false,
            retx_gen: 0,
            stripe: None,
            frames: Vec::new(),
        });
        // Establish 100ms min_rtt and trigger Resume revert via loss (or delay).
        // Deliver RTT 1 at t = start + 100ms with 100ms min_rtt, then RTT 2 at start + 235ms (35ms queue).
        drv.path.arq.rtt.update(100_000, 0);
        // Packet 1 sent at start + 5ms, ACKed at start + 140ms -> RTT = 135ms, min_rtt = 100ms, queue = 35ms!
        let p1 = drv.path.arq.alloc_pn();
        drv.path.arq.on_packet_sent(SentPacket {
            pn: p1,
            sent_at: start + Duration::from_millis(5),
            bytes: 400_000,
            ack_eliciting: true,
            is_pmtud_probe: false,
            is_fec_repair: false,
            retx_gen: 0,
            stripe: None,
            frames: Vec::new(),
        });
        // It takes eight round trips to agree on a queue.
        for _ in 0..8 {
            drv.path.arq.rtt.update(135_000, 0);
        }
        drv.on_ack(p1, 0, &[(p1, 1)], &[], start + Duration::from_millis(140));

        // 1) Resume finished (reverted by 35ms queue): retx_peak Arc lease MUST be released NOW!
        assert!(
            drv.path.retx_peak.is_none(),
            "retx_peak lease must be released when Resume ends"
        );
        assert!(
            drv.path.retx_peak_weak.is_some(),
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
        let p2 = drv.path.arq.alloc_pn();
        drv.path.arq.on_packet_sent(SentPacket {
            pn: p2,
            sent_at: start + Duration::from_millis(140),
            bytes: 400_000,
            ack_eliciting: true,
            is_pmtud_probe: false,
            is_fec_repair: false,
            retx_gen: 0,
            stripe: None,
            frames: Vec::new(),
        });
        drv.on_ack(p2, 0, &[(p2, 1)], &[], start + Duration::from_millis(275));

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
                pn: drv.path.arq.alloc_pn(),
                sent_at: Instant::now(),
                bytes: 100,
                ack_eliciting: true,
                is_pmtud_probe: false,
                is_fec_repair: false,
                retx_gen: 0,
                stripe: None,
                frames: Vec::new(),
            };
            drv.record_sent(packet, true, has_new_data, u64::MAX);
            assert_eq!(drv.path.rx_sampler.as_ref().unwrap().tx_started, started);
        }
    }

    #[test]
    fn a_replacement_route_keeps_its_challenge_rtt() {
        let cache = Arc::new(PathProfileCache::default());
        let (mut drv, _, _) = make_retx_driver("198.51.100.32:443".parse().unwrap(), cache);
        let now = Instant::now();
        let mut next = drv.path.link.clone();
        next.peer.set_port(8443);
        drv.path.stalled = Some(now);
        drv.path.start_probe(next, [7; 8], now);
        let received = now + Duration::from_millis(37);
        assert!(drv.path.on_path_response([7; 8], &drv.path_cfg, received));
        assert_eq!(drv.path.arq.rtt.srtt_us, 37_000);
    }

    #[tokio::test]
    async fn a_replacement_route_keeps_its_stripes() {
        use tokio::io::AsyncWriteExt;

        let cache = Arc::new(PathProfileCache::default());
        let (mut drv, _, _) =
            make_driver("198.51.100.33:443".parse().unwrap(), cache, AdtpMode::Fec);
        let budget = drv.max_frame_budget();
        let now = Instant::now();

        let mut stream = drv.mux.open_stream();
        stream.write_all(b"first").await.unwrap();
        let first = drv.plan_next_tx_packet(0, budget, None, now).unwrap();
        assert_eq!(first.packet.stripe.map(|p| p.stripe), Some(0));
        drv.record_sent(
            first.packet,
            first.has_data_frame,
            first.has_new_data,
            u64::MAX,
        );
        if let ModeController::Fec { stripes_tx, .. } = &mut drv.path.ctrl {
            stripes_tx.close();
        }
        drv.handle_frame(
            Frame::FecAck {
                largest_acked: 1,
                ack_delay_us: 0,
                recv_ranges: vec![(1, 1)],
                fec_ranges: Vec::new(),
                stripes: crate::stripe::StripeReport {
                    complete_before: 1,
                    ..Default::default()
                },
            },
            now + Duration::from_millis(10),
        );
        stream.write_all(b"second").await.unwrap();
        let second = drv
            .plan_next_tx_packet(0, budget, None, now + Duration::from_millis(20))
            .unwrap();
        assert_eq!(second.packet.stripe.map(|p| p.stripe), Some(1));
        drv.record_sent(
            second.packet,
            second.has_data_frame,
            second.has_new_data,
            u64::MAX,
        );

        let mut piece = Vec::new();
        Frame::Stream {
            stream_id: 3,
            offset: 0,
            fin: false,
            data: Bytes::from_static(b"peer"),
        }
        .encode(&mut piece);
        drv.path.ack_rx.on_physical_recv(1, true, false, now);
        drv.handle_frame(
            Frame::Stripe {
                stripe: 0,
                index: 0,
                length_before: 0,
                data: Bytes::from(piece.clone()),
            },
            now,
        );
        drv.handle_frame(
            Frame::Stripe {
                stripe: 1,
                index: 0,
                length_before: 1,
                data: Bytes::from(piece),
            },
            now,
        );

        let stalled_at = now + Duration::from_millis(100);
        drv.path.set_stalled(stalled_at);
        for pkt in drv.path.arq.abandon_in_flight(stalled_at) {
            drv.recover_lost(pkt.frames, pkt.retx_gen.saturating_add(1));
        }
        drv.give_up_stripes();
        drv.retransmit_queue.clear();

        let mut next = drv.path.link.clone();
        next.peer.set_port(8443);
        drv.path.start_probe(next, [9; 8], stalled_at);
        let switched_at = stalled_at + Duration::from_millis(25);
        assert!(
            drv.path
                .on_path_response([9; 8], &drv.path_cfg, switched_at)
        );

        stream.write_all(b"third").await.unwrap();
        let third = drv
            .plan_next_tx_packet(0, budget, None, switched_at)
            .unwrap();
        assert_eq!(third.packet.stripe.map(|p| p.stripe), Some(2));
        drv.record_sent(
            third.packet,
            third.has_data_frame,
            third.has_new_data,
            u64::MAX,
        );
        drv.handle_frame(
            Frame::FecAck {
                largest_acked: 3,
                ack_delay_us: 0,
                recv_ranges: vec![(3, 1)],
                fec_ranges: Vec::new(),
                stripes: crate::stripe::StripeReport {
                    complete_before: 1,
                    ..Default::default()
                },
            },
            switched_at + Duration::from_millis(25),
        );
        assert!(
            drv.path
                .ctrl_queue
                .iter()
                .any(|f| matches!(f, Frame::StripeSkip { before: 2 }))
        );

        drv.path
            .ack_rx
            .on_physical_recv(2, true, false, switched_at);
        let Some(Frame::FecAck { stripes, .. }) = drv.build_ack_frame(switched_at) else {
            panic!("expected FecAck");
        };
        assert_eq!(stripes.complete_before, 1);
    }

    #[tokio::test]
    async fn probes_apply_the_carrier_limit_before_the_next_flush() {
        use crate::carrier::{quic::QuicCarrier, udp::UdpCarrier};
        let cache = Arc::new(PathProfileCache::default());
        let (mut drv, _, _) = make_retx_driver("127.0.0.1:443".parse().unwrap(), cache);
        let udp = UdpCarrier::bind("127.0.0.1:0".parse().unwrap())
            .await
            .unwrap();
        drv.path.link.carrier = Arc::new(QuicCarrier::client(udp, &[4; 32], "test.example", false));
        drv.update_peer_addr("127.0.0.1:8443".parse().unwrap());
        drv.probe_path_mtu(Instant::now()).await;
        assert_eq!(drv.path.max_mtu, 1229);
        assert_eq!(drv.path.current_mtu, 1229);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn a_local_probe_limit_survives_flush() {
        struct Limited;
        impl PacketCarrier for Limited {
            fn max_inner_payload(&self, mtu: usize, _: bool) -> usize {
                mtu - 28
            }
            fn local_addr(&self) -> std::io::Result<SocketAddr> {
                Ok("127.0.0.1:40000".parse().unwrap())
            }
            fn send_inner<'a>(&'a self, _: SocketAddr, _: &'a [u8]) -> CarrierFuture<'a, ()> {
                Box::pin(async { Err(std::io::Error::from_raw_os_error(libc::EMSGSIZE)) })
            }
            fn recv_inner<'a>(&'a self, _: &'a mut [u8]) -> CarrierFuture<'a, (usize, SocketAddr)> {
                Box::pin(std::future::pending())
            }
        }
        let cache = Arc::new(PathProfileCache::default());
        let (mut drv, _, _) = make_retx_driver("198.51.100.32:443".parse().unwrap(), cache);
        drv.path.link.carrier = Arc::new(Limited);
        let now = Instant::now() + Duration::from_secs(11);
        drv.probe_path_mtu(now).await;
        assert_eq!(drv.path.max_mtu, drv.path.current_mtu);
        drv.flush_tx().await;
        assert_eq!(drv.path.max_mtu, drv.path.current_mtu);
        drv.update_peer_addr("198.51.100.33:443".parse().unwrap());
        drv.flush_tx().await;
        assert!(drv.path.max_mtu > drv.path.current_mtu);
    }

    #[test]
    fn a_new_path_learns_nothing_from_its_probes() {
        let cache = Arc::new(PathProfileCache::default());
        let (mut drv, _s_rx, _d_rx) = make_retx_driver("198.51.100.32:443".parse().unwrap(), cache);
        drv.path_cfg.multi = true;
        drv.path.rx_sampler = None;
        let sent = [false, true].map(|data| {
            let pn = drv.path.arq.alloc_pn();
            let packet = SentPacket {
                pn,
                sent_at: Instant::now(),
                bytes: 1200,
                ack_eliciting: true,
                is_pmtud_probe: false,
                is_fec_repair: false,
                retx_gen: 0,
                stripe: None,
                frames: Vec::new(),
            };
            drv.record_sent(packet, data, data, u64::MAX);
            (pn, data)
        });
        // Both are in flight, so the probe is acknowledged after the data has started.
        for (pn, data) in sent {
            let before = drv.path.ctrl.cwnd_bytes();
            let now = Instant::now() + Duration::from_millis(64);
            drv.on_ack(pn, 0, &[(pn, 1)], &[], now);
            assert_eq!(drv.path.ctrl.cwnd_bytes() != before, data);
        }
    }

    #[test]
    fn retx_16_rtt_periodic_save_publishes_learned_path_before_close() {
        let peer: SocketAddr = "198.51.100.30:443".parse().unwrap();
        let ip = peer.ip();
        let generation = calibox_transport::net::network_generation();
        let cache = Arc::new(PathProfileCache::default());
        let (mut drv, _s_rx, _d_rx) = make_retx_driver(peer, Arc::clone(&cache));
        if let Some(rx) = &mut drv.path.rx_sampler {
            rx.tx_started = true;
        }

        let start = Instant::now();
        drv.path.retx_rtt_window_start = start;
        if let ModeController::Retransmit { cc, .. } = &mut drv.path.ctrl {
            cc.on_packet_sent(INITIAL_CWND_BYTES, start);
        }

        // Simulate 17 clean 50ms bulk RTTs without closing the connection.
        for round in 1..=17u64 {
            let sent_at = start + Duration::from_millis((round - 1) * 50);
            let ack_at = start + Duration::from_millis(round * 50);
            let pn = drv.path.arq.alloc_pn();
            drv.path.arq.on_packet_sent(SentPacket {
                pn,
                sent_at,
                bytes: 250_000,
                ack_eliciting: true,
                is_pmtud_probe: false,
                is_fec_repair: false,
                retx_gen: 0,
                stripe: None,
                frames: Vec::new(),
            });
            drv.on_ack(pn, 0, &[(pn, 1)], &[], ack_at);
        }

        // Even before connection close, 16-RTT periodic save must have published the learned path!
        let published = cache
            .borrow_retx(ip, generation)
            .expect("16-RTT periodic retx save must publish learned path before close");
        assert!(!published.reverse);
        assert!(published.rate >= 4_000_000, "got rate={}", published.rate);
    }

    struct PartialBatchCarrier {
        batch_accept: usize,
        wire_packets: std::sync::Mutex<Vec<Vec<u8>>>,
    }

    impl PacketCarrier for PartialBatchCarrier {
        fn max_inner_payload(&self, link_mtu: usize, _is_ipv6: bool) -> usize {
            link_mtu.saturating_sub(28)
        }
        fn local_addr(&self) -> std::io::Result<SocketAddr> {
            Ok("127.0.0.1:40001".parse().unwrap())
        }
        fn supports_segments(&self) -> bool {
            true
        }
        fn try_send_segments_count(
            &self,
            _dst: SocketAddr,
            data: &[u8],
            segment: u16,
        ) -> std::io::Result<usize> {
            let seg = usize::from(segment);
            let mut out = self.wire_packets.lock().unwrap();
            for chunk in data.chunks(seg).take(self.batch_accept) {
                out.push(chunk.to_vec());
            }
            Ok(self.batch_accept)
        }
        fn send_inner<'a>(&'a self, _dst: SocketAddr, packet: &'a [u8]) -> CarrierFuture<'a, ()> {
            self.wire_packets.lock().unwrap().push(packet.to_vec());
            Box::pin(async { Ok(()) })
        }
        fn recv_inner<'a>(&'a self, _buf: &'a mut [u8]) -> CarrierFuture<'a, (usize, SocketAddr)> {
            Box::pin(async { std::future::pending::<std::io::Result<(usize, SocketAddr)>>().await })
        }
    }

    #[tokio::test]
    async fn datagrams_that_fit_without_repairs_stay_within_mtu() {
        let carrier = Arc::new(PartialBatchCarrier {
            batch_accept: 0,
            wire_packets: std::sync::Mutex::default(),
        });
        let (mut drv, _, _) = make_driver(
            "198.51.100.40:443".parse().unwrap(),
            Arc::new(PathProfileCache::default()),
            AdtpMode::Fec,
        );
        drv.path.link.carrier = carrier.clone();
        let room = drv.max_frame_budget();
        drv.datagram_queue.push(Bytes::from(vec![42; room - 3]));
        drv.flush_tx().await;
        let packets = carrier.wire_packets.lock().unwrap();
        let mtu = usize::from(drv.path.current_mtu);
        assert_eq!(packets.len(), 1);
        assert_eq!(packets[0].len(), mtu);
    }

    #[tokio::test]
    async fn partial_batch_carrier_sends_remaining_packets_once_and_counts_error() {
        use tokio::io::AsyncWriteExt;

        let carrier = Arc::new(PartialBatchCarrier {
            batch_accept: 2,
            wire_packets: std::sync::Mutex::new(Vec::new()),
        });
        let (mut drv, _s_rx, _d_rx) = make_driver(
            "198.51.100.40:443".parse().unwrap(),
            Arc::new(PathProfileCache::default()),
            AdtpMode::Fec,
        );
        drv.carrier = carrier.clone();
        drv.path.link.carrier = carrier.clone();
        drv.path.batch_enabled = true;
        if let ModeController::Fec { rate, .. } = &mut drv.path.ctrl {
            let fast = crate::config::StartupOverrides {
                initial_pacing_mib_s: Some(256),
                ..Default::default()
            };
            rate.configure(Default::default(), fast);
        }

        let mut stream = drv.mux.open_stream();
        stream.write_all(&vec![0xAB; 6_000]).await.unwrap();
        drv.flush_tx().await;

        let sent_on_wire = carrier.wire_packets.lock().unwrap().len();
        assert!(
            sent_on_wire >= 4,
            "expected >=4 packets, got {sent_on_wire}"
        );
        assert_eq!(sent_on_wire, drv.path.arq.in_flight_count());
        assert_eq!(drv.send_batch_errors, 1);
    }

    #[test]
    fn trace_emits_50ms_rows_with_all_required_fields() {
        use crate::engine::trace::{ConnTrace, TraceSink};
        use std::sync::atomic::{AtomicU64, Ordering};

        static SEQ: AtomicU64 = AtomicU64::new(0);
        let path = std::env::temp_dir().join(format!(
            "calibox-adtp-trace-test-{}-{}.tsv",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        let _ = std::fs::remove_file(&path);

        let start = Instant::now();
        let sink = TraceSink::open_at(&path, start).unwrap();
        let (mut drv, _s_rx, _d_rx) = make_driver(
            "198.51.100.41:443".parse().unwrap(),
            Arc::new(PathProfileCache::default()),
            AdtpMode::Fec,
        );
        assert!(drv.trace.is_none(), "trace must stay off by default");
        drv.trace = Some(ConnTrace::with_sink(sink, start));

        // t = 0ms emits initial row; t = 20ms (< 50ms) emits nothing; t = 55ms emits second row.
        drv.maybe_trace(start, false);
        drv.maybe_trace(start + Duration::from_millis(20), false);
        let pn = drv.path.arq.alloc_pn();
        drv.path.arq.on_packet_sent(SentPacket {
            pn,
            sent_at: start,
            bytes: 1200,
            ack_eliciting: true,
            is_pmtud_probe: false,
            is_fec_repair: false,
            retx_gen: 0,
            stripe: None,
            frames: vec![Frame::Ping],
        });
        drv.send_batch_errors = 2;
        if let Some(ref mut tr) = drv.trace {
            tr.interval_batch_partial = true;
            tr.note_rto(start + Duration::from_millis(40), 1);
        }
        drv.maybe_trace(start + Duration::from_millis(55), false);

        let content = std::fs::read_to_string(&path).unwrap();
        let _ = std::fs::remove_file(&path);
        let lines: Vec<&str> = content.lines().collect();
        assert_eq!(lines.len(), 3, "expected header + 2 rows, got:\n{content}");
        assert!(lines[0].starts_with("# t_ms\tcwnd\tpacing_bps\tbw_est_bps\tstate\tin_flight\tloss_est\trepair_ratio\tfc_headroom\ttx_queue\tstall_reason\tbatch_errors"));
        let cols: Vec<&str> = lines[2].split('\t').collect();
        assert!(cols.len() >= 12);
        assert_eq!(cols[0], "55");
        assert!(cols[4] == "Startup");
        assert_eq!(cols[5], "1200");
        assert!(cols[10].contains("pto1@15ms"));
        assert!(cols[10].contains("batch_partial"));
        assert_eq!(cols[11], "2");
    }

    #[tokio::test]
    async fn flow_control_limited_sender_does_not_grow_cwnd() {
        use tokio::io::AsyncWriteExt;

        let (mut drv, _s_rx, _d_rx) = make_driver(
            "198.51.100.44:443".parse().unwrap(),
            Arc::new(PathProfileCache::default()),
            AdtpMode::Fec,
        );
        let budget = drv.max_frame_budget();
        let mut t = Instant::now();

        // Baseline 120 ms RTT.
        let hs_pn = drv.path.arq.alloc_pn();
        drv.record_sent_at(
            SentPacket {
                pn: hs_pn,
                sent_at: t,
                bytes: 120,
                ack_eliciting: true,
                is_pmtud_probe: false,
                is_fec_repair: false,
                retx_gen: 0,
                stripe: None,
                frames: Vec::new(),
            },
            false,
            false,
            u64::MAX,
            t,
        );
        t += Duration::from_millis(120);
        drv.on_ack(hs_pn, 0, &[(hs_pn, 1)], &[], t);

        let mut stream = drv.mux.open_stream();
        let stream_id = stream.stream_id();
        let chunk_64k = vec![0x33; 64 * 1024];
        let chunk_256k = vec![0x33; 256 * 1024];
        let mut fc_max = 1_048_576u64;

        // Warm up cwnd > 128 KiB (3 x 256 KiB = 768 KiB of the initial 1 MiB peer stream window).
        for _ in 0..3 {
            stream.write_all(&chunk_256k).await.unwrap();
            let mut pns = Vec::new();
            while drv.mux.has_sendable_data(0) {
                let cwnd = drv.path.ctrl.cwnd_bytes().max((budget * 4) as u64);
                while drv.path.arq.bytes_in_flight < cwnd {
                    let Some(frame) = drv.mux.pop_next_stream_frame(budget - 16, 0) else {
                        break;
                    };
                    let bytes = match &frame {
                        Frame::Stream { data, .. } => data.len() + 24,
                        _ => 64,
                    };
                    let pn = drv.path.arq.alloc_pn();
                    drv.record_sent_at(
                        SentPacket {
                            pn,
                            sent_at: t,
                            bytes,
                            ack_eliciting: true,
                            is_pmtud_probe: false,
                            is_fec_repair: false,
                            retx_gen: 0,
                            stripe: None,
                            frames: Vec::new(),
                        },
                        true,
                        true,
                        u64::MAX,
                        t,
                    );
                    pns.push(pn);
                }
                t += Duration::from_millis(120);
                let recv: Vec<(u64, u64)> = pns.iter().map(|&pn| (pn, 1)).collect();
                drv.on_ack(*pns.last().unwrap(), 0, &recv, &[], t);
                pns.clear();
            }
        }

        // Queue 384 KiB so draining the remaining 256 KiB exhausts the peer stream window while
        // leaving 128 KiB queued in the stream send buffer.
        stream.write_all(&vec![0x33; 384 * 1024]).await.unwrap();
        let mut init_pns = Vec::new();
        while let Some(frame) = drv.mux.pop_next_stream_frame(budget - 16, 0) {
            let bytes = match &frame {
                Frame::Stream { data, .. } => data.len() + 24,
                _ => 64,
            };
            let pn = drv.path.arq.alloc_pn();
            drv.record_sent_at(
                SentPacket {
                    pn,
                    sent_at: t,
                    bytes,
                    ack_eliciting: true,
                    is_pmtud_probe: false,
                    is_fec_repair: false,
                    retx_gen: 0,
                    stripe: None,
                    frames: Vec::new(),
                },
                true,
                true,
                u64::MAX,
                t,
            );
            init_pns.push(pn);
        }
        assert!(drv.mux.is_flow_control_blocked());
        drv.note_app_limited(budget);
        t += Duration::from_millis(120);
        let init_recv: Vec<(u64, u64)> = init_pns.iter().map(|&pn| (pn, 1)).collect();
        drv.on_ack(*init_pns.last().unwrap(), 0, &init_recv, &[], t);

        let cwnd_before = drv.path.ctrl.cwnd_bytes();
        assert!(
            cwnd_before >= 128 * 1024,
            "expected warmed cwnd >= 128 KiB before FC test, got {cwnd_before}"
        );

        // Sustain flow-control-limited sending (64 KiB/RTT) for 20 RTTs.
        for round in 0..20 {
            fc_max += 64 * 1024;
            drv.mux.on_window_update(stream_id, fc_max);
            drv.mux.on_window_update(0, fc_max + 4 * 1024 * 1024);

            let mut pns = Vec::new();
            while let Some(frame) = drv.mux.pop_next_stream_frame(budget - 16, 0) {
                let bytes = match &frame {
                    Frame::Stream { data, .. } => data.len() + 24,
                    _ => 64,
                };
                let pn = drv.path.arq.alloc_pn();
                drv.record_sent_at(
                    SentPacket {
                        pn,
                        sent_at: t,
                        bytes,
                        ack_eliciting: true,
                        is_pmtud_probe: false,
                        is_fec_repair: false,
                        retx_gen: 0,
                        stripe: None,
                        frames: Vec::new(),
                    },
                    true,
                    true,
                    u64::MAX,
                    t,
                );
                pns.push(pn);
            }
            assert!(
                drv.mux.is_flow_control_blocked(),
                "round {round}: stream must remain flow-control blocked"
            );
            drv.note_app_limited(budget);
            assert!(
                !drv.path.arq.is_app_limited(),
                "round {round}: flow-control blocked sender must not be marked app_limited"
            );

            t += Duration::from_millis(120);
            let recv: Vec<(u64, u64)> = pns.iter().map(|&pn| (pn, 1)).collect();
            drv.on_ack(*pns.last().unwrap(), 0, &recv, &[], t);
            stream.write_all(&chunk_64k).await.unwrap();

            let cwnd_now = drv.path.ctrl.cwnd_bytes();
            assert!(
                cwnd_now <= cwnd_before,
                "round {round}: cwnd must not grow while flow-control limited ({cwnd_now} > {cwnd_before})"
            );
        }
    }

    #[tokio::test]
    async fn tx_plan_prioritizes_control_and_avoids_retx_deadlock_under_contracted_cwnd() {
        use tokio::io::AsyncWriteExt;

        let (mut drv, _s_rx, _d_rx) = make_driver(
            "198.51.100.55:443".parse().unwrap(),
            Arc::new(PathProfileCache::default()),
            AdtpMode::Fec,
        );
        let budget = drv.max_frame_budget();
        let now = Instant::now();

        let mut stream = drv.mux.open_stream();
        stream.write_all(&vec![0x44; 16 * 1024]).await.unwrap();

        // Inflate bytes_in_flight above cwnd to simulate a contracted congestion window.
        let cwnd = drv.path.ctrl.cwnd_bytes().max((budget * 4) as u64);
        drv.path.arq.bytes_in_flight = cwnd + 32 * 1024;

        // 1) Control frames must still leave immediately even when both cwnd and pacer block data.
        drv.path.ctrl_queue.push_back(Frame::Ping);
        let repair_wait = Some(now + Duration::from_millis(10));
        let ctrl_plan = drv
            .plan_next_tx_packet(0, budget, repair_wait, now)
            .expect("control frame must bypass cwnd and pacer");
        assert!(!ctrl_plan.has_data_frame);
        assert!(!ctrl_plan.has_new_data);
        assert!(drv.mux.has_sendable_data(0));

        // 2) New stream data alone must stay blocked while bytes_in_flight >= cwnd.
        assert!(drv.plan_next_tx_packet(0, budget, None, now).is_none());

        // 3) Queued ARQ retransmissions must still drain (up to 4 packets/flush) without deadlocking,
        //    while new stream data remains gated behind cwnd.
        drv.retransmit_queue.push_back((
            Frame::Stream {
                stream_id: stream.stream_id(),
                offset: 0,
                fin: false,
                data: Bytes::from_static(b"retx-payload"),
            },
            1,
        ));
        let retx_plan = drv
            .plan_next_tx_packet(0, budget, None, now)
            .expect("retransmit must bypass contracted cwnd when burst_sent < 4");
        assert!(retx_plan.has_data_frame);
        assert!(!retx_plan.has_new_data);
        assert_eq!(retx_plan.packet.retx_gen, 1);

        // Once burst_sent reaches 4 while bytes_in_flight >= cwnd, further retransmits wait.
        drv.retransmit_queue.push_back((
            Frame::Stream {
                stream_id: stream.stream_id(),
                offset: 12,
                fin: false,
                data: Bytes::from_static(b"retx-second"),
            },
            1,
        ));
        assert!(drv.plan_next_tx_packet(4, budget, None, now).is_none());
    }
}
