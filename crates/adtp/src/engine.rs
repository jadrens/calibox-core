//! ADTP v1 Connection Engine:
//! - Unified 10-byte Base Header + Extension Area Handshake (`Init`, `VersionNeg`, `Retry`)
//! - Strict `cid & 1` dual-mode dispatch:
//!   - **FEC Mode (`cid & 1 == 0`, default)**: zero BBR, driven by 2D `UtilityOptimizer` + `dial ∈ [-100, 100]`,
//!     unified 3-in-1 `FEC_ACK`, `FEC_REPAIR`, `DIAL_UPDATE`, conservative stream ARQ fallback
//!   - **Retransmit Mode (`cid & 1 == 1`, explicit)**: zero FEC memory allocation, zero `T_fec_grace`,
//!     minimal `RETX_ACK`, RACK-TLP + `BBRv3` / `Copa`, rejects FEC-only frames
//! - DPLPMTUD via `PING + PADDING`
//! - `AdtpClientPool`, `AdtpListener`, `AdtpConnection`, `AdtpStream`

use std::collections::{HashMap, VecDeque};
use std::net::SocketAddr;
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use bytes::Bytes;
use rand::RngCore;
use tokio::sync::{Notify, mpsc};

use crate::arq::{AckReceiver, ArqSender, SentPacket};
use crate::carrier::{PacketCarrier, bind_carrier_for_client, bind_carrier_for_server};
use crate::cc::{CcStateSnapshot, CongestionController, EdtPacer, build_cc};
use crate::config::{CcAlgo, CipherSuite, ClientConfig, FecCodec, FecPolicy, AdtpMode, ServerConfig};
use crate::crypto::{
    BASE_HDR_LEN, DirectionKeys, EarlyKeys, EarlyReplayGuard, ADTP_VERSION_1, PacketReplayWindow,
    SessionKeys, compute_transcript_hash, derive_handshake_mac_keys, derive_psk_id,
    generate_x25519_keypair,
};
use crate::error::{AdtpError, Result};
use crate::fec::{FecDecoderManager, FecEncoder};
use crate::mux::{AdtpStream, CONN_ERR_STREAM_LIMIT, StreamMuxer};
use crate::optimizer::{PathProfileCache, UtilityObservation, UtilityOptimizer};
use crate::wire::{
    Capabilities, ClientHello, EXT_CLIENT_VERSION, EXT_NONCE, EXT_PSK_ID, FLAG_ACK_ELICITING,
    FLAG_FEC_REPAIR, FLAG_SPIN, Frame, PacketHeader, PacketType, RetryPacket, ServerHello,
    VersionNegotiation, decode_frames, decode_frames_bytes, encode_pmtud_ping_padding, find_ext,
    open_client_hello, open_retry_packet, open_server_hello, open_short_packet_bytes,
    open_version_negotiation, parse_client_hello_header, seal_client_hello, seal_retry_packet,
    seal_server_hello, seal_short_packet_into, seal_version_negotiation,
};

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

/// Live connection telemetry snapshot.
#[derive(Clone, Debug)]
pub struct ConnectionStats {
    pub cid: u32,
    pub mode: AdtpMode,
    pub dial: i8,
    pub negotiated_version: u16,
    pub cipher_suite: CipherSuite,
    pub fec_allocated: bool,
    pub fec_codec: FecCodec,
    pub fec_redundancy_bps: u16,
    pub optimizer_x: f64,
    pub optimizer_y: f64,
    pub optimizer_utility: f64,
    /// `None` in FEC Mode (BBR completely dropped); `Some(algo)` in Retransmit Mode.
    pub cc_algo: Option<CcAlgo>,
    pub srtt_us: u64,
    pub min_rtt_us: u64,
    pub d_avg_us: u32,
    pub d_p95_us: u32,
    pub cwnd_bytes: u64,
    pub pacing_rate_bps: u64,
    pub current_mtu: u16,
    pub packets_sent: u64,
    pub packets_recv: u64,
    pub fec_recovered: u64,
    pub fec_recovered_peer: u64,
    pub retransmissions: u64,
    pub fec_frames_rejected: u64,
    pub zero_rtt_accepted: bool,
    pub path_cache_hit: bool,
    /// Measured peak or reverse estimate before scaling, in bytes/sec (0 if absent).
    pub warm_start_peak_bps: u64,
    /// The trial was based on reverse traffic, not a measured send peak.
    pub rx_warm_started: bool,
    /// Selected BBR startup profile, or fec-full after validated FEC peak reuse.
    pub startup_profile: &'static str,
    pub active_streams: usize,
    pub peer_addr: SocketAddr,
}

impl Default for ConnectionStats {
    fn default() -> Self {
        Self {
            cid: 0,
            mode: AdtpMode::Fec,
            dial: 0,
            negotiated_version: ADTP_VERSION_1,
            cipher_suite: CipherSuite::None,
            fec_allocated: true,
            fec_codec: FecCodec::RlcGf256,
            fec_redundancy_bps: 0,
            optimizer_x: 1.0,
            optimizer_y: 0.0,
            optimizer_utility: 0.0,
            cc_algo: None,
            srtt_us: 100_000,
            min_rtt_us: 100_000,
            d_avg_us: 100_000,
            d_p95_us: 100_000,
            cwnd_bytes: 256 * 1024,
            pacing_rate_bps: 10_000_000,
            current_mtu: 1380,
            packets_sent: 0,
            packets_recv: 0,
            fec_recovered: 0,
            fec_recovered_peer: 0,
            retransmissions: 0,
            fec_frames_rejected: 0,
            zero_rtt_accepted: false,
            path_cache_hit: false,
            warm_start_peak_bps: 0,
            rx_warm_started: false,
            startup_profile: "base",
            active_streams: 0,
            peer_addr: "0.0.0.0:0".parse().unwrap(),
        }
    }
}

/// Received datagrams buffered per connection while the application is not reading them.
/// Datagrams are unreliable, so anything beyond this is dropped instead of growing memory.
const DATAGRAM_RX_QUEUE: usize = 1024;
/// Consecutive losses of packets larger than the base MTU (with no such packet acknowledged
/// in between) after which the path MTU is assumed to have shrunk.
const MTU_BLACKHOLE_LOSSES: u32 = 6;
/// Consecutive carrier receive errors after which a receive loop gives up.
const MAX_CONSECUTIVE_RECV_ERRORS: u32 = 64;

fn is_msg_too_big(e: &std::io::Error) -> bool {
    #[cfg(unix)]
    {
        e.raw_os_error() == Some(libc::EMSGSIZE)
    }
    #[cfg(windows)]
    {
        e.raw_os_error() == Some(10040)
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = e;
        false
    }
}

/// What a carrier receive loop should do after `recv_inner` failed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum RecvErrorAction {
    /// Keep receiving, after sleeping for the given back-off.
    Retry(Duration),
    /// The carrier is unusable; stop the loop.
    Fatal,
}

/// Classify a carrier receive error. A single failed `recv` (ICMP-induced `ECONNREFUSED`,
/// `EINTR`, a transient TUN read error, ...) must not take down a listener or connection;
/// only errors that mean the carrier itself is gone, or a long unbroken run of failures, do.
fn classify_recv_error(e: &std::io::Error, consecutive: u32) -> RecvErrorAction {
    use std::io::ErrorKind as K;
    if matches!(
        e.kind(),
        K::UnexpectedEof | K::NotConnected | K::BrokenPipe | K::InvalidInput | K::Unsupported
    ) || consecutive >= MAX_CONSECUTIVE_RECV_ERRORS
    {
        return RecvErrorAction::Fatal;
    }
    #[cfg(unix)]
    if matches!(e.raw_os_error(), Some(libc::EBADF | libc::ENOTSOCK | libc::ENODEV)) {
        return RecvErrorAction::Fatal;
    }
    let backoff = if consecutive <= 4 {
        Duration::ZERO
    } else {
        Duration::from_millis(1u64 << (consecutive - 4).min(7))
    };
    RecvErrorAction::Retry(backoff)
}

/// Split a `STREAM` frame so the first part carries at most `max_data` bytes.
fn split_stream_frame(frame: Frame, max_data: usize) -> (Frame, Option<Frame>) {
    match frame {
        Frame::Stream {
            stream_id,
            offset,
            fin,
            mut data,
        } if max_data > 0 && data.len() > max_data => {
            let tail = data.split_off(max_data);
            (
                Frame::Stream {
                    stream_id,
                    offset,
                    fin: false,
                    data,
                },
                Some(Frame::Stream {
                    stream_id,
                    offset: offset + max_data as u64,
                    fin,
                    data: tail,
                }),
            )
        }
        other => (other, None),
    }
}

enum ConnCommand {
    OpenStream {
        reply: tokio::sync::oneshot::Sender<Result<AdtpStream>>,
    },
    SendDatagram(Bytes),
    SetDial(i8),
    MigratePeer(SocketAddr),
    Close {
        code: u64,
        reason: String,
    },
}

/// Handle to an established ADTP v1 connection (client or server side).
#[derive(Clone)]
pub struct AdtpConnection {
    cid: u32,
    mode: AdtpMode,
    cmd_tx: mpsc::UnboundedSender<ConnCommand>,
    accept_stream_rx: Arc<tokio::sync::Mutex<mpsc::UnboundedReceiver<AdtpStream>>>,
    datagram_rx: Arc<tokio::sync::Mutex<mpsc::Receiver<Bytes>>>,
    stats: Arc<RwLock<ConnectionStats>>,
}

impl AdtpConnection {
    #[inline]
    pub fn cid(&self) -> u32 {
        self.cid
    }

    #[inline]
    pub fn mode(&self) -> AdtpMode {
        self.mode
    }

    pub fn stats(&self) -> ConnectionStats {
        self.stats.read().unwrap().clone()
    }

    #[inline]
    pub fn is_closed(&self) -> bool {
        self.cmd_tx.is_closed()
    }

    pub fn peer_addr(&self) -> SocketAddr {
        self.stats.read().unwrap().peer_addr
    }

    pub async fn open_stream(&self) -> Result<AdtpStream> {
        let (tx, rx) = tokio::sync::oneshot::channel();
        self.cmd_tx
            .send(ConnCommand::OpenStream { reply: tx })
            .map_err(|_| AdtpError::Closed {
                code: 0,
                reason: "connection task closed".into(),
            })?;
        rx.await.map_err(|_| AdtpError::Closed {
            code: 0,
            reason: "connection closed before stream opened".into(),
        })?
    }

    pub async fn accept_stream(&self) -> Result<AdtpStream> {
        let mut rx = self.accept_stream_rx.lock().await;
        rx.recv().await.ok_or_else(|| AdtpError::Closed {
            code: 0,
            reason: "connection closed".into(),
        })
    }

    pub fn send_datagram(&self, data: Bytes) -> Result<()> {
        self.cmd_tx
            .send(ConnCommand::SendDatagram(data))
            .map_err(|_| AdtpError::Closed {
                code: 0,
                reason: "connection closed".into(),
            })
    }

    pub async fn recv_datagram(&self) -> Result<Bytes> {
        let mut rx = self.datagram_rx.lock().await;
        rx.recv().await.ok_or_else(|| AdtpError::Closed {
            code: 0,
            reason: "connection closed".into(),
        })
    }

    /// Dynamically update the FEC `UtilityOptimizer` dial (`-100..=100`) and notify peer via `DIAL_UPDATE`.
    pub fn set_dial(&self, dial: i8) -> Result<()> {
        if !(-100..=100).contains(&dial) {
            return Err(AdtpError::InvalidConfig("dial must be in -100..=100".into()));
        }
        if self.mode.is_retransmit() {
            return Err(AdtpError::InvalidConfig(
                "set_dial is only supported in FEC mode".into(),
            ));
        }
        self.cmd_tx
            .send(ConnCommand::SetDial(dial))
            .map_err(|_| AdtpError::Closed {
                code: 0,
                reason: "connection closed".into(),
            })
    }

    pub fn migrate_peer(&self, new_peer: SocketAddr) -> Result<()> {
        self.cmd_tx
            .send(ConnCommand::MigratePeer(new_peer))
            .map_err(|_| AdtpError::Closed {
                code: 0,
                reason: "connection closed".into(),
            })
    }

    pub fn close(&self, code: u64, reason: impl Into<String>) {
        let _ = self.cmd_tx.send(ConnCommand::Close {
            code,
            reason: reason.into(),
        });
    }

    /// Resolve once the connection driver has terminated. Unlike a bare `Notify`, this also
    /// resolves when the connection was already closed before the call.
    pub async fn closed(&self) {
        self.cmd_tx.closed().await;
    }
}

// ---------------------------------------------------------------------------
// Mode-Dedicated Controller (Compile-Time Isolation of FEC vs Retransmit)
// ---------------------------------------------------------------------------

enum ModeController {
    /// Default FEC Mode (`cid & 1 == 0`): zero BBR; driven purely by 2D `UtilityOptimizer`.
    Fec {
        optimizer: Box<UtilityOptimizer>,
        fec_enc: Box<FecEncoder>,
        fec_dec: Box<FecDecoderManager>,
        dial_seq: u32,
        peer_dial_seq: u32,
        fec_codec: FecCodec,
        fec_policy: FecPolicy,
        fec_max_window: u8,
        fec_fixed_redundancy_bps: u16,
        last_redundancy_bps: u16,
        rtt_window_active: bool,
        rtt_window_start: Instant,
        interval_goodput_bytes: u64,
        interval_delivery_bytes: u64,
        interval_max_sampler_bps: u64,
        interval_has_non_app_limited: bool,
        interval_phys_recv: u64,
        interval_phys_lost: u64,
        interval_burst_sum: f64,
        interval_burst_cnt: u64,
        interval_rank_deficit: u16,
        last_unrec_count: u64,
    },
    /// Explicit Retransmit Mode (`cid & 1 == 1`): zero FEC memory allocation; RACK-TLP + BBRv3/Copa.
    Retransmit {
        cc: Box<dyn CongestionController>,
        cc_algo: CcAlgo,
    },
}

impl ModeController {
    #[allow(clippy::too_many_arguments)]
    fn new_fec(
        dial: i8,
        mss: usize,
        fec_codec: FecCodec,
        fec_policy: FecPolicy,
        fec_max_window: u8,
        fec_fixed_redundancy_bps: u16,
        fixed_k: u8,
        fixed_m: u8,
        simd: crate::config::SimdMode,
        replay_window: usize,
        now: Instant,
    ) -> Self {
        let init_bps = if fec_policy == FecPolicy::Fixed {
            fec_fixed_redundancy_bps
        } else {
            0 // Mandatory zero-loss start: 0% redundancy until loss is observed
        };
        let mut fec_enc = Box::new(FecEncoder::new(1, fec_codec, fec_max_window, init_bps, simd));
        if fec_policy == FecPolicy::Fixed && fec_codec == FecCodec::RsBlock {
            fec_enc.set_rs_params(fixed_k, fixed_m);
        }
        let fec_dec = Box::new(FecDecoderManager::new(1, simd, replay_window));
        let optimizer = Box::new(UtilityOptimizer::new(dial, mss, fec_max_window.min(32)));
        Self::Fec {
            optimizer,
            fec_enc,
            fec_dec,
            dial_seq: 0,
            peer_dial_seq: 0,
            fec_codec,
            fec_policy,
            fec_max_window,
            fec_fixed_redundancy_bps,
            last_redundancy_bps: init_bps,
            rtt_window_active: false,
            rtt_window_start: now,
            interval_goodput_bytes: 0,
            interval_delivery_bytes: 0,
            interval_max_sampler_bps: 0,
            interval_has_non_app_limited: false,
            interval_phys_recv: 0,
            interval_phys_lost: 0,
            interval_burst_sum: 0.0,
            interval_burst_cnt: 0,
            interval_rank_deficit: 0,
            last_unrec_count: 0,
        }
    }

    fn new_retransmit(
        cc_algo: CcAlgo,
        up_bps: u64,
        guard_delay_ms: u16,
        ml_startup: bool,
    ) -> Self {
        let resolved = match cc_algo {
            CcAlgo::Auto => CcAlgo::Bbr3,
            other => other,
        };
        let snap = CcStateSnapshot::default();
        let mut cc = build_cc(resolved, &snap, up_bps, guard_delay_ms);
        cc.set_ml_startup(ml_startup);
        Self::Retransmit {
            cc,
            cc_algo: resolved,
        }
    }

    #[inline]
    fn cwnd_bytes(&self) -> u64 {
        match self {
            ModeController::Fec { optimizer, .. } => optimizer.decision().cwnd_bytes as u64,
            ModeController::Retransmit { cc, .. } => cc.cwnd_bytes(),
        }
    }

    #[inline]
    fn pacing_rate_bps(&self) -> u64 {
        match self {
            ModeController::Fec { optimizer, .. } => optimizer.decision().pacing_rate_bps as u64,
            ModeController::Retransmit { cc, .. } => cc.pacing_rate_bps(),
        }
    }
}

// ---------------------------------------------------------------------------
// Connection State & Driver Loop
// ---------------------------------------------------------------------------

struct ConnInitParams {
    cid: u32,
    is_client: bool,
    mode: AdtpMode,
    dial: i8,
    peer_addr: SocketAddr,
    carrier: Arc<dyn PacketCarrier>,
    tx_keys: DirectionKeys,
    rx_keys: DirectionKeys,
    fec_cfg: crate::config::FecConfig,
    startup: crate::config::Startup,
    startup_overrides: crate::config::StartupOverrides,
    cc_cfg: crate::config::CongestionConfig,
    mtu_cfg: crate::config::MtuConfig,
    perf: crate::config::AdtpPerf,
    peer_caps: Capabilities,
    keepalive: Duration,
    idle_timeout: Duration,
    initial_frames_in: Vec<Frame>,
    stats: Arc<RwLock<ConnectionStats>>,
    accept_stream_tx: mpsc::UnboundedSender<AdtpStream>,
    datagram_tx: mpsc::Sender<Bytes>,
    /// `max_streams` this endpoint advertised in its own capabilities.
    local_max_streams: u64,
    on_close: Option<Box<dyn FnOnce(u32) + Send>>,
    path_cache: Option<Arc<PathProfileCache>>,
}

/// Two consecutive active windows guard against receive batching and idle gaps.
#[derive(Default)]
struct RxSampler {
    start: Option<Instant>,
    bytes: u64,
    previous: Option<u64>,
    peak: Option<(u64, Instant)>,
    ping_sent: bool,
    tx_started: bool,
}

impl RxSampler {
    fn record(&mut self, bytes: usize, now: Instant) -> bool {
        if bytes == 0 {
            return false;
        }
        let elapsed = now.saturating_duration_since(*self.start.get_or_insert(now));
        self.bytes += bytes as u64;
        let probe = !self.ping_sent && self.bytes >= 16 * 1024;
        self.ping_sent |= probe;
        if elapsed >= Duration::from_millis(20) {
            if elapsed <= Duration::from_millis(80) && self.bytes >= 32 * 1024 {
                let rate = self.bytes * 1_000_000 / elapsed.as_micros() as u64;
                if let Some(prev) = self.previous.replace(rate) {
                    let sustained = prev.min(rate);
                    if self.peak.is_none_or(|(old, _)| sustained > old) {
                        self.peak = Some((sustained, now));
                    }
                }
            } else {
                self.previous = None;
            }
            self.bytes = 0;
            self.start = Some(now);
        }
        probe
    }

    fn hint(&self, rtt: &crate::arq::RttEstimator) -> Option<crate::cc::RetxPath> {
        let (rate, observed) = self.peak?;
        if !rtt.has_sample() || !(2_000..=500_000).contains(&rtt.min_rtt_us) {
            return None;
        }
        Some(crate::cc::RetxPath {
            reverse: true,
            rate,
            observed,
            rtt_us: rtt.min_rtt_us,
        })
    }
}

struct ConnDriver {
    cid: u32,
    mode: AdtpMode,
    peer_addr: SocketAddr,
    carrier: Arc<dyn PacketCarrier>,
    tx_keys: DirectionKeys,
    rx_keys: DirectionKeys,
    mux: StreamMuxer,
    tx_notify: Arc<Notify>,
    arq: ArqSender,
    ack_rx: AckReceiver,
    replay_win: PacketReplayWindow,
    pacer: EdtPacer,
    pacer_deadline: Option<Instant>,
    ctrl: ModeController,
    ctrl_queue: VecDeque<Frame>,
    retransmit_queue: VecDeque<Frame>,
    pending_repairs: VecDeque<crate::fec::FecRepairOutput>,
    datagram_queue: VecDeque<Bytes>,
    stats: Arc<RwLock<ConnectionStats>>,
    keepalive: Duration,
    idle_timeout: Duration,
    current_mtu: u16,
    max_mtu: u16,
    /// Base MTU the connection started with; PMTUD falls back to it on a suspected blackhole.
    initial_mtu: u16,
    mtu_blackhole_losses: u32,
    last_pmtud_probe: Instant,
    pmtud_probe_pn: Option<(u64, u16)>,
    last_activity: Instant,
    last_send: Instant,
    largest_rx_pn: u64,
    spin_bit: bool,
    peer_spin: bool,
    closed: bool,
    datagram_tx: mpsc::Sender<Bytes>,
    on_close: Option<Box<dyn FnOnce(u32) + Send>>,
    path_cache: Option<Arc<PathProfileCache>>,
    path_cache_hit: bool,
    retx_generation: Option<u64>,
    rx_sampler: Option<RxSampler>,
    retx_peak: Option<Arc<crate::cc::RetxPath>>,
    peer_ip_migrated: bool,
    last_cache_save_rtt: u64,
    // Local telemetry counters flushed in batches inside `sync_stats()` to avoid
    // per-packet `RwLock::write()` contention on the TX/RX hot path.
    packets_sent: u64,
    packets_recv: u64,
    fec_recovered: u64,
    retransmissions: u64,
    fec_frames_rejected: u64,
    last_stats_sync: Instant,
    stats_dirty: bool,
    // Reusable scratch buffers eliminating per-packet heap allocations on TX.
    tx_plain_buf: Vec<u8>,
    tx_wire_buf: Vec<u8>,
    tx_tmp_buf: Vec<u8>,
    batch: Vec<SentPacket>,
    batch_wire: Vec<u8>,
    batch_enabled: bool,
}

impl ConnDriver {
    fn new(p: ConnInitParams) -> Self {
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
                p.fec_cfg.codec,
                p.fec_cfg.policy,
                p.fec_cfg.max_window.min(p.perf.fec_max_window),
                p.fec_cfg.fixed_redundancy_bps,
                p.fec_cfg.fixed_k,
                p.fec_cfg.fixed_m,
                p.perf.gf256_fec,
                p.perf.replay_window_packets,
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
                retx_peak = Some(path);
            }
        }
        if let ModeController::Fec {
            ref mut optimizer,
            ref mut fec_enc,
            fec_codec,
            fec_policy,
            fec_max_window,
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
                    let epoch = fec_enc.epoch();
                    fec_enc.reconfigure(epoch, fec_codec, fec_max_window, target_bps);
                }
            }
        }
        let fec_grace = match p.mode {
            AdtpMode::Fec => Duration::ZERO, // Starts 0 on clean link; raised dynamically when y > 0
            AdtpMode::Retransmit => Duration::ZERO,
        };
        let tx_notify = Arc::new(Notify::new());
        let mut mux = StreamMuxer::new(
            p.is_client,
            p.perf.conn_window as u64,
            p.peer_caps.max_data,
            p.perf.stream_window as u64,
            p.peer_caps.max_stream_data,
            Arc::clone(&tx_notify),
            p.accept_stream_tx,
        );
        mux.set_stream_limits(p.local_max_streams, p.peer_caps.max_streams);
        let mut drv = Self {
            cid: p.cid,
            mode: p.mode,
            peer_addr: p.peer_addr,
            batch_enabled: p.carrier.supports_segments(),
            carrier: p.carrier,
            tx_keys: p.tx_keys,
            rx_keys: p.rx_keys,
            mux,
            tx_notify,
            arq: ArqSender::new(fec_grace),
            ack_rx: AckReceiver::new(p.perf.replay_window_packets),
            replay_win: PacketReplayWindow::new(p.perf.replay_window_packets),
            pacer: EdtPacer::new(24 * 1024),
            pacer_deadline: None,
            ctrl,
            ctrl_queue: VecDeque::new(),
            retransmit_queue: VecDeque::new(),
            pending_repairs: VecDeque::new(),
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
            datagram_tx: p.datagram_tx,
            on_close: p.on_close,
            path_cache: p.path_cache,
            path_cache_hit,
            retx_generation,
            rx_sampler: (retx_generation.is_some() && p.cc_cfg.rx_warm_start)
                .then(RxSampler::default),
            retx_peak,
            peer_ip_migrated: false,
            last_cache_save_rtt: 0,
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
        for f in p.initial_frames_in {
            drv.handle_frame(f, now);
        }
        drv.sync_stats();
        drv
    }

    fn max_frame_budget(&self) -> usize {
        usize::from(self.current_mtu)
            .saturating_sub(BASE_HDR_LEN + self.tx_keys.suite.tag_len())
            .max(256)
    }

    /// Persist the current learned path profile to `path_cache` for `ip` if valid.
    fn save_path_profile(&self, ip: std::net::IpAddr) {
        if let ModeController::Fec { ref optimizer, .. } = self.ctrl
            && let Some(ref cache) = self.path_cache
        {
            cache.save_fec(ip, optimizer);
        } else if let ModeController::Retransmit { cc, .. } = &self.ctrl
            && let Some(generation) = self.retx_generation
            && let Some(cache) = &self.path_cache
            && let Some(path) = cc
                .learned_path()
                .or_else(|| self.rx_sampler.as_ref()?.hint(&self.arq.rtt))
            && generation == calibox_transport::net::network_generation()
        {
            let confirmed = if cc.confirmed_decline() {
                self.retx_peak.as_ref()
            } else {
                None
            };
            cache.put_retx(ip, generation, path, confirmed);
        }
    }

    /// Update `peer_addr` on active/passive migration, guarding `PathProfileCache` against
    /// poisoning the new IP with metrics learned on the old IP.
    fn update_peer_addr(&mut self, new_peer: SocketAddr) {
        let old_ip = self.peer_addr.ip();
        if new_peer.ip() != old_ip {
            if !self.peer_ip_migrated {
                self.save_path_profile(old_ip);
            }
            self.peer_ip_migrated = true;
            self.retx_peak = None;
            self.rx_sampler = None;
            if let ModeController::Retransmit { cc, .. } = &mut self.ctrl {
                cc.cancel_resume();
                cc.set_ml_startup(false);
            }
            // The MTU discovered on the old path says nothing about the new one.
            self.fallback_to_initial_mtu(Instant::now());
        }
        self.peer_addr = new_peer;
    }

    /// Drop back to the base MTU and restart discovery (path MTU shrank or path changed).
    fn fallback_to_initial_mtu(&mut self, now: Instant) {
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
    fn note_large_packet_loss(&mut self, wire_bytes: usize, now: Instant) {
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
    fn on_send_error(&mut self, e: &std::io::Error, now: Instant) {
        if is_msg_too_big(e) {
            self.fallback_to_initial_mtu(now);
        }
        tracing::debug!(cid = self.cid, error = %e, "adtp carrier send failed");
    }

    /// Put frames taken out of the queues / mux back after their packet could not be sealed
    /// or handed to the carrier. Stream offsets already advanced, so reliable frames go to
    /// the front of the retransmit queue (they carry explicit offsets); datagrams go back to
    /// their queue; ACK / PING / PADDING are regenerated on demand and can be dropped.
    fn requeue_unsent(&mut self, frames: Vec<Frame>) {
        for f in frames.into_iter().rev() {
            match f {
                Frame::Datagram { data } => self.datagram_queue.push_front(data),
                Frame::Padding
                | Frame::Ping
                | Frame::RetxAck { .. }
                | Frame::FecAck { .. }
                | Frame::FecRepair { .. } => {}
                other => self.retransmit_queue.push_front(other),
            }
        }
    }

    /// Transmit any queued control frames (e.g. `Frame::Close`) immediately without
    /// touching stream data or EDT pacer state, ensuring graceful peer shutdown on close.
    async fn flush_ctrl_only(&mut self) {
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

    async fn run(
        mut self,
        mut inbound_rx: mpsc::UnboundedReceiver<(SocketAddr, Bytes)>,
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

            tokio::select! {
                biased;
                maybe_pkt = inbound_rx.recv() => {
                    match maybe_pkt {
                        Some((src, pkt)) => {
                            self.on_raw_packet(src, &pkt).await;
                            while let Ok((src2, pkt2)) = inbound_rx.try_recv() {
                                self.on_raw_packet(src2, &pkt2).await;
                                if self.closed { break; }
                            }
                            self.sync_stats_throttled(Instant::now());
                        }
                        None => break,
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
                        tokio::time::sleep_until(tokio::time::Instant::from_std(dl)).await;
                    }
                }, if self.pacer_deadline.is_some() => {
                    self.pacer_deadline = None;
                }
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

        self.sync_stats();
        self.mux.close_all();
        if let Some(cb) = self.on_close.take() {
            cb(self.cid);
        }
    }

    fn handle_command(&mut self, cmd: ConnCommand) {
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
                self.ctrl_queue.push_back(Frame::PathChallenge { data: token });
                self.sync_stats();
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

    async fn on_raw_packet(&mut self, src: SocketAddr, pkt: &Bytes) {
        let now = Instant::now();
        let Ok((hdr, full_pn, plain)) =
            open_short_packet_bytes(&self.rx_keys, self.largest_rx_pn, pkt)
        else {
            return;
        };
        if hdr.cid != self.cid {
            return;
        }
        if !self.replay_win.is_acceptable(full_pn) {
            if self.ack_rx.is_fec_only_recovered(full_pn) {
                // Late physical arrival of a packet previously recovered via FEC
                // (e.g. Wi-Fi jitter reordering). Record physical reception so the
                // sender deducts this spurious FEC loss, without re-delivering frames.
                self.ack_rx
                    .on_physical_recv(full_pn, false, (hdr.flags & FLAG_FEC_REPAIR) != 0, now);
            }
            return;
        }
        // Decode frames before mutating replay_win / peer_addr so pure rejected
        // FEC frames on a Retransmit connection cannot poison replay_win or migrate peer_addr.
        let Ok(frames) = decode_frames_bytes(&plain) else {
            return;
        };
        if self.mode.is_retransmit()
            && !frames.is_empty()
            && frames.iter().all(|f| f.is_fec_only())
        {
            self.fec_frames_rejected += frames.len() as u64;
            return;
        }

        let is_fec_repair = (hdr.flags & FLAG_FEC_REPAIR) != 0;
        // Feed non-repair source packet into FEC decoder while `plain` is live.
        let fec_recovered = if let ModeController::Fec { fec_dec, .. } = &mut self.ctrl
            && !is_fec_repair
        {
            fec_dec.on_source_packet(full_pn, &plain)
        } else {
            Vec::new()
        };

        self.replay_win.mark_received(full_pn);
        if full_pn > self.largest_rx_pn {
            self.largest_rx_pn = full_pn;
        }
        self.last_activity = now;
        if src != self.peer_addr {
            self.update_peer_addr(src);
        }
        let rx_spin = (hdr.flags & FLAG_SPIN) != 0;
        self.peer_spin = rx_spin;
        self.spin_bit = !rx_spin;

        let ack_eliciting = (hdr.flags & FLAG_ACK_ELICITING) != 0;
        self.ack_rx
            .on_physical_recv(full_pn, ack_eliciting, is_fec_repair, now);
        self.packets_recv += 1;

        if !fec_recovered.is_empty() {
            self.process_fec_recovered(fec_recovered, now);
        }

        for frame in frames {
            self.handle_frame(frame, now);
        }
    }

    fn process_fec_recovered(&mut self, recovered: Vec<crate::fec::RecoveredPacket>, now: Instant) {
        for rec in recovered {
            if !self.replay_win.is_acceptable(rec.pn) {
                continue;
            }
            self.replay_win.mark_received(rec.pn);
            self.ack_rx.on_fec_recovered(rec.pn, now);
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

    fn handle_frame(&mut self, frame: Frame, now: Instant) {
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
                self.ctrl_queue.push_back(Frame::PathResponse { data });
            }
            Frame::PathResponse { .. } => {}
            Frame::Close { .. } => {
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
            Frame::FecRepair {
                epoch_id,
                codec,
                base_pn,
                window_size,
                repair_index,
                seed,
                payload,
            } => {
                let repair_meta = u32::from(seed) | (u32::from(repair_index) << 16);
                let recovered = if let ModeController::Fec { fec_dec, .. } = &mut self.ctrl {
                    fec_dec.on_repair_packet(
                        epoch_id as u16,
                        codec,
                        base_pn,
                        window_size,
                        repair_meta,
                        &payload,
                    )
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
    fn on_ack(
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
        let outcome = self.arq.on_ack_received(
            largest_acked,
            ack_delay_us,
            recv_ranges,
            fec_ranges,
            now,
        );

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
            for f in lost.frames {
                if !matches!(
                    f,
                    Frame::Datagram { .. }
                        | Frame::Padding
                        | Frame::Ping
                        | Frame::RetxAck { .. }
                        | Frame::FecAck { .. }
                        | Frame::FecRepair { .. }
                ) {
                    self.retransmit_queue.push_back(f);
                    self.retransmissions += 1;
                }
            }
        }

        let rtt_us = self.arq.rtt.latest_rtt_us;
        let min_rtt_us = self.arq.rtt.min_rtt_us;
        let srtt_us = self.arq.rtt.srtt_us;
        let q_delay_us = self.arq.rtt.queueing_delay_us();
        let frame_budget = self.max_frame_budget().max(512);

        match &mut self.ctrl {
            ModeController::Retransmit { cc, .. } => {
                // Before data starts only ARQ needs the control packet RTT.
                if self.rx_sampler.as_ref().is_some_and(|rx| !rx.tx_started) {
                    return;
                }
                cc.on_rate_sample(outcome.rate_sample);
                cc.on_ack(
                    outcome.physical_acked_bytes,
                    0,
                    lost_bytes,
                    srtt_us,
                    min_rtt_us,
                    q_delay_us,
                    now,
                );
            }
            ModeController::Fec {
                optimizer,
                fec_enc,
                fec_codec,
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
                ..
            } => {
                let stale_idle_dur =
                    Duration::from_micros(srtt_us.clamp(4_000, 500_000).saturating_mul(2));
                if !*rtt_window_active
                    || (*interval_goodput_bytes < 6 * 1024
                        && now.saturating_duration_since(*rtt_window_start) > stale_idle_dur)
                {
                    // Reset stale window after idle / app-limited pauses so small RPCs or
                    // keepalives before a bulk transfer do not deflate the initial bandwidth sample.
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

                // Track packet-level delivery rate sample (IETF draft-cheng-iccrg-delivery-rate-estimation)
                if outcome.rate_sample.delivery_rate_bps > 0 {
                    if outcome.rate_sample.delivery_rate_bps > *interval_max_sampler_bps {
                        *interval_max_sampler_bps = outcome.rate_sample.delivery_rate_bps;
                    }
                    if !outcome.rate_sample.is_app_limited {
                        *interval_has_non_app_limited = true;
                    }
                }

                // ACK-clocked HyStart++ exponential cwnd growth during ColdStart
                let acked_useful = outcome.physical_acked_bytes + outcome.fec_recovered_bytes;
                optimizer.on_startup_ack(
                    outcome.physical_acked_bytes,
                    lost_pkts > 0 || outcome.fec_recovered_packets > 0,
                    rtt_us,
                    now,
                );
                optimizer.on_ack_progress(acked_useful);

                // Accumulate per-RTT observables for UtilityOptimizer:
                // - `interval_goodput_bytes`: payload/data bytes (physical data + FEC-recovered data)
                // - `interval_delivery_bytes`: total physical wire bytes delivered (data + FEC repairs)
                *interval_goodput_bytes += acked_useful;
                *interval_delivery_bytes += outcome.physical_acked_wire_bytes;
                *interval_phys_recv += outcome.physical_acked_packets;
                // RFC 9265: FEC-recovered packets are physical losses on the wire,
                // EXCEPT confirmed spurious losses (reordered packets that arrived physically).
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

                fec_enc.ack_decoded_upto(largest_acked);

                // HARQ Type-II: when receiver reports rank_deficit on an active FEC link,
                // immediately queue incremental repair packets over the current/recent block.
                if rank_deficit > 0 && *last_redundancy_bps > 0 {
                    let extra = usize::from(rank_deficit.min(3));
                    for _ in 0..extra {
                        if let Some(rep) = fec_enc.emit_incremental_repair() {
                            self.pending_repairs.push_back(rep);
                        }
                    }
                }

                let rtt_period = Duration::from_micros(srtt_us.clamp(4_000, 120_000));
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
                    // Use full-RTT window delivery rate as the primary steady-state capacity signal
                    // (immune to sub-RTT burst spikes); only use the packet-level sampler when the
                    // full-RTT window was app-limited (intermittent RPC/web bursts) to prevent idle
                    // gaps inside `dt` from under-estimating capacity.
                    let delivery_bps = if !*interval_has_non_app_limited && *interval_max_sampler_bps > 0 {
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

                    // Reset interval accumulators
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

                    // Periodically snapshot steady-state path profile (every 16 RTTs) so
                    // parallel or newly opened connections to the same IP benefit immediately.
                    let opt_rtts = optimizer.rtt_count();
                    if !self.peer_ip_migrated
                        && opt_rtts >= self.last_cache_save_rtt + 16
                        && let Some(ref cache) = self.path_cache
                    {
                        cache.save_fec(self.peer_addr.ip(), optimizer);
                        self.last_cache_save_rtt = opt_rtts;
                    }
                } else if (ack_phys_lost > 0 || rank_deficit > 0)
                    && outcome.spurious_losses == 0
                    && (self.arq.reo_extra_grace().is_zero() || rank_deficit > 0)
                    && (!optimizer.is_high_jitter() || ack_phys_lost >= 3 || rank_deficit > 0)
                {
                    // Sub-RTT immediate FEC redundancy ramp on real loss onset without
                    // reacting to single-packet Wi-Fi jitter reordering or dividing by tiny
                    // 1-2 packet partial-window denominators.
                    let expected_pkts =
                        (optimizer.decision().cwnd_bytes / frame_budget).max(16) as u64;
                    let total_so_far = (*interval_phys_recv + *interval_phys_lost).max(expected_pkts / 2);
                    let instant_loss = *interval_phys_lost as f64 / total_so_far.max(1) as f64;
                    let burst_len = if *interval_burst_cnt > 0 {
                        *interval_burst_sum / *interval_burst_cnt as f64
                    } else {
                        outcome.burst_len_sample.max(1.0)
                    };
                    apply_decision = Some(optimizer.on_loss_onset(
                        instant_loss,
                        burst_len,
                        rank_deficit,
                    ));
                }

                if let Some(decision) = apply_decision {
                    // Dynamic RLC block widening (K: 16 -> 32) on severe burst loss so
                    // multi-packet bursts represent a smaller fraction of the block.
                    let target_k = if decision.l_burst >= 2.8 && decision.p_hat >= 0.08 {
                        (*fec_max_window).clamp(16, 32)
                    } else {
                        (*fec_max_window).clamp(8, 16)
                    };
                    fec_enc.set_target_block_k(usize::from(target_k));
                    optimizer.set_window_k(target_k);

                    // Update FecEncoder redundancy from UtilityOptimizer (unless Fixed/Off policy)
                    let target_bps = match *fec_policy {
                        FecPolicy::Off => 0,
                        FecPolicy::Fixed => *fec_fixed_redundancy_bps,
                        FecPolicy::Auto => (decision.y * 10_000.0).round().clamp(0.0, 6500.0) as u16,
                    };
                    if target_bps.abs_diff(*last_redundancy_bps) >= 50
                        || (target_bps == 0 && *last_redundancy_bps != 0)
                        || (target_bps > 0 && *last_redundancy_bps == 0)
                    {
                        *last_redundancy_bps = target_bps;
                        let epoch = fec_enc.epoch();
                        fec_enc.reconfigure(epoch, *fec_codec, *fec_max_window, target_bps);
                        fec_enc.set_target_block_k(usize::from(target_k));
                    }
                    // Dynamic ARQ/reorder grace in FEC mode:
                    // combines FEC wait window (when active) with observed jitter spread &
                    // learned spurious-loss reorder grace so Wi-Fi jitter does not cause
                    // false loss / spurious 60% FEC spikes. (Retransmit mode stays strictly 0.)
                    let (sender_avg, sender_p95) = self.arq.rtt.window_avg_p95_us();
                    let jitter_spread_us = u64::from(sender_p95.saturating_sub(sender_avg));
                    let jitter_grace = if (*last_redundancy_bps > 0 || !self.arq.reo_extra_grace().is_zero())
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
    }

    async fn on_timer(&mut self) {
        let now = Instant::now();
        if now.saturating_duration_since(self.last_activity) >= self.idle_timeout {
            self.closed = true;
            return;
        }
        // TLP / PTO tail-loss check
        if let Some(probes) = self.arq.check_tlp_timeout(now) {
            if let ModeController::Retransmit { cc, .. } = &mut self.ctrl {
                cc.cancel_resume();
            }
            for pkt in probes {
                if !pkt.is_pmtud_probe {
                    self.note_large_packet_loss(pkt.bytes, now);
                }
                for f in pkt.frames {
                    if !matches!(
                        f,
                        Frame::Datagram { .. }
                            | Frame::Padding
                            | Frame::Ping
                            | Frame::RetxAck { .. }
                            | Frame::FecAck { .. }
                            | Frame::FecRepair { .. }
                    ) {
                        self.retransmit_queue.push_back(f);
                        self.retransmissions += 1;
                    }
                }
            }
        }
        // Delayed ACK flush
        if self.ack_rx.has_pending_ack()
            && let Some(ack) = self.build_ack_frame(now)
        {
            self.ctrl_queue.push_back(ack);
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
                match self.carrier.send_inner(self.peer_addr, &self.tx_wire_buf).await {
                    Ok(()) => {
                        self.arq.on_packet_sent(SentPacket {
                            pn,
                            sent_at: now,
                            bytes: wire_len,
                            ack_eliciting: true,
                            is_pmtud_probe: true,
                            is_fec_repair: false,
                            frames: vec![Frame::Ping],
                        });
                        self.pmtud_probe_pn = Some((pn, probe_mtu));
                        self.last_send = now;
                        self.packets_sent += 1;
                    }
                    Err(e) => {
                        // Nothing left the host: do not track the probe or refresh
                        // `last_send`. `EMSGSIZE` is a definite local answer that this
                        // size cannot be sent, so stop probing above the current MTU.
                        if is_msg_too_big(&e) {
                            self.max_mtu = self.current_mtu;
                        }
                        tracing::debug!(cid = self.cid, error = %e, "adtp PMTUD probe send failed");
                    }
                }
            }
        }
        self.mux.gc_closed_streams();
        let budget = self.max_frame_budget();
        let cwnd = self.ctrl.cwnd_bytes().max((budget * 4) as u64);
        if self.arq.bytes_in_flight < cwnd / 2
            && self.pending_repairs.is_empty()
            && self.retransmit_queue.is_empty()
            && self.datagram_queue.is_empty()
            && !self.mux.has_sendable_data()
            && self.pacer_deadline.is_none()
            && now.saturating_duration_since(self.last_send) >= Duration::from_millis(2)
        {
            self.arq.mark_app_limited();
        }
        self.sync_stats();
    }

    fn build_ack_frame(&mut self, now: Instant) -> Option<Frame> {
        match &mut self.ctrl {
            ModeController::Retransmit { .. } => self.ack_rx.build_retx_ack(now),
            ModeController::Fec {
                fec_dec,
                last_unrec_count,
                ..
            } => {
                let (d_avg, d_p95) = self.arq.rtt.measured_avg_p95_us();
                let (_, _, unrec) = fec_dec.stats();
                let deficit = unrec.saturating_sub(*last_unrec_count).min(u16::MAX as u64) as u16;
                *last_unrec_count = unrec;
                self.ack_rx.build_fec_ack(d_avg, d_p95, deficit, now)
            }
        }
    }

    fn record_sent(&mut self, mut packet: SentPacket, has_data_frame: bool, pacing_bps: u64) {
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
                if has_data_frame {
                    if let Some(rx) = &mut self.rx_sampler
                        && !rx.tx_started
                    {
                        rx.tx_started = true;
                        if self.retx_peak.is_none()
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
                ..
            } => {
                if has_data_frame {
                    optimizer.on_resume_sent(wire_len as u64);
                }
                if !*rtt_window_active && ack_eliciting {
                    *rtt_window_active = true;
                    *rtt_window_start = sent_at;
                }
            }
        }

        packet.sent_at = sent_at;
        self.arq.on_packet_sent(packet);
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
                self.record_sent(packet, true, pacing_bps);
                offset = end;
                sent += 1;
            }
        }
        self.batch = packets;
        (sent, sent != count)
    }

    async fn flush_tx(&mut self) {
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
        }

        let mut repair_pacer_deadline = None;
        // Pace queued FEC repair packets strictly through EDT pacer (never burst repairs
        // back-to-back into shallow token-bucket policers).
        while !self.pending_repairs.is_empty() {
            let pacing_bps = self.ctrl.pacing_rate_bps();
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

            // Non-blocking EDT pacer gate for data/retransmit packets:
            // Never sleep inside flush_tx (which would starve inbound ACKs & RPC responses);
            // instead arm `pacer_deadline` for `tokio::select!` and yield immediately.
            let pacing_bps = self.ctrl.pacing_rate_bps();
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
                        // A STREAM frame built for a larger MTU no longer fits one packet
                        // after an MTU fallback: split it, or it could never get through.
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

                // 3) New Stream / Datagram frames strictly subject to cwnd
                if can_send_data {
                    while let Some(dg) = self.datagram_queue.front() {
                        let need = 1 + 4 + dg.len();
                        if self.tx_plain_buf.len() + need > budget && !frames.is_empty() {
                            break;
                        }
                        let dg = self.datagram_queue.pop_front().unwrap();
                        ack_eliciting = true;
                        has_data_frame = true;
                        let df = Frame::Datagram { data: dg };
                        df.encode(&mut self.tx_plain_buf);
                        frames.push(df);
                    }

                    if self.tx_plain_buf.len() + 24 < budget
                        && let Some(sf) =
                            self.mux.pop_next_stream_frame(budget - self.tx_plain_buf.len() - 16)
                    {
                        ack_eliciting = true;
                        has_data_frame = true;
                        sf.encode(&mut self.tx_plain_buf);
                        frames.push(sf);
                    }
                }
            } else if (allow_retx && !self.retransmit_queue.is_empty())
                || (can_send_data && (!self.datagram_queue.is_empty() || self.mux.has_sendable_data()))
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
            // Only aggregate unpaced STREAM packets. Active repair generation needs
            // the original plaintext and can interleave its own packet numbers.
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
                // The frames were already taken out of the queues and the stream offsets
                // advanced; without this they would never be sent or retransmitted.
                self.on_send_error(&e, Instant::now());
                self.requeue_unsent(packet.frames);
                break;
            }
            self.record_sent(packet, has_data_frame, pacing_bps);

            // In FEC Mode only: feed active data packets (and interleaved control packets while
            // an RLC block window is open so source PNs remain contiguous without generating
            // useless repairs on unidirectional ACK-only receivers).
            let repairs = if let ModeController::Fec { fec_enc, .. } = &mut self.ctrl
                && (ack_eliciting || fec_enc.window_len() > 0)
            {
                fec_enc.on_source_packet(pn, &self.tx_plain_buf)
            } else {
                Vec::new()
            };

            for rep in repairs {
                let r_pacing = self.ctrl.pacing_rate_bps();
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

        // Flush partial tail FEC repairs only when the application/retransmit stream has
        // genuinely gone idle (not when merely paused by the EDT pacer or cwnd).
        if burst_sent > 0 {
            self.packets_sent += burst_sent as u64;
            let truly_draining = self.pacer_deadline.is_none()
                && self.pending_repairs.is_empty()
                && self.retransmit_queue.is_empty()
                && self.datagram_queue.is_empty()
                && !self.mux.has_sendable_data();
            let tail_repairs = if truly_draining
                && let ModeController::Fec { fec_enc, .. } = &mut self.ctrl
            {
                fec_enc.flush_tail_repairs()
            } else {
                Vec::new()
            };
            for rep in tail_repairs {
                let r_pacing = self.ctrl.pacing_rate_bps();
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
            // If we hit the per-flush batch cap while cwnd still has room, re-arm tx_notify
            // so the biased select checks inbound ACKs first and resumes TX without waiting
            // for the 5ms timer tick.
            let cwnd = self.ctrl.cwnd_bytes().max((budget * 4) as u64);
            let has_more_tx = !self.ctrl_queue.is_empty()
                || !self.retransmit_queue.is_empty()
                || !self.datagram_queue.is_empty()
                || !self.pending_repairs.is_empty()
                || self.mux.has_sendable_data();
            if burst_sent >= 64 && self.arq.bytes_in_flight < cwnd && has_more_tx {
                self.tx_notify.notify_one();
            }
        }

        // IETF draft-cheng-iccrg-delivery-rate-estimation: mark app-limited only when
        // flush_tx() had nothing to send (`burst_sent == 0`, so woken async writers already had
        // a chance to push their next chunk), cwnd is less than half utilized, and at least 2ms
        // have elapsed since the last transmitted packet.
        let cwnd = self.ctrl.cwnd_bytes().max((budget * 4) as u64);
        if burst_sent == 0
            && self.arq.bytes_in_flight < cwnd / 2
            && self.pending_repairs.is_empty()
            && self.retransmit_queue.is_empty()
            && self.datagram_queue.is_empty()
            && !self.mux.has_sendable_data()
            && self.pacer_deadline.is_none()
            && now.saturating_duration_since(self.last_send) >= Duration::from_millis(2)
        {
            self.arq.mark_app_limited();
        }
    }

    async fn send_fec_repair(&mut self, rep: crate::fec::FecRepairOutput) {
        let r_pn = self.arq.alloc_pn();
        // Encode Frame::FecRepair (0x0B) directly into `tx_plain_buf` without allocating a
        // duplicate `Vec<u8>` for `rep.repair_payload`.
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
            let pacing_bps = self.ctrl.pacing_rate_bps();
            let now = Instant::now();
            if let Err(e) = self.carrier.send_inner(self.peer_addr, &self.tx_wire_buf).await {
                // The repair never left the host: registering it would inflate
                // `bytes_in_flight` and report a loss that did not happen on the path.
                self.on_send_error(&e, now);
                return;
            }
            // Charge FEC repair L2 wire bytes (UDP payload + 42B Eth/IP/UDP headers)
            // consistently with `flush_tx()` so pacing matches actual wire-rate policers.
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

    #[inline]
    fn sync_stats_throttled(&mut self, now: Instant) {
        if now.saturating_duration_since(self.last_stats_sync) >= Duration::from_millis(2) {
            self.sync_stats();
        } else {
            self.stats_dirty = true;
        }
    }

    fn sync_stats(&mut self) {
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
        st.pacing_rate_bps = self.ctrl.pacing_rate_bps();
        st.packets_sent = self.packets_sent;
        st.packets_recv = self.packets_recv;
        st.fec_recovered = self.fec_recovered;
        st.fec_recovered_peer = self.arq.total_fec_recovered;
        st.retransmissions = self.retransmissions;
        st.fec_frames_rejected = self.fec_frames_rejected;
        st.path_cache_hit = self.path_cache_hit;
        if let Some(path) = &self.retx_peak {
            st.warm_start_peak_bps = path.rate;
            st.rx_warm_started = path.reverse;
        }
        st.active_streams = self.mux.active_stream_count();
        st.peer_addr = self.peer_addr;
        match &self.ctrl {
            ModeController::Fec {
                optimizer,
                fec_codec,
                last_redundancy_bps,
                ..
            } => {
                let d = optimizer.decision();
                st.dial = optimizer.dial();
                st.fec_allocated = true;
                st.fec_codec = *fec_codec;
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
                st.fec_codec = FecCodec::None;
                st.fec_redundancy_bps = 0;
                st.optimizer_x = 0.0;
                st.optimizer_y = 0.0;
                st.optimizer_utility = 0.0;
                st.cc_algo = Some(*cc_algo);
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Capabilities Helpers
// ---------------------------------------------------------------------------

fn client_capabilities(cfg: &ClientConfig) -> Capabilities {
    Capabilities {
        fec_codecs: if cfg.mode.is_retransmit() {
            vec![FecCodec::None]
        } else {
            vec![cfg.fec.codec, FecCodec::RlcGf256, FecCodec::XorTail, FecCodec::RsBlock]
        },
        fec_policy: if cfg.mode.is_retransmit() {
            FecPolicy::Off
        } else {
            cfg.fec.policy
        },
        fec_max_window: cfg.fec.max_window.min(cfg.perf.fec_max_window),
        cc_algos: vec![cfg.congestion.algo, CcAlgo::Bbr3, CcAlgo::Copa],
        max_datagram_size: cfg.max_datagram_size,
        max_streams: cfg.max_streams,
        max_data: cfg.perf.conn_window as u64,
        max_stream_data: cfg.perf.stream_window as u64,
        idle_timeout_sec: cfg.idle_timeout_sec,
        algo_switch_caps: cfg.algo_switch_caps,
        cipher_suites: cfg.cipher.preferred_list(),
        mode: cfg.mode,
        dial: cfg.dial,
    }
}

fn server_capabilities(cfg: &ServerConfig, mode: AdtpMode, dial: i8) -> Capabilities {
    Capabilities {
        fec_codecs: if mode.is_retransmit() {
            vec![FecCodec::None]
        } else {
            vec![cfg.fec.codec, FecCodec::RlcGf256, FecCodec::XorTail, FecCodec::RsBlock]
        },
        fec_policy: if mode.is_retransmit() {
            FecPolicy::Off
        } else {
            cfg.fec.policy
        },
        fec_max_window: cfg.fec.max_window.min(cfg.perf.fec_max_window),
        cc_algos: vec![cfg.congestion.algo, CcAlgo::Bbr3, CcAlgo::Copa],
        max_datagram_size: cfg.max_datagram_size,
        max_streams: cfg.max_streams,
        max_data: cfg.perf.conn_window as u64,
        max_stream_data: cfg.perf.stream_window as u64,
        idle_timeout_sec: cfg.idle_timeout_sec,
        algo_switch_caps: cfg.algo_switch_caps,
        cipher_suites: cfg.cipher.preferred_list(),
        mode,
        dial,
    }
}

fn negotiate_cipher(server_pref: CipherSuite, client_list: &[u8]) -> Option<CipherSuite> {
    if server_pref.is_none() {
        return if client_list.contains(&0x00) {
            Some(CipherSuite::None)
        } else {
            None
        };
    }
    let srv_list = server_pref.preferred_list();
    for id in srv_list {
        if client_list.contains(&id) {
            return CipherSuite::from_wire_id(id);
        }
    }
    None
}

// ---------------------------------------------------------------------------
// AdtpListener (Server)
// ---------------------------------------------------------------------------

pub struct AdtpListener {
    local_addr: SocketAddr,
    accept_rx: tokio::sync::Mutex<mpsc::UnboundedReceiver<AdtpConnection>>,
    path_cache: Arc<PathProfileCache>,
    _task: tokio::task::JoinHandle<()>,
}

impl AdtpListener {
    pub async fn bind(config: ServerConfig) -> Result<Self> {
        config.validate()?;
        let opts = config.carrier_options();
        let carrier = bind_carrier_for_server(config.carrier, config.listen_addr, &opts).await?;
        Self::with_carrier(config, carrier)
    }

    pub fn with_carrier(config: ServerConfig, carrier: Arc<dyn PacketCarrier>) -> Result<Self> {
        config.validate()?;
        let local_addr = carrier.local_addr()?;
        let (accept_tx, accept_rx) = mpsc::unbounded_channel();
        let path_cache = Arc::new(PathProfileCache::new(
            config.path_cache_capacity,
            Duration::from_secs(config.path_cache_ttl_secs),
        ));
        let demux_cache = Arc::clone(&path_cache);

        let task = tokio::spawn(async move {
            run_server_demux(config, carrier, accept_tx, demux_cache).await;
        });

        Ok(Self {
            local_addr,
            accept_rx: tokio::sync::Mutex::new(accept_rx),
            path_cache,
            _task: task,
        })
    }

    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    pub fn path_cache(&self) -> Arc<PathProfileCache> {
        Arc::clone(&self.path_cache)
    }

    pub async fn accept(&self) -> Result<AdtpConnection> {
        let mut rx = self.accept_rx.lock().await;
        rx.recv().await.ok_or_else(|| AdtpError::Closed {
            code: 0,
            reason: "listener closed".into(),
        })
    }
}

fn compute_retry_token(secret: &[u8; 32], client_ip: std::net::IpAddr, ts_ms: u64) -> Vec<u8> {
    let mut msg = Vec::with_capacity(25);
    msg.extend_from_slice(&ts_ms.to_be_bytes());
    match client_ip {
        std::net::IpAddr::V4(v4) => {
            msg.push(4);
            msg.extend_from_slice(&v4.octets());
        }
        std::net::IpAddr::V6(v6) => {
            msg.push(6);
            msg.extend_from_slice(&v6.octets());
        }
    }
    let tag = blake3::keyed_hash(secret, &msg);
    let mut out = Vec::with_capacity(24);
    out.extend_from_slice(&ts_ms.to_be_bytes());
    out.extend_from_slice(&tag.as_bytes()[..16]);
    out
}

fn verify_retry_token(
    secret: &[u8; 32],
    client_ip: std::net::IpAddr,
    now_epoch_ms: u64,
    token: &[u8],
) -> Option<u64> {
    if token.len() != 24 {
        return None;
    }
    let ts_ms = u64::from_be_bytes(token[..8].try_into().unwrap());
    if now_epoch_ms.abs_diff(ts_ms) > 30_000 {
        return None;
    }
    let expected = compute_retry_token(secret, client_ip, ts_ms);
    let mut diff = 0u8;
    for (a, b) in token[8..24].iter().zip(&expected[8..24]) {
        diff |= a ^ b;
    }
    if diff == 0 { Some(ts_ms) } else { None }
}

async fn run_server_demux(
    config: ServerConfig,
    carrier: Arc<dyn PacketCarrier>,
    accept_tx: mpsc::UnboundedSender<AdtpConnection>,
    path_cache: Arc<PathProfileCache>,
) {
    let psk_map: HashMap<u32, [u8; 32]> = config
        .psks
        .iter()
        .map(|&psk| (derive_psk_id(&psk), psk))
        .collect();
    let mut replay_guard = EarlyReplayGuard::new(config.replay_window_ms, config.replay_cache_capacity);
    let mut retry_secret = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut retry_secret);
    type ConnMap = Arc<RwLock<HashMap<u32, mpsc::UnboundedSender<(SocketAddr, Bytes)>>>>;
    let conns: ConnMap = Arc::new(RwLock::new(HashMap::new()));
    // Cache recent ServerHello packets keyed by CID so a lost ServerHello can be
    // retransmitted immediately when the client resends its authenticated ClientHello.
    let mut recent_server_hellos: HashMap<u32, ([u8; 16], Bytes, Instant)> = HashMap::new();

    let mut buf = vec![0u8; 65_535];
    let mut recv_errors = 0u32;
    loop {
        let (n, src) = match carrier.recv_inner(&mut buf).await {
            Ok(v) => {
                recv_errors = 0;
                v
            }
            Err(e) => {
                recv_errors += 1;
                match classify_recv_error(&e, recv_errors) {
                    RecvErrorAction::Retry(backoff) if !accept_tx.is_closed() => {
                        if recv_errors.is_power_of_two() {
                            tracing::warn!(
                                error = %e,
                                consecutive = recv_errors,
                                "adtp server carrier recv failed; continuing"
                            );
                        }
                        if !backoff.is_zero() {
                            tokio::time::sleep(backoff).await;
                        }
                        continue;
                    }
                    _ => {
                        tracing::error!(
                            error = %e,
                            consecutive = recv_errors,
                            "adtp server carrier recv failed; listener stopped"
                        );
                        break;
                    }
                }
            }
        };
        let pkt = &buf[..n];
        // Ingress 2-bit chk2 validation: immediately drop malformed/garbage packets!
        let Ok(hdr) = PacketHeader::decode(pkt) else {
            continue;
        };

        if hdr.pkt_type == PacketType::Short {
            let tx_opt = conns.read().unwrap().get(&hdr.cid).cloned();
            if let Some(tx) = tx_opt {
                let _ = tx.send((src, Bytes::copy_from_slice(pkt)));
            }
            continue;
        }

        if !hdr.is_client_hello() {
            continue;
        }

        let Ok((_, tlvs, _)) = parse_client_hello_header(pkt) else {
            continue;
        };
        let proposed_ver = find_ext(&tlvs, EXT_CLIENT_VERSION)
            .and_then(|b| b.try_into().ok().map(u16::from_be_bytes))
            .unwrap_or(u16::from(hdr.ver));

        // 1) Version check
        if !config.supported_versions.contains(&proposed_ver) {
            let vn = VersionNegotiation {
                echoed_version: proposed_ver,
                supported_versions: config.supported_versions.clone(),
            };
            if let Ok(vn_pkt) = seal_version_negotiation(hdr.cid, &vn) {
                let _ = carrier.send_inner(src, &vn_pkt).await;
            }
            continue;
        }

        // 2) Resolve PSK (required for encrypted cipher or when server has configured PSKs)
        let psk_id = find_ext(&tlvs, EXT_PSK_ID)
            .and_then(|b| b.try_into().ok().map(u32::from_be_bytes))
            .unwrap_or(0);
        let nonce_opt: Option<[u8; 16]> = find_ext(&tlvs, EXT_NONCE).and_then(|b| b.try_into().ok());
        let Some(client_nonce) = nonce_opt else {
            continue;
        };

        let psk_opt = if psk_id != 0 {
            psk_map.get(&psk_id).copied()
        } else {
            None
        };
        if (!config.cipher.is_none() || !config.psks.is_empty()) && psk_opt.is_none() {
            continue;
        }

        let early_keys = psk_opt.map(|p| EarlyKeys::derive(&p, &client_nonce, proposed_ver));
        let mac_keys = psk_opt.map(|p| derive_handshake_mac_keys(&p, &client_nonce, proposed_ver));

        let Ok((ch_hdr, ch)) = open_client_hello(
            pkt,
            early_keys.as_ref().map(|e| &e.c2s_early),
            mac_keys.as_ref().map(|(c2s, _)| c2s),
        ) else {
            continue;
        };

        // 3) Anti-replay check (always enforced; retry_token is verified via keyed BLAKE3 MAC
        //    and NEVER bypasses nonce replay protection; if WAN RTT exceeds a narrow
        //    `replay_window_ms` after a verified Retry, anchor timestamp within the 30s token window).
        let now_epoch = now_ms();
        let verified_retry_ts = if !ch.retry_token.is_empty() {
            let Some(ts) = verify_retry_token(&retry_secret, src.ip(), now_epoch, &ch.retry_token)
            else {
                continue;
            };
            Some(ts)
        } else {
            None
        };
        let eff_ts = if verified_retry_ts.is_some()
            && now_epoch.abs_diff(ch.timestamp_ms) > config.replay_window_ms
            && now_epoch.abs_diff(ch.timestamp_ms) <= 30_000
        {
            now_epoch
        } else {
            ch.timestamp_ms
        };
        if replay_guard
            .check_and_record(eff_ts, ch.client_nonce, now_epoch)
            .is_err()
        {
            if ch.retry_token.is_empty() {
                let retry = RetryPacket {
                    server_timestamp_ms: now_epoch,
                    retry_token: compute_retry_token(&retry_secret, src.ip(), now_epoch),
                };
                if let Ok(rpkt) = seal_retry_packet(ch_hdr.cid, &retry) {
                    let _ = carrier.send_inner(src, &rpkt).await;
                }
            }
            continue;
        }

        // 4) Negotiate cipher, mode (`cid & 1`), and dial
        let Some(selected_cipher) = negotiate_cipher(config.cipher, &ch.capabilities.cipher_suites)
        else {
            continue;
        };
        let selected_mode = ch.mode;
        let selected_dial = ch.capabilities.dial.clamp(-100, 100);
        let cid = selected_mode.apply_to_cid(ch_hdr.cid);

        // If connection already exists (e.g. ServerHello was lost and client retried with
        // a valid Retry token), re-send the cached ServerHello for the same client_nonce.
        if conns.read().unwrap().contains_key(&cid) {
            if let Some((cached_nonce, cached_sh, cached_at)) = recent_server_hellos.get(&cid)
                && *cached_nonce == ch.client_nonce
                && cached_at.elapsed() <= Duration::from_secs(30)
            {
                let _ = carrier.send_inner(src, cached_sh).await;
            }
            continue;
        }

        let (s_sk, s_pk) = generate_x25519_keypair();
        let sh = ServerHello {
            psk_id: ch.psk_id,
            server_ephemeral_pk: s_pk,
            selected_version: proposed_ver,
            selected_cipher,
            selected_mode,
            selected_dial,
            zero_rtt_accepted: config.allow_zero_rtt && !ch.early_frames.is_empty(),
            capabilities: server_capabilities(&config, selected_mode, selected_dial),
            initial_frames: Vec::new(),
        };

        let Ok(sh_pkt) = seal_server_hello(
            cid,
            &sh,
            if selected_cipher.is_none() {
                None
            } else {
                early_keys.as_ref().map(|e| &e.s2c_hs)
            },
            if selected_cipher.is_none() {
                mac_keys.as_ref().map(|(_, s2c)| s2c)
            } else {
                None
            },
        ) else {
            continue;
        };

        let _ = carrier.send_inner(src, &sh_pkt).await;
        if recent_server_hellos.len() >= 256 {
            let now_inst = Instant::now();
            recent_server_hellos.retain(|_, (_, _, ts)| now_inst.duration_since(*ts) <= Duration::from_secs(30));
        }
        recent_server_hellos.insert(
            cid,
            (ch.client_nonce, Bytes::copy_from_slice(&sh_pkt), Instant::now()),
        );

        let (tx_keys, rx_keys) = if selected_cipher.is_none() {
            (DirectionKeys::none(), DirectionKeys::none())
        } else {
            let psk = psk_opt.unwrap();
            let transcript = compute_transcript_hash(
                &pkt[..BASE_HDR_LEN],
                &pkt[BASE_HDR_LEN..],
                &sh_pkt[..BASE_HDR_LEN],
                &sh_pkt[BASE_HDR_LEN..],
            );
            let sess = SessionKeys::derive(
                &psk,
                &s_sk,
                &ch.client_ephemeral_pk,
                &transcript,
                selected_cipher,
            );
            (sess.s2c_app, sess.c2s_app)
        };

        let (inbound_tx, inbound_rx) = mpsc::unbounded_channel();
        let (cmd_tx, cmd_rx) = mpsc::unbounded_channel();
        let (accept_stream_tx, accept_stream_rx) = mpsc::unbounded_channel();
        let (datagram_tx, datagram_rx) = mpsc::channel(DATAGRAM_RX_QUEUE);

        let stats = Arc::new(RwLock::new(ConnectionStats {
            cid,
            mode: selected_mode,
            dial: selected_dial,
            negotiated_version: proposed_ver,
            cipher_suite: selected_cipher,
            fec_allocated: selected_mode.is_fec(),
            zero_rtt_accepted: sh.zero_rtt_accepted,
            peer_addr: src,
            current_mtu: config.mtu.initial,
            ..ConnectionStats::default()
        }));

        conns.write().unwrap().insert(cid, inbound_tx);
        let conns_cleanup = Arc::clone(&conns);

        let driver = ConnDriver::new(ConnInitParams {
            cid,
            is_client: false,
            mode: selected_mode,
            dial: selected_dial,
            peer_addr: src,
            carrier: Arc::clone(&carrier),
            tx_keys,
            rx_keys,
            fec_cfg: config.fec,
            startup: config.startup,
            startup_overrides: config.startup_overrides,
            cc_cfg: config.congestion,
            mtu_cfg: config.mtu,
            perf: config.perf,
            peer_caps: ch.capabilities,
            keepalive: config.keepalive_interval(),
            idle_timeout: config.idle_timeout(),
            initial_frames_in: if sh.zero_rtt_accepted {
                ch.early_frames
            } else {
                Vec::new()
            },
            stats: Arc::clone(&stats),
            accept_stream_tx,
            datagram_tx,
            local_max_streams: config.max_streams,
            on_close: Some(Box::new(move |dead_cid| {
                conns_cleanup.write().unwrap().remove(&dead_cid);
            })),
            path_cache: Some(Arc::clone(&path_cache)),
        });
        tokio::spawn(driver.run(inbound_rx, cmd_rx));

        let conn = AdtpConnection {
            cid,
            mode: selected_mode,
            cmd_tx,
            accept_stream_rx: Arc::new(tokio::sync::Mutex::new(accept_stream_rx)),
            datagram_rx: Arc::new(tokio::sync::Mutex::new(datagram_rx)),
            stats,
        };
        if accept_tx.send(conn).is_err() {
            break;
        }
    }
}

// ---------------------------------------------------------------------------
// AdtpClientPool (Client)
// ---------------------------------------------------------------------------

type PooledConn = (AdtpConnection, Arc<std::sync::atomic::AtomicUsize>);

#[derive(Default)]
struct PoolState {
    conns: Vec<PooledConn>,
    /// Handshakes currently in flight; they count against `max_pool_connections`.
    connecting: usize,
    /// Bumped every time a pooled handshake fails, so callers that were waiting on it share
    /// the failure instead of each running their own full handshake timeout in turn.
    failed_connects: u64,
    last_connect_error: Option<String>,
}

/// Releases a pool slot reserved for an in-flight handshake (also when the caller is
/// cancelled) and wakes callers waiting for the pool to change.
struct ConnectingGuard<'a> {
    pool: &'a AdtpClientPool,
}

impl Drop for ConnectingGuard<'_> {
    fn drop(&mut self) {
        let mut st = self.pool.pool.lock().unwrap();
        st.connecting = st.connecting.saturating_sub(1);
        drop(st);
        self.pool.pool_changed.notify_waiters();
    }
}

enum PoolPick {
    Use(PooledConn),
    Connect,
    Wait(u64),
}

pub struct AdtpClientPool {
    config: ClientConfig,
    custom_carrier: Option<Arc<dyn PacketCarrier>>,
    /// Never held across an `.await`: a handshake to an unreachable server must not block
    /// other callers behind the lock.
    pool: std::sync::Mutex<PoolState>,
    pool_changed: Notify,
    next_rr: std::sync::atomic::AtomicUsize,
    path_cache: Arc<PathProfileCache>,
}

impl AdtpClientPool {
    pub fn new(config: ClientConfig) -> Result<Self> {
        config.validate()?;
        let path_cache = Arc::new(PathProfileCache::new(
            config.path_cache_capacity,
            Duration::from_secs(config.path_cache_ttl_secs),
        ));
        Ok(Self {
            config,
            custom_carrier: None,
            pool: std::sync::Mutex::new(PoolState::default()),
            pool_changed: Notify::new(),
            next_rr: std::sync::atomic::AtomicUsize::new(0),
            path_cache,
        })
    }

    pub fn with_carrier(config: ClientConfig, carrier: Arc<dyn PacketCarrier>) -> Result<Self> {
        config.validate()?;
        let path_cache = Arc::new(PathProfileCache::new(
            config.path_cache_capacity,
            Duration::from_secs(config.path_cache_ttl_secs),
        ));
        Ok(Self {
            config,
            custom_carrier: Some(carrier),
            pool: std::sync::Mutex::new(PoolState::default()),
            pool_changed: Notify::new(),
            next_rr: std::sync::atomic::AtomicUsize::new(0),
            path_cache,
        })
    }

    pub fn path_cache(&self) -> Arc<PathProfileCache> {
        Arc::clone(&self.path_cache)
    }

    pub async fn connect(&self) -> Result<AdtpConnection> {
        self.connect_with_early_frames(Vec::new()).await
    }

    pub async fn open_stream(&self) -> Result<AdtpStream> {
        let fixed_carrier_resource = self.custom_carrier.is_some()
            || self.config.bind_addr.is_some_and(|a| a.port() != 0)
            || (self.config.carrier == crate::config::CarrierKind::FtcpTun
                && (self.config.tun_name.is_some() || self.config.tun_ip.is_some()));
        let max_pool = if fixed_carrier_resource {
            1
        } else {
            self.config.max_pool_connections.max(1)
        };

        // A dead connection can be picked a few times in a row; bound the retries.
        for _ in 0..8 {
            let notified = self.pool_changed.notified();
            tokio::pin!(notified);
            let pick = {
                let mut st = self.pool.lock().unwrap();
                st.conns.retain(|(c, _)| !c.is_closed());
                // 1) Reuse an idle live connection immediately (preserves 1-RTT warm TTFB
                //    for sequential streams).
                if let Some(idle) = st
                    .conns
                    .iter()
                    .find(|(_, cnt)| cnt.load(std::sync::atomic::Ordering::Relaxed) == 0)
                {
                    PoolPick::Use(idle.clone())
                } else if st.conns.len() + st.connecting < max_pool {
                    // 2) All pooled connections are busy and the pool has capacity: expand
                    //    so concurrent traffic scales across independent congestion windows.
                    st.connecting += 1;
                    PoolPick::Connect
                } else if !st.conns.is_empty() {
                    // 3) Pool is at capacity: least-loaded connection (tie-broken round-robin).
                    let n = st.conns.len();
                    let start = self
                        .next_rr
                        .fetch_add(1, std::sync::atomic::Ordering::Relaxed)
                        % n;
                    let mut best_idx = start;
                    let mut best_load = usize::MAX;
                    for step in 0..n {
                        let idx = (start + step) % n;
                        let load = st.conns[idx].1.load(std::sync::atomic::Ordering::Relaxed);
                        if load < best_load {
                            best_load = load;
                            best_idx = idx;
                        }
                    }
                    PoolPick::Use(st.conns[best_idx].clone())
                } else {
                    // 4) Every slot is taken by a handshake another caller is running.
                    notified.as_mut().enable();
                    PoolPick::Wait(st.failed_connects)
                }
            };

            match pick {
                PoolPick::Use((conn, counter)) => match conn.open_stream().await {
                    Ok(mut stream) => {
                        stream.attach_live_counter(counter);
                        return Ok(stream);
                    }
                    Err(e) => {
                        if !conn.is_closed() {
                            return Err(e);
                        }
                        // The connection died right before open_stream: drop it and retry.
                        let mut st = self.pool.lock().unwrap();
                        st.conns.retain(|(c, _)| c.cid() != conn.cid());
                    }
                },
                PoolPick::Connect => {
                    let guard = ConnectingGuard { pool: self };
                    let conn = match self.connect().await {
                        Ok(conn) => conn,
                        Err(e) => {
                            let mut st = self.pool.lock().unwrap();
                            st.failed_connects += 1;
                            st.last_connect_error = Some(e.to_string());
                            drop(st);
                            drop(guard);
                            return Err(e);
                        }
                    };
                    let counter = Arc::new(std::sync::atomic::AtomicUsize::new(0));
                    self.pool
                        .lock()
                        .unwrap()
                        .conns
                        .push((conn.clone(), Arc::clone(&counter)));
                    drop(guard);
                    let mut stream = conn.open_stream().await?;
                    stream.attach_live_counter(counter);
                    return Ok(stream);
                }
                PoolPick::Wait(seen_failures) => {
                    notified.await;
                    let st = self.pool.lock().unwrap();
                    if st.failed_connects != seen_failures && st.conns.is_empty() {
                        let reason = st.last_connect_error.clone().unwrap_or_default();
                        return Err(AdtpError::Io(std::io::Error::new(
                            std::io::ErrorKind::ConnectionAborted,
                            format!("adtp pooled connect failed: {reason}"),
                        )));
                    }
                }
            }
        }
        Err(AdtpError::Closed {
            code: 0,
            reason: "no usable pooled connection".into(),
        })
    }

    async fn connect_with_early_frames(&self, early_frames: Vec<Frame>) -> Result<AdtpConnection> {
        let carrier: Arc<dyn PacketCarrier> = if let Some(ref c) = self.custom_carrier {
            Arc::clone(c)
        } else {
            let bind_addr = self.config.bind_addr.unwrap_or_else(|| {
                if self.config.server_addr.is_ipv6() {
                    "[::]:0".parse().unwrap()
                } else {
                    "0.0.0.0:0".parse().unwrap()
                }
            });
            let opts = self.config.carrier_options();
            bind_carrier_for_client(
                self.config.carrier,
                bind_addr,
                self.config.server_addr,
                &opts,
            )
            .await?
        };

        let mut proposed_ver = self.config.protocol_version;
        let mut retry_token = Vec::new();
        let mut ts_offset_ms: i64 = 0;

        let psk_id = self.config.psk.map(|p| derive_psk_id(&p)).unwrap_or(0);

        let deadline = Instant::now() + self.config.handshake_timeout();
        let mut buf = vec![0u8; 65_535];

        struct PendingAttempt {
            cid: u32,
            c_sk: x25519_dalek::StaticSecret,
            early_keys: Option<EarlyKeys>,
            mac_keys: Option<([u8; 32], [u8; 32])>,
            ch_pkt: Vec<u8>,
        }

        let retry_delays_ms: [u64; 7] = [200, 350, 600, 900, 1200, 1600, 2000];
        let mut attempts: Vec<PendingAttempt> = Vec::with_capacity(retry_delays_ms.len());
        for &retry_ms in &retry_delays_ms {
            if Instant::now() >= deadline {
                break;
            }
            // Generate a fresh CID per retry attempt so if a previous ServerHello was lost on
            // the wire, the server does not silently drop the retry as a duplicate CID, while
            // retaining earlier attempts in `attempts` so a delayed ServerHello (>200ms WAN RTT)
            // from an earlier attempt still decrypts and completes cleanly.
            let raw_cid = loop {
                let v = rand::thread_rng().next_u32();
                if v > 1 {
                    break v;
                }
            };
            let cid = self.config.mode.apply_to_cid(raw_cid);
            let mut client_nonce = [0u8; 16];
            rand::thread_rng().fill_bytes(&mut client_nonce);
            let (c_sk, c_pk) = generate_x25519_keypair();
            let ts_ms = (now_ms() as i64 + ts_offset_ms).max(0) as u64;

            let ch = ClientHello {
                psk_id,
                client_nonce,
                timestamp_ms: ts_ms,
                client_ephemeral_pk: c_pk,
                client_version: proposed_ver,
                supported_versions: self.config.supported_versions.clone(),
                mode: self.config.mode,
                capabilities: client_capabilities(&self.config),
                retry_token: retry_token.clone(),
                early_frames: early_frames.clone(),
            };

            let early_keys = self
                .config
                .psk
                .filter(|_| !self.config.cipher.is_none())
                .map(|p| EarlyKeys::derive(&p, &client_nonce, proposed_ver));
            let mac_keys = self
                .config
                .psk
                .filter(|_| self.config.cipher.is_none())
                .map(|p| derive_handshake_mac_keys(&p, &client_nonce, proposed_ver));

            let ch_pkt = seal_client_hello(
                cid,
                &ch,
                early_keys.as_ref().map(|e| &e.c2s_early),
                mac_keys.as_ref().map(|(c2s, _)| c2s),
            )?;
            carrier.send_inner(self.config.server_addr, &ch_pkt).await?;
            attempts.push(PendingAttempt {
                cid,
                c_sk,
                early_keys,
                mac_keys,
                ch_pkt,
            });

            let attempt_deadline =
                (Instant::now() + Duration::from_millis(retry_ms)).min(deadline);
            while Instant::now() < attempt_deadline {
                let rem = attempt_deadline.saturating_duration_since(Instant::now());
                let recv_res = tokio::time::timeout(rem, carrier.recv_inner(&mut buf)).await;
                let Ok(Ok((n, src))) = recv_res else {
                    break;
                };
                let pkt = &buf[..n];
                let Ok(hdr) = PacketHeader::decode(pkt) else {
                    continue;
                };

                let cid_matches = attempts
                    .iter()
                    .any(|a| a.cid == hdr.cid || (a.cid & !1) == (hdr.cid & !1));

                match hdr.pkt_type {
                    PacketType::VersionNeg if cid_matches => {
                        if let Ok((_, vn)) = open_version_negotiation(pkt) {
                            if let Some(&v) = self
                                .config
                                .supported_versions
                                .iter()
                                .find(|v| vn.supported_versions.contains(v))
                            {
                                proposed_ver = v;
                                break;
                            } else {
                                return Err(AdtpError::VersionNegotiation(vn.supported_versions));
                            }
                        }
                    }
                    PacketType::Retry if cid_matches => {
                        if let Ok((_, retry)) = open_retry_packet(pkt) {
                            retry_token = retry.retry_token;
                            ts_offset_ms = retry.server_timestamp_ms as i64 - now_ms() as i64;
                            break;
                        }
                    }
                    PacketType::Init if hdr.is_server_hello() => {
                        let Some(att) = attempts
                            .iter()
                            .rev()
                            .find(|a| a.cid == hdr.cid || (a.cid & !1) == (hdr.cid & !1))
                        else {
                            continue;
                        };
                        let Ok((sh_hdr, sh)) = open_server_hello(
                            pkt,
                            att.early_keys.as_ref().map(|e| &e.s2c_hs),
                            att.mac_keys.as_ref().map(|(_, s2c)| s2c),
                        ) else {
                            continue;
                        };
                        let final_cid = sh_hdr.cid;
                        let final_mode = sh_hdr.mode();

                        let (tx_keys, rx_keys) = if sh.selected_cipher.is_none() {
                            (DirectionKeys::none(), DirectionKeys::none())
                        } else {
                            let psk = self.config.psk.ok_or_else(|| {
                                AdtpError::Crypto("missing PSK for encrypted session".into())
                            })?;
                            let transcript = compute_transcript_hash(
                                &att.ch_pkt[..BASE_HDR_LEN],
                                &att.ch_pkt[BASE_HDR_LEN..],
                                &pkt[..BASE_HDR_LEN],
                                &pkt[BASE_HDR_LEN..],
                            );
                            let sess = SessionKeys::derive(
                                &psk,
                                &att.c_sk,
                                &sh.server_ephemeral_pk,
                                &transcript,
                                sh.selected_cipher,
                            );
                            (sess.c2s_app, sess.s2c_app)
                        };

                        let (inbound_tx, inbound_rx) = mpsc::unbounded_channel();
                        let (cmd_tx, cmd_rx) = mpsc::unbounded_channel();
                        let (accept_stream_tx, accept_stream_rx) = mpsc::unbounded_channel();
                        let (datagram_tx, datagram_rx) = mpsc::channel(DATAGRAM_RX_QUEUE);

                        let stats = Arc::new(RwLock::new(ConnectionStats {
                            cid: final_cid,
                            mode: final_mode,
                            dial: sh.selected_dial,
                            negotiated_version: sh.selected_version,
                            cipher_suite: sh.selected_cipher,
                            fec_allocated: final_mode.is_fec(),
                            zero_rtt_accepted: sh.zero_rtt_accepted,
                            peer_addr: src,
                            current_mtu: self.config.mtu.initial,
                            ..ConnectionStats::default()
                        }));

                        // Spawn client RX reader loop
                        let rx_carrier = Arc::clone(&carrier);
                        tokio::spawn(async move {
                            let mut rbuf = vec![0u8; 65_535];
                            let mut recv_errors = 0u32;
                            loop {
                                tokio::select! {
                                    biased;
                                    // Resolves once the driver dropped `inbound_rx`, even if
                                    // that happened while this task was not waiting.
                                    _ = inbound_tx.closed() => break,
                                    res = rx_carrier.recv_inner(&mut rbuf) => {
                                        match res {
                                            Ok((rn, rsrc)) => {
                                                recv_errors = 0;
                                                if inbound_tx.send((rsrc, Bytes::copy_from_slice(&rbuf[..rn]))).is_err() {
                                                    break;
                                                }
                                            }
                                            Err(e) => {
                                                recv_errors += 1;
                                                match classify_recv_error(&e, recv_errors) {
                                                    RecvErrorAction::Retry(backoff) => {
                                                        if recv_errors.is_power_of_two() {
                                                            tracing::warn!(
                                                                cid = final_cid,
                                                                error = %e,
                                                                consecutive = recv_errors,
                                                                "adtp client carrier recv failed; continuing"
                                                            );
                                                        }
                                                        if !backoff.is_zero() {
                                                            tokio::time::sleep(backoff).await;
                                                        }
                                                    }
                                                    RecvErrorAction::Fatal => {
                                                        // Dropping `inbound_tx` closes the connection.
                                                        tracing::error!(
                                                            cid = final_cid,
                                                            error = %e,
                                                            "adtp client carrier recv failed; closing connection"
                                                        );
                                                        break;
                                                    }
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                        });

                        let driver = ConnDriver::new(ConnInitParams {
                            cid: final_cid,
                            is_client: true,
                            mode: final_mode,
                            dial: sh.selected_dial,
                            peer_addr: src,
                            carrier: Arc::clone(&carrier),
                            tx_keys,
                            rx_keys,
                            fec_cfg: self.config.fec,
                            startup: self.config.startup,
                            startup_overrides: self.config.startup_overrides,
                            cc_cfg: self.config.congestion,
                            mtu_cfg: self.config.mtu,
                            perf: self.config.perf,
                            peer_caps: sh.capabilities,
                            keepalive: self.config.keepalive_interval(),
                            idle_timeout: self.config.idle_timeout(),
                            initial_frames_in: sh.initial_frames,
                            stats: Arc::clone(&stats),
                            accept_stream_tx,
                            datagram_tx,
                            local_max_streams: self.config.max_streams,
                            on_close: None,
                            path_cache: Some(Arc::clone(&self.path_cache)),
                        });
                        tokio::spawn(driver.run(inbound_rx, cmd_rx));

                        return Ok(AdtpConnection {
                            cid: final_cid,
                            mode: final_mode,
                            cmd_tx,
                            accept_stream_rx: Arc::new(tokio::sync::Mutex::new(accept_stream_rx)),
                            datagram_rx: Arc::new(tokio::sync::Mutex::new(datagram_rx)),
                            stats,
                        });
                    }
                    _ => {}
                }
            }
            if Instant::now() >= deadline {
                break;
            }
        }

        Err(AdtpError::HandshakeTimeout)
    }
}

#[cfg(test)]
mod rx_sampler_tests {
    use super::*;

    #[test]
    fn requires_real_rtt_and_two_consecutive_windows() {
        let mut rx = RxSampler::default();
        let mut rtt = crate::arq::RttEstimator::default();
        let start = Instant::now();
        let at = |ms| start + Duration::from_millis(ms);
        assert!(rx.record(64 * 1024, start));
        assert!(!rx.record(32 * 1024, at(20)));
        assert!(rx.peak.is_none());
        rx.record(200_000, at(150));
        rx.record(100_000, at(170));
        assert!(rx.peak.is_none());
        rx.record(80_000, at(190));
        assert!(rx.hint(&rtt).is_none());
        rtt.update(40_000, 0);
        let hint = rx.hint(&rtt).unwrap();
        assert_eq!(hint.rate, 4_000_000);
        assert_eq!(hint.rtt_us, 40_000);
        assert!(hint.reverse);
    }
}
