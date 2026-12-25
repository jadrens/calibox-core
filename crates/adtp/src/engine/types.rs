use std::net::SocketAddr;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use bytes::Bytes;

use crate::config::{AdtpMode, CcAlgo, CipherSuite, ClientConfig, FecPolicy, ServerConfig};
use crate::crypto::ADTP_VERSION;
use crate::error::Result;
use crate::mux::AdtpStream;
use crate::wire::{Capabilities, Frame};

pub(super) fn now_ms() -> u64 {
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
    pub active_paths: usize,
    pub path_switches: u64,
    /// Every path of a connection with several, empty otherwise.
    pub paths: Vec<PathStats>,
}

/// Snapshot of one path (5-tuple) of a connection with several.
#[derive(Clone, Debug)]
pub struct PathStats {
    pub id: u8,
    pub peer_addr: SocketAddr,
    /// Proven to work, and answering.
    pub usable: bool,
    /// Leaves the data to another path, because both share a bottleneck, or finds that out.
    pub resting: bool,
    pub srtt_us: u64,
    pub min_rtt_us: u64,
    pub cwnd_bytes: u64,
    pub pacing_rate_bps: u64,
    pub packets_acked: u64,
    pub packets_lost: u64,
}

impl Default for ConnectionStats {
    fn default() -> Self {
        Self {
            cid: 0,
            mode: AdtpMode::Fec,
            dial: 0,
            negotiated_version: ADTP_VERSION,
            cipher_suite: CipherSuite::None,
            fec_allocated: true,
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
            active_paths: 1,
            path_switches: 0,
            paths: Vec::new(),
        }
    }
}

/// Received datagrams buffered per connection while the application is not reading them.
/// Datagrams are unreliable, so anything beyond this is dropped instead of growing memory.
pub(super) const DATAGRAM_RX_QUEUE: usize = 1024;
/// Consecutive losses of packets larger than the base MTU (with no such packet acknowledged
/// in between) after which the path MTU is assumed to have shrunk.
pub(super) const MTU_BLACKHOLE_LOSSES: u32 = 6;
/// Consecutive carrier receive errors after which a receive loop gives up.
const MAX_CONSECUTIVE_RECV_ERRORS: u32 = 64;

pub(super) fn is_msg_too_big(e: &std::io::Error) -> bool {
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
pub(super) enum RecvErrorAction {
    /// Keep receiving, after sleeping for the given back-off.
    Retry(Duration),
    /// The carrier is unusable; stop the loop.
    Fatal,
}

/// Classify a carrier receive error. A single failed `recv` (ICMP-induced `ECONNREFUSED`,
/// `EINTR`, a transient TUN read error, ...) must not take down a listener or connection;
/// only errors that mean the carrier itself is gone, or a long unbroken run of failures, do.
pub(super) fn classify_recv_error(e: &std::io::Error, consecutive: u32) -> RecvErrorAction {
    use std::io::ErrorKind as K;
    if matches!(
        e.kind(),
        K::UnexpectedEof | K::NotConnected | K::BrokenPipe | K::InvalidInput | K::Unsupported
    ) || consecutive >= MAX_CONSECUTIVE_RECV_ERRORS
    {
        return RecvErrorAction::Fatal;
    }
    #[cfg(unix)]
    if matches!(
        e.raw_os_error(),
        Some(libc::EBADF | libc::ENOTSOCK | libc::ENODEV)
    ) {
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
pub(super) fn split_stream_frame(frame: Frame, max_data: usize) -> (Frame, Option<Frame>) {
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

pub(super) struct InboundPkt {
    pub(super) local_id: u16,
    pub(super) src: SocketAddr,
    pub(super) pkt: Bytes,
}

pub(super) enum ConnCommand {
    OpenStream {
        reply: tokio::sync::oneshot::Sender<Result<AdtpStream>>,
    },
    SendDatagram(Bytes),
    SetDial(i8),
    MigratePeer(SocketAddr),
    /// Make the peer answer, to learn whether it is still there.
    Probe,
    /// End a connection the peer does not have any more, without telling it.
    Abandon(&'static str),
    Close {
        code: u64,
        reason: String,
    },
}

pub(super) fn client_capabilities(cfg: &ClientConfig) -> Capabilities {
    Capabilities {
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
        target_sockets: cfg.sockets.clamp(1, 8),
        max_paths: cfg
            .sockets
            .saturating_add(u8::from(cfg.hop_interval_sec > 0))
            .clamp(1, 8),
    }
}

pub(super) fn server_capabilities(cfg: &ServerConfig, mode: AdtpMode, dial: i8) -> Capabilities {
    Capabilities {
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
        target_sockets: 1,
        max_paths: cfg.max_paths.clamp(1, 8),
    }
}

pub(super) fn negotiate_cipher(
    server_pref: CipherSuite,
    client_list: &[u8],
) -> Option<CipherSuite> {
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
