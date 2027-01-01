//! Linux `ftcp-mode: raw` server carrier for `adtp-ftcp-tls`.
//!
//! Lifecycle of each incoming TCP connection on `listen_addr`:
//! 1. Kernel `TcpListener` completes the 3-way TCP handshake (`SYN` -> `SYN-ACK` -> `ACK`).
//!    Bounded by a 512-slot `Semaphore`; when full, excess sockets close immediately (`Req 1`).
//! 2. Worker peeks (`MSG_PEEK`) up to one outer TLS record within `handshake_timeout` without
//!    consuming a single byte from the kernel receive buffer.
//! 3. If non-TLS, slow/incomplete, AEAD mismatch across all PSKs, clock skew, or replay:
//!    the worker connects to the server-configured `target` (never client SNI, rejecting self-loop
//!    via `is_listener`, `Req 2`) and relays bidirectionally from byte 0 with 60s idle timeout
//!    and 300s maximum lifetime (`Req 1`).
//! 4. If authenticated:
//!    - Consumes `verified.record_len` bytes, runs `prepare_server_kex` (`X25519MLKEM768` + `X25519`),
//!      stores `PendingPeer` (with `hybrid_secret`), and hands the inner ADTP `CLIENT_HELLO` up
//!      to `AdtpListener`.
//!    - Wraps `AdtpListener`'s `SERVER_HELLO` reply into `ServerHello + CCS + EncryptedHandshake`
//!      matching `target`'s measured record count/lengths (`TargetRecordProber`, `Req 5`), writes
//!      it to the kernel `TcpStream`, and polls `ioctl(TIOCOUTQ) == 0`. Meanwhile early data goes
//!      up to `AdtpListener`, and the first answers go out through the kernel.
//!    - Once `TIOCOUTQ == 0`: attaches `SO_ATTACH_FILTER(BPF_RET | BPF_K, 0)` to freeze kernel
//!      ingress, re-verifies `TIOCOUTQ == 0`, drains all pre-queued kernel bytes via non-blocking
//!      `recv(MSG_DONTWAIT)` BEFORE enabling `TCP_REPAIR = 1`, reads exact `snd_nxt`/`rcv_nxt`
//!      via `TCP_REPAIR_QUEUE` + `TCP_QUEUE_SEQ`, and promotes to `AdoptedFlow` holding `OwnedFd`
//!      (releasing `OwnedFd` silently on every close/error path, `Req 4`).

use std::collections::{HashMap, VecDeque};
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::os::fd::{AsRawFd, OwnedFd, RawFd};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use bytes::Bytes;
use calibox_transport::net::BindOptions;
use rand::RngCore;
use socket2::{Domain, Protocol, Socket, Type};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Notify, Semaphore, mpsc, oneshot};

use super::handshake::{
    EchKeyRing, PeekVerdict, TlsReplayCache, build_prepared_server_flight, prepare_server_kex,
};
use super::probe::{TargetRecordProber, connect_target_checked};
use super::refill::Refill;
use super::veil::{
    DecodedApp, PoppedRecord, RecordDeframer, TLS_CLIENT_FINISHED_BODY_LEN, TLS_MAX_CIPHERTEXT_LEN,
    TLS_RECORD_HDR_LEN, Veil,
};
use crate::carrier::ftcp::canonical;
use crate::carrier::ftcp::device::{Inbound, Link, Outbound};
use crate::carrier::ftcp::segment::{ACK, FIN, Header, PSH, RST, overhead};
use crate::carrier::quic::Target;
use crate::carrier::raw::RawDevice;
use crate::carrier::{CarrierFuture, PacketCarrier};
use crate::config::CarrierOptions;
use crate::engine_now_ms_fallback;
use crate::error::{AdtpError, Result};

const MAX_CONCURRENT_HANDSHAKES_AND_RELAYS: usize = 512;
const RELAY_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
const RELAY_IDLE_TIMEOUT: Duration = Duration::from_secs(60);
const RELAY_MAX_LIFETIME: Duration = Duration::from_secs(300);
const ADOPTED_IDLE_TIMEOUT: Duration = Duration::from_secs(180);
const CLOSING_DRAIN_WAIT: Duration = Duration::from_millis(250);
const MAX_PENDING_RAW_SEGS: usize = 512;
const MAX_QUEUED_TX_PKTS: usize = 512;
const MAX_PRE_TAKEOVER_DRAIN_BYTES: usize = 16 * 1024 * 1024;
/// What may follow the handshake through the kernel. With the flight it fits into the first
/// congestion window. Every byte of it puts off the takeover.
const MAX_KERNEL_ANSWER_BYTES: usize = 10 * 1024;
const PEEK_BUF_CAP: usize = TLS_RECORD_HDR_LEN + TLS_MAX_CIPHERTEXT_LEN;

// Stable Linux UAPI `<linux/tcp.h>` constants for `TCP_REPAIR`
// (`enum { TCP_NO_QUEUE = 0, TCP_RECV_QUEUE = 1, TCP_SEND_QUEUE = 2 }`).
const TCP_RECV_QUEUE: libc::c_int = 1;
const TCP_SEND_QUEUE: libc::c_int = 2;
const TCP_QUEUE_SEQ: libc::c_int = 21;

struct PendingPeer {
    hybrid_secret: [u8; 64],
    inlet: Inlet,
    /// Whether the client wants to fill holes.
    refill: bool,
    reply_tx: Option<oneshot::Sender<Vec<u8>>>,
    queued_tx: VecDeque<Vec<u8>>,
    early_raw_segs: VecDeque<(u32, u8, Bytes)>,
}

/// Takes the records of a client apart.
struct Inlet {
    veil: Veil,
    /// Until it arrived.
    expected_fin: Option<[u8; TLS_CLIENT_FINISHED_BODY_LEN]>,
    deframer: RecordDeframer,
}

struct AdoptedFlow {
    /// Kept open with `SO_ATTACH_FILTER(return 0)` + `TCP_REPAIR = 1` so the kernel neither
    /// emits `RST` on incoming segments nor emits `FIN`/`RST` when dropped (`tcp_close` in repair).
    _repair_fd: OwnedFd,
    local_ip: IpAddr,
    local_port: u16,
    peer: SocketAddr,
    hybrid_secret: [u8; 64],
    inlet: Inlet,
    snd_nxt: u32,
    rcv_nxt: u32,
    last_rx_end: u32,
    ip_id: u16,
    flow_label: u32,
    window: u16,
    last_seen: Instant,
    closing_fin_seq: Option<(u32, Instant)>,
    /// If the client wants it.
    refill: Option<Refill>,
}

impl Inlet {
    fn feed(&mut self, bytes: &[u8], ready_out: &mut Vec<Bytes>) -> bool {
        if bytes.is_empty() {
            return false;
        }
        let mut saw_close_notify = false;
        for chunk in bytes.chunks(16 * 1024) {
            if self.deframer.push(chunk).is_err() {
                self.deframer.clear();
                return saw_close_notify;
            }
            loop {
                match self.deframer.pop_record() {
                    PoppedRecord::NeedMore => break,
                    PoppedRecord::Invalid => {
                        self.deframer.clear();
                        break;
                    }
                    PoppedRecord::Record {
                        content_type,
                        mut body,
                        ..
                    } => {
                        if content_type != 0x17 {
                            continue;
                        }
                        let exp = self.expected_fin.as_ref();
                        match self.veil.decode_app_body(&mut body, exp) {
                            Some(DecodedApp::ClientFinished) => {
                                self.expected_fin = None;
                            }
                            Some(DecodedApp::Packet(pkt)) => {
                                ready_out.push(Bytes::copy_from_slice(pkt));
                            }
                            Some(DecodedApp::CloseNotify) => {
                                saw_close_notify = true;
                            }
                            None => {}
                        }
                    }
                }
            }
        }
        saw_close_notify
    }
}

impl AdoptedFlow {
    fn next_header(&mut self, seq: u32, ack: u32, flags: u8) -> Header {
        self.ip_id = self.ip_id.wrapping_add(1);
        self.window = 64_512 + (self.ip_id & 0x03ff);
        Header {
            src: SocketAddr::new(self.local_ip, self.local_port),
            dst: self.peer,
            seq,
            ack,
            flags,
            ip_id: self.ip_id,
            flow_label: self.flow_label,
            mss: 0,
            tfo: Default::default(),
            sack: Default::default(),
        }
    }

    /// Give segments that are about to leave the acknowledgment of [`Refill`].
    fn acknowledge(&mut self, segments: &mut [(Header, u16, Vec<u8>)]) {
        if let Some(refill) = &mut self.refill {
            for (header, _, payload) in segments {
                (header.ack, header.sack) = refill.acknowledge(payload.len());
            }
        }
    }

    /// Remember records in case they get lost. Wakes whoever waits for the timers if there were
    /// none.
    fn sent(&mut self, segments: Vec<(Header, u16, Vec<u8>)>, timers: &Notify) {
        if let Some(refill) = &mut self.refill {
            let now = Instant::now();
            let idle = refill.deadline().is_none();
            for (header, _, payload) in segments {
                refill.sent(header.seq, payload.into(), now);
            }
            if idle {
                timers.notify_one();
            }
        }
    }

    /// What [`Refill`] wants to send now.
    fn refills(&mut self, now: Instant) -> Vec<(Header, u16, Vec<u8>)> {
        let mut out = Vec::new();
        let Some(refill) = &mut self.refill else {
            return out;
        };
        let (due, ack_due) = (refill.due(now), refill.ack_due(now));
        for (seq, bytes) in due {
            let h = self.next_header(seq, 0, ACK | PSH);
            out.push((h, self.window, bytes.to_vec()));
        }
        if out.is_empty() && ack_due {
            let h = self.next_header(self.snd_nxt, 0, ACK);
            out.push((h, self.window, Vec::new()));
        }
        self.acknowledge(&mut out);
        out
    }
}

enum PeerEntry {
    Pending(PendingPeer),
    Adopted(Box<AdoptedFlow>),
}

struct ServerShared {
    local_addr: SocketAddr,
    link: Link,
    bind: BindOptions,
    keyring: EchKeyRing,
    replay: Mutex<TlsReplayCache>,
    prober: Arc<TargetRecordProber>,
    peers: Mutex<HashMap<SocketAddr, PeerEntry>>,
    reap_notify: Notify,
    ready_tx: mpsc::UnboundedSender<(Bytes, SocketAddr)>,
    aux_batch_errors: AtomicU64,
}

impl ServerShared {
    /// Forget expired peers and serve the timers of the others. Returns how long there is nothing
    /// to do.
    fn on_timers(&self, now: Instant) -> Option<Duration> {
        let mut peers = self.peers.lock().unwrap();
        let mut next_due: Option<Instant> = None;
        let mut refills = Vec::new();
        peers.retain(|_, entry| match entry {
            PeerEntry::Pending(_) => true,
            PeerEntry::Adopted(flow) => {
                let deadline = match flow.closing_fin_seq {
                    Some((_, d)) => d,
                    None => flow.last_seen + ADOPTED_IDLE_TIMEOUT,
                };
                if now >= deadline {
                    false
                } else {
                    let segments = flow.refills(now);
                    if !segments.is_empty() {
                        refills.push(segments);
                    }
                    let deadline = (flow.refill.as_ref())
                        .and_then(Refill::deadline)
                        .map_or(deadline, |refill| deadline.min(refill));
                    next_due = Some(next_due.map_or(deadline, |cur| cur.min(deadline)));
                    true
                }
            }
        });
        drop(peers);
        for segments in refills {
            // Whatever does not get out has its turn again later.
            let _ = self.link.try_send(&outbound(&segments));
        }
        next_due.map(|d| d.saturating_duration_since(now))
    }

    fn initiate_close_for(&self, peer: SocketAddr) {
        let peer = canonical(peer);
        let to_send = {
            let mut peers = self.peers.lock().unwrap();
            let Some(PeerEntry::Adopted(flow)) = peers.get_mut(&peer) else {
                peers.remove(&peer);
                return;
            };
            if flow.closing_fin_seq.is_some() {
                return;
            }
            let alert = flow.inlet.veil.encode_close_notify();
            let alert_seq = flow.snd_nxt;
            let fin_seq = alert_seq.wrapping_add(alert.len() as u32);
            flow.snd_nxt = fin_seq.wrapping_add(1);
            let ack = flow.rcv_nxt;
            let h1 = flow.next_header(alert_seq, ack, ACK | PSH);
            let w1 = flow.window;
            let h2 = flow.next_header(fin_seq, ack, FIN | ACK);
            let w2 = flow.window;
            flow.closing_fin_seq =
                Some((fin_seq.wrapping_add(1), Instant::now() + CLOSING_DRAIN_WAIT));
            let mut segs = vec![(h1, w1, alert.to_vec()), (h2, w2, Vec::new())];
            flow.acknowledge(&mut segs);
            segs
        };
        self.reap_notify.notify_one();
        let _ = self.link.try_send(&outbound(&to_send));
    }

    fn on_raw_segment(&self, seg: &Inbound) -> bool {
        let Some(tcp) = seg.tcp else {
            return false;
        };
        let src = canonical(seg.src);
        let payload = &seg.payload;

        let mut delivered = Vec::new();
        let mut replies: Vec<(Header, u16, Vec<u8>)> = Vec::new();
        let mut drop_peer = false;
        let mut notify_reap = false;

        {
            let mut peers = self.peers.lock().unwrap();
            match peers.get_mut(&src) {
                None => return false,
                Some(PeerEntry::Pending(pending)) => {
                    if !payload.is_empty() || tcp.flags & (FIN | RST) != 0 {
                        if pending.early_raw_segs.len() >= MAX_PENDING_RAW_SEGS {
                            pending.early_raw_segs.pop_front();
                        }
                        pending
                            .early_raw_segs
                            .push_back((tcp.seq, tcp.flags, payload.clone()));
                    }
                    return false;
                }
                Some(PeerEntry::Adopted(flow)) => {
                    flow.last_seen = Instant::now();
                    if tcp.flags & RST != 0 {
                        if seq_in_window(tcp.seq, flow.rcv_nxt, 1 << 20) {
                            drop_peer = true;
                        }
                    } else {
                        if let Some(refill) = &mut flow.refill {
                            if tcp.flags & ACK != 0 {
                                refill.acked(tcp.ack, tcp.sack, flow.last_seen);
                            }
                            // Late segments are not used here, whether they fill a hole or not.
                            let len = payload.len() + usize::from(tcp.flags & FIN != 0);
                            refill.received(tcp.seq, len, flow.last_seen);
                        }
                        let seg_end = tcp.seq.wrapping_add(payload.len() as u32);
                        let mut saw_close = false;
                        if !payload.is_empty() && seq_gt(seg_end, flow.rcv_nxt) {
                            let slice = if seq_lt(tcp.seq, flow.rcv_nxt) {
                                let trim = flow.rcv_nxt.wrapping_sub(tcp.seq) as usize;
                                &payload[trim.min(payload.len())..]
                            } else {
                                payload
                            };
                            let eff_seq = seg_end.wrapping_sub(slice.len() as u32);
                            if eff_seq != flow.last_rx_end {
                                flow.inlet.deframer.clear();
                            }
                            flow.last_rx_end = seg_end;
                            flow.rcv_nxt = seg_end;
                            saw_close = flow.inlet.feed(slice, &mut delivered);
                        }

                        let peer_fin = tcp.flags & FIN != 0;
                        if peer_fin {
                            let fin_end = seg_end.wrapping_add(1);
                            if seq_gt(fin_end, flow.rcv_nxt) {
                                flow.rcv_nxt = fin_end;
                            }
                        }

                        if saw_close || peer_fin {
                            if flow.closing_fin_seq.is_none() {
                                let alert = flow.inlet.veil.encode_close_notify();
                                let alert_seq = flow.snd_nxt;
                                let fin_seq = alert_seq.wrapping_add(alert.len() as u32);
                                flow.snd_nxt = fin_seq.wrapping_add(1);
                                let ack = flow.rcv_nxt;
                                let h1 = flow.next_header(alert_seq, ack, ACK | PSH);
                                let w1 = flow.window;
                                let h2 = flow.next_header(fin_seq, ack, FIN | ACK);
                                let w2 = flow.window;
                                replies.push((h1, w1, alert.to_vec()));
                                replies.push((h2, w2, Vec::new()));
                                flow.closing_fin_seq = Some((
                                    fin_seq.wrapping_add(1),
                                    Instant::now() + CLOSING_DRAIN_WAIT,
                                ));
                                notify_reap = true;
                            } else if peer_fin {
                                let snd = flow.snd_nxt;
                                let ack = flow.rcv_nxt;
                                let h = flow.next_header(snd, ack, ACK);
                                let w = flow.window;
                                replies.push((h, w, Vec::new()));
                            }
                        }
                        if replies.is_empty() && flow.refill.as_ref().is_some_and(Refill::ack_full)
                        {
                            let h = flow.next_header(flow.snd_nxt, 0, ACK);
                            replies.push((h, flow.window, Vec::new()));
                        }
                        flow.acknowledge(&mut replies);
                    }
                    if drop_peer {
                        peers.remove(&src);
                    }
                }
            }
        }
        if notify_reap {
            self.reap_notify.notify_one();
        }

        let produced = !delivered.is_empty();
        for pkt in delivered {
            let _ = self.ready_tx.send((pkt, src));
        }
        if !replies.is_empty() {
            if self.link.try_send(&outbound(&replies)).is_err() {
                self.aux_batch_errors.fetch_add(1, Ordering::Relaxed);
            }
        }
        produced
    }
}

/// Linux `ftcp-mode: raw` server `PacketCarrier` for `adtp-ftcp-tls`.
pub(crate) struct FtcpTlsServerCarrier {
    shared: Arc<ServerShared>,
    ready_rx: tokio::sync::Mutex<mpsc::UnboundedReceiver<(Bytes, SocketAddr)>>,
    accept_task: tokio::task::AbortHandle,
}

impl Drop for FtcpTlsServerCarrier {
    fn drop(&mut self) {
        self.accept_task.abort();
    }
}

impl FtcpTlsServerCarrier {
    pub(crate) fn bind(listen_addr: SocketAddr, opts: &CarrierOptions) -> Result<Self> {
        let target_raw = opts.target.as_deref().ok_or_else(|| {
            AdtpError::InvalidConfig("adtp-ftcp-tls server requires target".into())
        })?;
        let target = Target::parse(target_raw).ok_or_else(|| {
            AdtpError::InvalidConfig("target must be host:port or a local port".into())
        })?;
        if opts.psks.is_empty() {
            return Err(AdtpError::InvalidConfig(
                "adtp-ftcp-tls server requires a psk".into(),
            ));
        }

        let listener =
            open_tcp_listener(listen_addr, &opts.bind, opts.tfo).map_err(AdtpError::Io)?;
        let local_addr = listener.local_addr().map_err(AdtpError::Io)?;
        let device = RawDevice::beside_listener(local_addr, &opts.bind).map_err(AdtpError::Io)?;
        let prober = TargetRecordProber::new(target, local_addr, opts.bind.clone());
        if opts.own_cover || prober.target().host().parse::<std::net::IpAddr>().is_err() {
            let _ = prober.current_or_trigger();
        }

        let (ready_tx, ready_rx) = mpsc::unbounded_channel();
        let shared = Arc::new(ServerShared {
            local_addr,
            link: Link::new(Arc::new(device)),
            bind: opts.bind.clone(),
            keyring: EchKeyRing::new(&opts.psks),
            replay: Mutex::new(TlsReplayCache::new(
                opts.replay_window_ms.max(1_000),
                opts.replay_cache_capacity.max(64),
                engine_now_ms_fallback(),
            )),
            prober,
            peers: Mutex::new(HashMap::new()),
            reap_notify: Notify::new(),
            ready_tx,
            aux_batch_errors: AtomicU64::new(0),
        });

        let hs_timeout = Duration::from_millis(opts.handshake_timeout_ms.max(1_000));
        let loop_shared = Arc::clone(&shared);
        let join = tokio::spawn(async move {
            run_accept_loop(listener, loop_shared, hs_timeout).await;
        });

        Ok(Self {
            shared,
            ready_rx: tokio::sync::Mutex::new(ready_rx),
            accept_task: join.abort_handle(),
        })
    }

    /// Handle segments until one of them brings a packet.
    async fn poll_raw_once(&self) -> io::Result<()> {
        let mut produced = false;
        loop {
            while let Some(seg) = self.shared.link.try_next() {
                produced |= self.shared.on_raw_segment(&seg);
            }
            if produced {
                return Ok(());
            }
            let next_reap = async {
                match self.shared.on_timers(Instant::now()) {
                    Some(wait) => tokio::time::sleep(wait).await,
                    None => std::future::pending().await,
                }
            };
            tokio::select! {
                // First, so that expired peers are looked for only when nothing has arrived.
                biased;
                seg = self.shared.link.recv() => produced = self.shared.on_raw_segment(&seg?),
                () = self.shared.reap_notify.notified() => {}
                () = next_reap => {}
            }
        }
    }

    fn send_segments_adopted(
        &self,
        dst: SocketAddr,
        data: &[u8],
        segment: usize,
    ) -> io::Result<usize> {
        let one_by_one = || io::Error::from(io::ErrorKind::WouldBlock);
        if segment == 0 || data.is_empty() {
            return Ok(0);
        }
        let dst = canonical(dst);
        let chunks: Vec<&[u8]> = data.chunks(segment).collect();
        let count = chunks.len();
        let mut built: Vec<(Header, u16, Vec<u8>)> = {
            let mut peers = self.shared.peers.lock().unwrap();
            let Some(PeerEntry::Adopted(flow)) = peers.get_mut(&dst) else {
                return Err(one_by_one());
            };
            if flow.closing_fin_seq.is_some() {
                return Err(one_by_one());
            }
            let mut out = Vec::with_capacity(count);
            for (i, pkt) in chunks.into_iter().enumerate() {
                let Ok(rec) = flow.inlet.veil.encode_record(pkt) else {
                    return Err(one_by_one());
                };
                if rec.len() + overhead(dst.is_ipv6()) > usize::from(u16::MAX) {
                    return Err(one_by_one());
                }
                let seq = flow.snd_nxt;
                flow.snd_nxt = seq.wrapping_add(rec.len() as u32);
                let ack = flow.rcv_nxt;
                let flags = if i + 1 == count { ACK | PSH } else { ACK };
                let h = flow.next_header(seq, ack, flags);
                out.push((h, flow.window, rec));
            }
            flow.acknowledge(&mut out);
            out
        };
        match self.shared.link.try_send(&outbound(&built)) {
            Ok(sent) => {
                if let Some(PeerEntry::Adopted(flow)) =
                    self.shared.peers.lock().unwrap().get_mut(&dst)
                {
                    let unsent: u32 = built[sent..].iter().map(|(_, _, r)| r.len() as u32).sum();
                    flow.snd_nxt = flow.snd_nxt.wrapping_sub(unsent);
                    built.truncate(sent);
                    flow.sent(built, &self.shared.reap_notify);
                }
                Ok(sent)
            }
            Err(_) => {
                let unsent: u32 = built.iter().map(|(_, _, r)| r.len() as u32).sum();
                if let Some(PeerEntry::Adopted(flow)) =
                    self.shared.peers.lock().unwrap().get_mut(&dst)
                {
                    flow.snd_nxt = flow.snd_nxt.wrapping_sub(unsent);
                }
                Err(one_by_one())
            }
        }
    }
}

impl PacketCarrier for FtcpTlsServerCarrier {
    fn max_inner_payload(&self, link_mtu: usize, is_ipv6: bool) -> usize {
        let link = &self.shared.link;
        link.max_payload(link_mtu, is_ipv6)
            .saturating_sub(TLS_RECORD_HDR_LEN)
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        Ok(self.shared.local_addr)
    }

    fn handshake_secret(&self, peer: SocketAddr) -> Option<[u8; 64]> {
        let peer = canonical(peer);
        let peers = self.shared.peers.lock().unwrap();
        match peers.get(&peer)? {
            PeerEntry::Pending(p) => Some(p.hybrid_secret),
            PeerEntry::Adopted(f) => Some(f.hybrid_secret),
        }
    }

    fn notify_close(&self, peer: SocketAddr) {
        self.shared.initiate_close_for(peer);
    }

    fn close_listener(&self) {
        self.accept_task.abort();
    }

    fn supports_segments(&self) -> bool {
        true
    }

    fn try_send_segments_count(
        &self,
        dst: SocketAddr,
        data: &[u8],
        segment: u16,
    ) -> io::Result<usize> {
        self.send_segments_adopted(dst, data, usize::from(segment))
    }

    fn aux_batch_errors(&self) -> u64 {
        self.shared.aux_batch_errors.load(Ordering::Relaxed)
    }

    fn send_inner<'a>(&'a self, dst: SocketAddr, packet: &'a [u8]) -> CarrierFuture<'a, ()> {
        Box::pin(async move {
            if packet.is_empty() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "empty ADTP packet",
                ));
            }
            let dst = canonical(dst);
            let prepared = {
                let mut peers = self.shared.peers.lock().unwrap();
                match peers.get_mut(&dst) {
                    Some(PeerEntry::Pending(pending)) => {
                        if let Some(reply_tx) = pending.reply_tx.take() {
                            let _ = reply_tx.send(packet.to_vec());
                        } else if pending.queued_tx.len() < MAX_QUEUED_TX_PKTS {
                            pending.queued_tx.push_back(packet.to_vec());
                        }
                        return Ok(());
                    }
                    Some(PeerEntry::Adopted(flow)) => {
                        if flow.closing_fin_seq.is_some() {
                            return Ok(());
                        }
                        let rec = flow.inlet.veil.encode_record(packet).map_err(|e| {
                            io::Error::new(io::ErrorKind::InvalidInput, e.to_string())
                        })?;
                        if rec.len() + overhead(dst.is_ipv6()) > usize::from(u16::MAX) {
                            return Err(io::Error::from_raw_os_error(libc::EMSGSIZE));
                        }
                        let seq = flow.snd_nxt;
                        flow.snd_nxt = seq.wrapping_add(rec.len() as u32);
                        let ack = flow.rcv_nxt;
                        let h = flow.next_header(seq, ack, ACK | PSH);
                        let mut out = vec![(h, flow.window, rec)];
                        flow.acknowledge(&mut out);
                        if flow.refill.is_some() {
                            flow.sent(out.clone(), &self.shared.reap_notify);
                        }
                        out
                    }
                    None => Vec::new(),
                }
            };
            self.shared.link.send(&outbound(&prepared)).await?;
            Ok(())
        })
    }

    fn try_recv_packet_bytes(&self) -> Option<(Bytes, SocketAddr)> {
        self.ready_rx.try_lock().ok()?.try_recv().ok()
    }

    fn recv_inner<'a>(&'a self, buf: &'a mut [u8]) -> CarrierFuture<'a, (usize, SocketAddr)> {
        Box::pin(async move {
            let (pkt, src) = self.recv_packet_bytes(buf).await?;
            let n = pkt.len().min(buf.len());
            buf[..n].copy_from_slice(&pkt[..n]);
            Ok((n, src))
        })
    }

    fn recv_packet_bytes<'a>(
        &'a self,
        _buf: &'a mut [u8],
    ) -> CarrierFuture<'a, (Bytes, SocketAddr)> {
        Box::pin(async move {
            let mut ready = self.ready_rx.lock().await;
            if let Ok(item) = ready.try_recv() {
                return Ok(item);
            }
            loop {
                tokio::select! {
                    biased;
                    some = ready.recv() => {
                        return some.ok_or_else(|| io::Error::from(io::ErrorKind::UnexpectedEof));
                    }
                    res = self.poll_raw_once() => {
                        res?;
                    }
                }
            }
        })
    }
}

fn open_tcp_listener(
    listen_addr: SocketAddr,
    bind: &BindOptions,
    fast_open: bool,
) -> io::Result<TcpListener> {
    let sock = Socket::new(
        Domain::for_address(listen_addr),
        Type::STREAM,
        Some(Protocol::TCP),
    )?;
    sock.set_reuse_address(true)?;
    if listen_addr.is_ipv6() && listen_addr.ip().is_unspecified() {
        let _ = sock.set_only_v6(false);
    }
    #[cfg(target_os = "linux")]
    if let Some(iface) = bind.interface.as_deref() {
        sock.bind_device(Some(iface.as_bytes()))?;
    }
    sock.set_nonblocking(true)?;
    sock.bind(&listen_addr.into())?;
    sock.listen(1024)?;
    if fast_open && let Err(error) = accept_fast_open(&sock) {
        tracing::warn!(%error, %listen_addr, "no TCP Fast Open");
    }
    TcpListener::from_std(sock.into())
}

/// The kernel gives out the cookies and accepts connections whose SYN had data.
fn accept_fast_open(sock: &Socket) -> io::Result<()> {
    let waiting: libc::c_int = 1024;
    // SAFETY: the option is an integer that outlives the call.
    let rc = unsafe {
        libc::setsockopt(
            sock.as_raw_fd(),
            libc::IPPROTO_TCP,
            libc::TCP_FASTOPEN,
            (&raw const waiting).cast(),
            size_of::<libc::c_int>() as libc::socklen_t,
        )
    };
    if rc < 0 {
        return Err(io::Error::last_os_error());
    }
    let allowed = std::fs::read_to_string("/proc/sys/net/ipv4/tcp_fastopen")?;
    if allowed
        .trim()
        .parse::<u32>()
        .is_ok_and(|bits| bits & 2 == 0)
    {
        return Err(io::Error::other(
            "servers need the sysctl net.ipv4.tcp_fastopen = 3",
        ));
    }
    Ok(())
}

async fn run_accept_loop(
    listener: TcpListener,
    shared: Arc<ServerShared>,
    handshake_timeout: Duration,
) {
    let slots = Arc::new(Semaphore::new(MAX_CONCURRENT_HANDSHAKES_AND_RELAYS));
    loop {
        let (stream, peer_raw) = match listener.accept().await {
            Ok(v) => v,
            Err(e) => {
                if matches!(
                    e.kind(),
                    io::ErrorKind::Interrupted | io::ErrorKind::WouldBlock
                ) {
                    continue;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
                continue;
            }
        };
        let _ = stream.set_nodelay(true);
        // Req 1: When concurrency cap is reached, close immediately rather than hanging.
        let Ok(permit) = Arc::clone(&slots).try_acquire_owned() else {
            drop(stream);
            continue;
        };
        let peer_addr = canonical(peer_raw);
        let st = Arc::clone(&shared);
        tokio::spawn(async move {
            let _permit = permit;
            handle_accepted_connection(stream, peer_addr, st, handshake_timeout).await;
        });
    }
}

async fn handle_accepted_connection(
    mut stream: TcpStream,
    peer_addr: SocketAddr,
    shared: Arc<ServerShared>,
    handshake_timeout: Duration,
) {
    let deadline = Instant::now() + handshake_timeout;
    let mut peek_buf = vec![0u8; PEEK_BUF_CAP];
    let mut last_peeked = 0usize;

    // Step 1: Peek outer TLS ClientHello without consuming a single byte from the kernel buffer.
    let verified = loop {
        let now = Instant::now();
        if now >= deadline {
            relay_to_target(stream, &shared).await;
            return;
        }
        if tokio::time::timeout(deadline - now, stream.readable())
            .await
            .is_err()
        {
            relay_to_target(stream, &shared).await;
            return;
        }
        let n = match stream.peek(&mut peek_buf).await {
            Ok(0) => {
                // Stranger closed or half-closed before sending ClientHello; forward EOF cleanly.
                relay_to_target(stream, &shared).await;
                return;
            }
            Ok(n) => n,
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => continue,
            Err(_) => return,
        };
        if n == last_peeked {
            // Avoid busy-spinning when readable() fired without new bytes (e.g. peer FIN/HUP).
            if poll_hup_or_err(stream.as_raw_fd()) {
                relay_to_target(stream, &shared).await;
                return;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
            continue;
        }
        last_peeked = n;

        let verdict = {
            let mut replay = shared.replay.lock().unwrap();
            shared.keyring.authenticate_client_hello(
                &peek_buf[..n],
                &mut replay,
                engine_now_ms_fallback(),
            )
        };
        match verdict {
            PeekVerdict::NeedMore => {
                if n >= PEEK_BUF_CAP {
                    relay_to_target(stream, &shared).await;
                    return;
                }
            }
            PeekVerdict::Stranger => {
                // 0 bytes were consumed from `stream`: byte 0 onwards goes verbatim to `target`.
                relay_to_target(stream, &shared).await;
                return;
            }
            PeekVerdict::Authenticated(v) => break v,
        }
    };

    // Step 2: Authenticated our client! Consume exact `verified.record_len` bytes from `stream`.
    let mut discard = vec![0u8; verified.record_len];
    if tokio::time::timeout(handshake_timeout, stream.read_exact(&mut discard))
        .await
        .is_err()
    {
        return;
    }

    let Ok(prepared) = prepare_server_kex(&verified) else {
        return;
    };
    let veil = Veil::new(&verified.psk, true);
    let expected_fin = Veil::client_finished_body(
        &verified.psk,
        &verified.client_random,
        &prepared.server_random,
    );
    let (reply_tx, reply_rx) = oneshot::channel();

    {
        let mut peers = shared.peers.lock().unwrap();
        peers.insert(
            peer_addr,
            PeerEntry::Pending(PendingPeer {
                hybrid_secret: prepared.hybrid_secret,
                inlet: Inlet {
                    veil,
                    expected_fin: Some(expected_fin),
                    deframer: RecordDeframer::new(),
                },
                refill: verified.refill,
                reply_tx: Some(reply_tx),
                queued_tx: VecDeque::new(),
                early_raw_segs: VecDeque::new(),
            }),
        );
    }

    let mut cleanup = CleanupGuard(Arc::clone(&shared), peer_addr, true);

    if shared
        .ready_tx
        .send((Bytes::from(verified.inner_adtp_pkt.clone()), peer_addr))
        .is_err()
    {
        return;
    }

    // Step 3: Wait for `AdtpListener`'s reply (`SERVER_HELLO` / `RETRY` / `VERSION_NEG`), seal
    // `ServerFlight` using `target`'s measured record profile, and write via kernel TCP.
    let Ok(Ok(reply_pkt)) = tokio::time::timeout(handshake_timeout, reply_rx).await else {
        return;
    };
    let target_lens = shared
        .prober
        .current_or_trigger_for(verified.sni.as_deref());
    let Ok(flight) = build_prepared_server_flight(&prepared, &verified, &reply_pkt, &target_lens)
    else {
        return;
    };
    if tokio::time::timeout(handshake_timeout, stream.write_all(&flight.wire_bytes))
        .await
        .is_err()
    {
        return;
    }

    // Step 4: Poll `TIOCOUTQ == 0` within bounded timeout before kernel -> userspace takeover.
    let takeover_deadline = Instant::now() + handshake_timeout;
    let fd = stream.as_raw_fd();
    let mut saw_early_close = false;
    let mut answers = Vec::new();
    let (mut answered, mut written) = (0, 0);
    loop {
        // The takeover takes a round trip. Early data and its answer do not wait for it.
        let Ok(arrived) = drain_kernel_recv_before_repair(fd) else {
            return;
        };
        let mut early = Vec::new();
        if let Some(PeerEntry::Pending(pending)) = shared.peers.lock().unwrap().get_mut(&peer_addr)
        {
            saw_early_close |= pending.inlet.feed(&arrived, &mut early);
            while pending.inlet.expected_fin.is_some()
                && let Some(packet) = pending.queued_tx.front()
                && answered + packet.len() <= MAX_KERNEL_ANSWER_BYTES
            {
                answered += packet.len();
                if let Ok(record) = pending.inlet.veil.encode_record(packet) {
                    answers.extend_from_slice(&record);
                }
                pending.queued_tx.pop_front();
            }
        }
        for packet in early {
            let _ = shared.ready_tx.send((packet, peer_addr));
        }
        if written < answers.len() {
            match stream.try_write(&answers[written..]) {
                Ok(n) => written += n,
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
                Err(_) => return,
            }
        }
        match tiocoutq(fd) {
            // It is also 0 as long as a connection by Fast Open waits for the ACK of the client.
            Ok(0) if written == answers.len() && is_established(fd) => break,
            Ok(_) => {
                if Instant::now() >= takeover_deadline || poll_hup_or_err(fd) {
                    return;
                }
                tokio::time::sleep(Duration::from_micros(250)).await;
            }
            Err(_) => return,
        }
    }

    // Step 5: Freeze kernel ingress (`BPF_RET 0`), re-verify `TIOCOUTQ == 0`, drain pre-queued
    // kernel receive bytes BEFORE `TCP_REPAIR = 1`, then read exact `snd_nxt` and `rcv_nxt`.
    if attach_drop_all_filter(fd).is_err() {
        return;
    }
    if !matches!(tiocoutq(fd), Ok(0)) {
        return;
    }
    let Ok(drained_bytes) = drain_kernel_recv_before_repair(fd) else {
        return;
    };
    if enable_tcp_repair(fd).is_err() {
        return;
    }
    let Ok(snd_nxt) = read_repair_queue_seq(fd, TCP_SEND_QUEUE) else {
        return;
    };
    let Ok(rcv_nxt) = read_repair_queue_seq(fd, TCP_RECV_QUEUE) else {
        return;
    };

    let Ok(local_sock_addr) = stream.local_addr() else {
        return;
    };
    let local_ip = canonical(local_sock_addr).ip();
    let Ok(std_stream) = stream.into_std() else {
        return;
    };
    let owned_fd: OwnedFd = std_stream.into();

    // Step 6: Promote `PendingPeer` -> `AdoptedFlow`, replay drained kernel bytes + any raw
    // segments captured after `SO_ATTACH_FILTER`, and flush queued 1-RTT ADTP packets!
    let mut rnd = [0u8; 6];
    rand::rngs::OsRng.fill_bytes(&mut rnd);
    let ip_id = u16::from_ne_bytes([rnd[0], rnd[1]]);
    let flow_label = u32::from_ne_bytes([0, rnd[2], rnd[3], rnd[4]]) & 0xf_ffff;

    let mut ready_pkts = Vec::new();
    let mut to_flush_records: Vec<(Header, u16, Vec<u8>)> = Vec::new();

    {
        let mut peers = shared.peers.lock().unwrap();
        let Some(PeerEntry::Pending(pending)) = peers.remove(&peer_addr) else {
            return;
        };
        let mut adopted = Box::new(AdoptedFlow {
            _repair_fd: owned_fd,
            local_ip,
            local_port: shared.local_addr.port(),
            peer: peer_addr,
            hybrid_secret: pending.hybrid_secret,
            inlet: pending.inlet,
            snd_nxt,
            rcv_nxt,
            last_rx_end: rcv_nxt,
            ip_id,
            flow_label,
            window: u16::MAX,
            last_seen: Instant::now(),
            closing_fin_seq: None,
            refill: (pending.refill).then(|| Refill::new(snd_nxt, rcv_nxt, Instant::now())),
        });

        if !drained_bytes.is_empty() {
            saw_early_close |= adopted.inlet.feed(&drained_bytes, &mut ready_pkts);
        }
        for (seq, flags, seg_bytes) in pending.early_raw_segs {
            let seg_end = seq.wrapping_add(seg_bytes.len() as u32);
            if let Some(refill) = &mut adopted.refill {
                let len = seg_bytes.len() + usize::from(flags & FIN != 0);
                refill.received(seq, len, Instant::now());
            }
            if !seg_bytes.is_empty() && seq_gt(seg_end, adopted.rcv_nxt) {
                let slice = if seq_lt(seq, adopted.rcv_nxt) {
                    let trim = adopted.rcv_nxt.wrapping_sub(seq) as usize;
                    &seg_bytes[trim.min(seg_bytes.len())..]
                } else {
                    &seg_bytes[..]
                };
                let eff_seq = seg_end.wrapping_sub(slice.len() as u32);
                if eff_seq != adopted.last_rx_end {
                    adopted.inlet.deframer.clear();
                }
                adopted.last_rx_end = seg_end;
                adopted.rcv_nxt = seg_end;
                saw_early_close |= adopted.inlet.feed(slice, &mut ready_pkts);
            }
            if flags & FIN != 0 {
                let fin_end = seg_end.wrapping_add(1);
                if seq_gt(fin_end, adopted.rcv_nxt) {
                    adopted.rcv_nxt = fin_end;
                }
                saw_early_close = true;
            }
        }

        let qlen = pending.queued_tx.len();
        for (i, pkt) in pending.queued_tx.into_iter().enumerate() {
            if let Ok(rec) = adopted.inlet.veil.encode_record(&pkt) {
                let seq = adopted.snd_nxt;
                adopted.snd_nxt = seq.wrapping_add(rec.len() as u32);
                let ack = adopted.rcv_nxt;
                let flags = if i + 1 == qlen { ACK | PSH } else { ACK };
                let h = adopted.next_header(seq, ack, flags);
                to_flush_records.push((h, adopted.window, rec));
            }
        }

        adopted.acknowledge(&mut to_flush_records);
        if adopted.refill.is_some() {
            adopted.sent(to_flush_records.clone(), &shared.reap_notify);
        }
        peers.insert(peer_addr, PeerEntry::Adopted(adopted));
        cleanup.2 = false;
    }

    for pkt in ready_pkts {
        let _ = shared.ready_tx.send((pkt, peer_addr));
    }
    let _ = shared.link.send(&outbound(&to_flush_records)).await;
    if saw_early_close {
        shared.initiate_close_for(peer_addr);
    }
}

struct CleanupGuard(Arc<ServerShared>, SocketAddr, bool);

impl Drop for CleanupGuard {
    fn drop(&mut self) {
        if self.2 {
            self.0.peers.lock().unwrap().remove(&self.1);
        }
    }
}

/// Relays an unauthenticated/stranger/slow/replayed connection verbatim from byte 0 to `target`,
/// enforcing self-loop prevention (`Req 2`), 60s idle timeout, and 300s maximum lifetime (`Req 1`).
async fn relay_to_target(mut client: TcpStream, shared: &ServerShared) {
    let Ok(mut upstream) = connect_target_checked(
        shared.prober.target(),
        shared.local_addr,
        &shared.bind,
        RELAY_CONNECT_TIMEOUT,
    )
    .await
    else {
        return;
    };

    let (mut cr, mut cw) = client.split();
    let (mut ur, mut uw) = upstream.split();

    let pump_c2u = pump_with_idle(&mut cr, &mut uw, RELAY_IDLE_TIMEOUT);
    let pump_u2c = pump_with_idle(&mut ur, &mut cw, RELAY_IDLE_TIMEOUT);
    let _ = tokio::time::timeout(RELAY_MAX_LIFETIME, async {
        let _ = tokio::join!(pump_c2u, pump_u2c);
    })
    .await;
}

async fn pump_with_idle<R, W>(reader: &mut R, writer: &mut W, idle: Duration) -> io::Result<()>
where
    R: tokio::io::AsyncRead + Unpin,
    W: tokio::io::AsyncWrite + Unpin,
{
    let mut buf = [0u8; 8192];
    loop {
        let n = tokio::time::timeout(idle, reader.read(&mut buf))
            .await
            .map_err(|_| io::Error::from(io::ErrorKind::TimedOut))??;
        if n == 0 {
            let _ = tokio::time::timeout(idle, writer.shutdown()).await;
            return Ok(());
        }
        tokio::time::timeout(idle, writer.write_all(&buf[..n]))
            .await
            .map_err(|_| io::Error::from(io::ErrorKind::TimedOut))??;
    }
}

fn tiocoutq(fd: RawFd) -> io::Result<libc::c_int> {
    let mut unsent: libc::c_int = 0;
    let rc = unsafe { libc::ioctl(fd, libc::TIOCOUTQ, &mut unsent) };
    if rc < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(unsent)
    }
}

fn is_established(fd: RawFd) -> bool {
    const ESTABLISHED: u8 = 1;
    let mut info: libc::tcp_info = unsafe { std::mem::zeroed() };
    let mut len = size_of::<libc::tcp_info>() as libc::socklen_t;
    // SAFETY: `info` has room for `len` bytes.
    let rc = unsafe {
        libc::getsockopt(
            fd,
            libc::IPPROTO_TCP,
            libc::TCP_INFO,
            (&raw mut info).cast(),
            &mut len,
        )
    };
    rc == 0 && info.tcpi_state == ESTABLISHED
}

fn poll_hup_or_err(fd: RawFd) -> bool {
    let mut pfd = libc::pollfd {
        fd,
        events: libc::POLLERR | libc::POLLHUP | libc::POLLRDHUP,
        revents: 0,
    };
    let rc = unsafe { libc::poll(&mut pfd, 1, 0) };
    rc > 0 && (pfd.revents & (libc::POLLERR | libc::POLLHUP | libc::POLLNVAL)) != 0
}

fn attach_drop_all_filter(fd: RawFd) -> io::Result<()> {
    let mut insn = libc::sock_filter {
        code: (libc::BPF_RET | libc::BPF_K) as u16,
        jt: 0,
        jf: 0,
        k: 0,
    };
    let prog = libc::sock_fprog {
        len: 1,
        filter: &mut insn,
    };
    let rc = unsafe {
        libc::setsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_ATTACH_FILTER,
            (&prog as *const libc::sock_fprog).cast(),
            std::mem::size_of::<libc::sock_fprog>() as libc::socklen_t,
        )
    };
    if rc < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

fn drain_kernel_recv_before_repair(fd: RawFd) -> io::Result<Vec<u8>> {
    let mut out = Vec::new();
    let mut scratch = [0u8; 4096];
    loop {
        let n = unsafe {
            libc::recv(
                fd,
                scratch.as_mut_ptr().cast(),
                scratch.len(),
                libc::MSG_DONTWAIT,
            )
        };
        if n > 0 {
            if out.len().saturating_add(n as usize) > MAX_PRE_TAKEOVER_DRAIN_BYTES {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "pre-takeover kernel recv queue exceeded 16 MiB cap",
                ));
            }
            out.extend_from_slice(&scratch[..n as usize]);
        } else if n == 0 {
            break;
        } else {
            let err = io::Error::last_os_error();
            if matches!(
                err.kind(),
                io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
            ) {
                break;
            }
            return Err(err);
        }
    }
    Ok(out)
}

fn enable_tcp_repair(fd: RawFd) -> io::Result<()> {
    let on: libc::c_int = 1;
    let rc = unsafe {
        libc::setsockopt(
            fd,
            libc::SOL_TCP,
            libc::TCP_REPAIR,
            (&on as *const libc::c_int).cast(),
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        )
    };
    if rc < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

fn read_repair_queue_seq(fd: RawFd, queue: libc::c_int) -> io::Result<u32> {
    let rc = unsafe {
        libc::setsockopt(
            fd,
            libc::SOL_TCP,
            libc::TCP_REPAIR_QUEUE,
            (&queue as *const libc::c_int).cast(),
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        )
    };
    if rc < 0 {
        return Err(io::Error::last_os_error());
    }
    let mut seq: u32 = 0;
    let mut len = std::mem::size_of::<u32>() as libc::socklen_t;
    let rc2 = unsafe {
        libc::getsockopt(
            fd,
            libc::SOL_TCP,
            TCP_QUEUE_SEQ,
            (&mut seq as *mut u32).cast(),
            &mut len,
        )
    };
    if rc2 < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(seq)
    }
}

fn outbound(segments: &[(Header, u16, Vec<u8>)]) -> Vec<Outbound<'_>> {
    let segments = segments.iter();
    segments
        .map(|(h, window, payload)| Outbound::stream(*h, *window, payload))
        .collect()
}

#[inline]
const fn seq_lt(a: u32, b: u32) -> bool {
    (a.wrapping_sub(b) as i32) < 0
}

#[inline]
const fn seq_gt(a: u32, b: u32) -> bool {
    (a.wrapping_sub(b) as i32) > 0
}

#[inline]
const fn seq_in_window(seq: u32, base: u32, window: u32) -> bool {
    seq.wrapping_sub(base) <= window
}
