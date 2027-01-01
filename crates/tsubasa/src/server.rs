// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

//! Inbound server for `calibox-tsubasa` (`transport: udp | faketcp | auto`).
//!
//! Supports UDP, Linux FakeTCP (`ServerListener` with zero host firewall rules), and
//! dual-wire `auto`, wire auto-detection across plain / AES-CTR obfuscation / QUIC
//! mimicry (`MimicAcceptor` + `ShortHeader`) / TLS 1.3 segment mimicry (`SegAcceptor` +
//! `RecordShaper`), active-probe UDP relay and stranger TCP forwarding (`VisitorRelay`),
//! two-step in-session ML-KEM-768 upgrade, multi-port listeners (`ports` + `FIELD_PORTS`),
//! Linux `SO_REUSEPORT` multi-worker loops (`workers`) with UDP GRO, `PathMemory` Careful
//! Resume caching, `PROBEREQ` calibration replies, carry-relay ingress, and periodic
//! scorecard logging.

use std::collections::{HashMap, VecDeque};
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::time::{Duration, Instant};

use anyhow::{Context, Result};
use calibox_transport::{Flow, Handler, Origin, Target};
use parking_lot::{Mutex, RwLock};
use rand::RngCore;
use rand::rngs::OsRng;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};
use tokio::sync::Semaphore;
use tokio::task::JoinHandle;
use tokio::time::timeout;
use tokio_util::sync::CancellationToken;

use crate::crypto::{
    CAP_312, CAP_ALL_STRIPES, CAP_ANY_CUT, CAP_BRIEF, CAP_CARRY, CAP_DATAGRAM, CAP_PQ, CAP_RESUME,
    CAP_STREAM, CAP_TWO_KEYS, DATA_OVERHEAD, HANDSHAKE_MIN_LEN, MAX_PATHS, Psk, ReplayCache,
    Session, is_handshake_init, peek_session_id,
};
use crate::faketcp::{DoubtHandler, GiveFn, ServerListener, canonical_addr, canonical_ip};
use crate::link::{
    DEFAULT_MAX_UDP_PAYLOAD, Link, LinkEvent, OpenOutcome, PqServerExchange, STREAM_HDR,
    WireShaper, make_rate_reserve, parse_host_port,
};
use crate::mimic::{
    DEFAULT_DATAGRAM_SIZE, MimicAcceptor, MimicError, MimicOutcome, PROBE_MAX_FLOWS, ProbeRelay,
    RECORD_OVERHEAD, RecordShaper, SegAcceptor, SegFrom, SegVerdict, Shape, ShortHeader,
    clienthello::asked_name, peek_initial_sni,
};
use crate::mtu;
use crate::obfs::{Mode as ObfsMode, OVERHEAD as OBFS_OVERHEAD, Obfuscator};
use crate::pathmemory::PathMemory;
use crate::ports::{BatchSocket, bind_udp_reuseport, parse_port_range};
use crate::sizing::{self, Window, WindowSpec};
use crate::stream::{Config as StreamConfig, PeerReads, ReserveFn, StreamConn, TsubasaStream};
use crate::tickets::{self, Tickets};
use crate::{Inbound, LookMode, Transport};

const UDP_SOCKET_BUFFER: usize = 7 * 1024 * 1024;
const DEFAULT_IDLE_TIMEOUT: Duration = Duration::from_secs(120);
const MIN_SESSION_IDLE: Duration = Duration::from_secs(180);
const DIAL_TIMEOUT: Duration = Duration::from_secs(10);
const PRUNE_INTERVAL: Duration = Duration::from_secs(15);
const REPORT_TICK: Duration = Duration::from_millis(20);
const PATH_MEMORY_SAVE_INTERVAL: Duration = Duration::from_secs(5);
const LOOK_TICKET_MIN: usize = 250;
const LOOK_TICKET_SPAN: usize = 251;
const MAX_VISITS: usize = 512;
const MAX_LEARNED_SITES: usize = 16;
const DOUBT_SETTLE_TIMEOUT: Duration = Duration::from_secs(10);
const VISITOR_KEEPALIVE_TIME: Duration = Duration::from_secs(30);
const UDP_PREFIX: &str = "udp:";

const RESET_DIAL_FAILED: u8 = 1;
const RESET_TARGET: u8 = 3;

struct UserKey {
    obfs_plain: Arc<Obfuscator>,
    obfs_tls: Arc<Obfuscator>,
    short_hdr: Arc<ShortHeader>,
    record_shaper: Arc<RecordShaper>,
}

impl UserKey {
    fn new(psk: &Psk) -> Self {
        Self {
            obfs_plain: Arc::new(Obfuscator::with_mode(psk, ObfsMode::Plain)),
            obfs_tls: Arc::new(Obfuscator::with_mode(psk, ObfsMode::Tls)),
            short_hdr: Arc::new(ShortHeader::new(psk, false)),
            record_shaper: Arc::new(RecordShaper::new(psk)),
        }
    }

    fn obfs_for_wire(&self, wire: &[u8], under_tcp: bool) -> &Arc<Obfuscator> {
        if has_tls_app_prefix(wire) || under_tcp {
            &self.obfs_tls
        } else {
            &self.obfs_plain
        }
    }
}

fn has_tls_app_prefix(wire: &[u8]) -> bool {
    if wire.len() < 5 || wire[0] != 0x17 || wire[1] != 0x03 || wire[2] != 0x03 {
        return false;
    }
    let body_len = usize::from(u16::from_be_bytes([wire[3], wire[4]]));
    5 + body_len == wire.len()
}

fn is_joined_shaper(shaper: &WireShaper) -> bool {
    match shaper {
        WireShaper::TlsRecord(_) => true,
        WireShaper::Obfs(obfs) => obfs.mode() == ObfsMode::Tls,
        WireShaper::None | WireShaper::QuicShort(_) => false,
    }
}

pub fn is_public_internet_ip(ip: IpAddr) -> bool {
    match canonical_ip(ip) {
        IpAddr::V4(v4) => {
            let oct = v4.octets();
            let is_cgnat = oct[0] == 100 && (oct[1] & 0xc0) == 64;
            let is_benchmark = oct[0] == 198 && (oct[1] & 0xfe) == 18;
            let is_ietf_special = oct[0] == 192 && oct[1] == 0 && oct[2] == 0;
            let is_reserved = oct[0] >= 240 || oct[0] == 0;
            !v4.is_unspecified()
                && !v4.is_private()
                && !v4.is_loopback()
                && !v4.is_link_local()
                && !v4.is_multicast()
                && !v4.is_broadcast()
                && !v4.is_documentation()
                && !is_cgnat
                && !is_benchmark
                && !is_ietf_special
                && !is_reserved
        }
        IpAddr::V6(v6) => {
            let seg = v6.segments();
            let is_global_unicast = (seg[0] & 0xe000) == 0x2000;
            let is_doc_3849 = seg[0] == 0x2001 && seg[1] == 0x0db8;
            let is_ietf_special = seg[0] == 0x2001 && (seg[1] & 0xfe00) == 0;
            let is_6to4 = seg[0] == 0x2002;
            let is_doc_9637 = seg[0] == 0x3fff && (seg[1] & 0xf000) == 0;
            let is_discard = seg[0] == 0x0100 && seg[1] == 0 && seg[2] == 0 && seg[3] == 0;
            is_global_unicast
                && !is_doc_3849
                && !is_ietf_special
                && !is_6to4
                && !is_doc_9637
                && !is_discard
        }
    }
}

/// How long what went by a session was not answered for it to be taken as lost once the
/// client goes on by another.
const SILENT_LEAST: Duration = Duration::from_millis(500);
const SILENT_MOST: Duration = Duration::from_millis(3500);

const RESOLVED_SITE_TTL: Duration = Duration::from_secs(300);

#[derive(Clone, Copy)]
struct CachedSite {
    addr: SocketAddr,
    expires_at: Instant,
}

fn select_public_target_addr(
    addrs: impl IntoIterator<Item = SocketAddr>,
    port: u16,
) -> Option<SocketAddr> {
    let mut best: Option<SocketAddr> = None;
    for addr in addrs {
        let ip = canonical_ip(addr.ip());
        if !is_public_internet_ip(ip) {
            continue;
        }
        let cand = SocketAddr::new(ip, port);
        match best {
            None => best = Some(cand),
            Some(prev) if cand.is_ipv4() && !prev.is_ipv4() => best = Some(cand),
            _ => {}
        }
    }
    best
}

async fn resolve_configured_look_site(site: &str) -> Option<SocketAddr> {
    let (host, port) = match crate::link::parse_host_port(site) {
        Ok(hp) => hp,
        Err(e) => {
            tracing::warn!(site, error = %e, "tsubasa: invalid look-site");
            return None;
        }
    };
    if let Ok(ip) = host.parse::<IpAddr>() {
        return Some(SocketAddr::new(canonical_ip(ip), port));
    }
    match tokio::net::lookup_host((host.as_str(), port)).await {
        Ok(addrs) => {
            let chosen = select_public_target_addr(addrs, port);
            if chosen.is_none() {
                tracing::warn!(
                    site,
                    "tsubasa: rejected look-site domain resolving to non-public IP; configure an explicit IP literal for local targets"
                );
            }
            chosen
        }
        Err(e) => {
            tracing::warn!(site, error = %e, "tsubasa: failed to resolve look-site");
            None
        }
    }
}

struct VisitorRelay {
    explicit_site: Option<SocketAddr>,
    learned_sites: RwLock<VecDeque<String>>,
    resolved_cache: RwLock<HashMap<String, CachedSite>>,
    probe_relays: RwLock<HashMap<SocketAddr, Arc<ProbeRelay>>>,
    /// Places for the flows of strangers, to all sites together.
    probe_slots: Arc<Semaphore>,
    cache_ttl: Duration,
    visits: Arc<Semaphore>,
    idle_timeout: Duration,
    shutdown: CancellationToken,
}

struct DoneGuard(Option<Box<dyn FnOnce() + Send>>);
impl Drop for DoneGuard {
    fn drop(&mut self) {
        if let Some(f) = self.0.take() {
            f();
        }
    }
}

struct GiveOnDrop(Option<GiveFn>);
impl GiveOnDrop {
    fn take_stream(&mut self) -> Option<(TcpStream, DoneGuard)> {
        let give = self.0.take()?;
        let (stream, done) = give()?;
        Some((stream, DoneGuard(Some(done))))
    }
}
impl Drop for GiveOnDrop {
    fn drop(&mut self) {
        if let Some(give) = self.0.take()
            && let Some((stream, done)) = give()
        {
            drop(stream);
            done();
        }
    }
}

fn enable_visitor_keepalive(stream: &TcpStream) {
    let ka = socket2::TcpKeepalive::new().with_time(VISITOR_KEEPALIVE_TIME);
    let _ = socket2::SockRef::from(stream).set_tcp_keepalive(&ka);
}

struct ActivityIo<'a, S> {
    inner: &'a mut S,
    base: tokio::time::Instant,
    last_active_ns: &'a std::sync::atomic::AtomicU64,
}

impl<S> ActivityIo<'_, S> {
    fn touch(&self) {
        let ns = tokio::time::Instant::now()
            .saturating_duration_since(self.base)
            .as_nanos()
            .min(u64::MAX as u128) as u64;
        self.last_active_ns.store(ns, Ordering::Release);
    }
}

impl<S: tokio::io::AsyncRead + Unpin> tokio::io::AsyncRead for ActivityIo<'_, S> {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        let before = buf.filled().len();
        let poll = std::pin::Pin::new(&mut *self.inner).poll_read(cx, buf);
        if matches!(&poll, std::task::Poll::Ready(Ok(()))) && buf.filled().len() > before {
            self.touch();
        }
        poll
    }
}

impl<S: tokio::io::AsyncWrite + Unpin> tokio::io::AsyncWrite for ActivityIo<'_, S> {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<io::Result<usize>> {
        let poll = std::pin::Pin::new(&mut *self.inner).poll_write(cx, buf);
        if let std::task::Poll::Ready(Ok(n)) = &poll
            && *n > 0
        {
            self.touch();
        }
        poll
    }

    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        std::pin::Pin::new(&mut *self.inner).poll_flush(cx)
    }

    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        std::pin::Pin::new(&mut *self.inner).poll_shutdown(cx)
    }
}

async fn copy_bidirectional_with_idle<A, B>(
    a: &mut A,
    b: &mut B,
    idle_timeout: Duration,
) -> io::Result<(u64, u64)>
where
    A: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
    B: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    let base = tokio::time::Instant::now();
    let last_active_ns = std::sync::atomic::AtomicU64::new(0);
    let mut ta = ActivityIo {
        inner: a,
        base,
        last_active_ns: &last_active_ns,
    };
    let mut tb = ActivityIo {
        inner: b,
        base,
        last_active_ns: &last_active_ns,
    };
    let watchdog = async {
        loop {
            let last_ns = last_active_ns.load(Ordering::Acquire);
            let deadline = base + Duration::from_nanos(last_ns) + idle_timeout;
            if tokio::time::Instant::now() >= deadline {
                break;
            }
            tokio::time::sleep_until(deadline).await;
        }
    };
    tokio::select! {
        res = tokio::io::copy_bidirectional(&mut ta, &mut tb) => res,
        () = watchdog => Err(io::Error::new(io::ErrorKind::TimedOut, "visitor relay idle timeout")),
    }
}

impl VisitorRelay {
    fn new(explicit_site: Option<SocketAddr>, idle_timeout: Duration) -> Self {
        Self::new_with_ttl(explicit_site, idle_timeout, RESOLVED_SITE_TTL)
    }

    fn new_with_ttl(
        explicit_site: Option<SocketAddr>,
        idle_timeout: Duration,
        cache_ttl: Duration,
    ) -> Self {
        let mut probe_relays = HashMap::new();
        let probe_slots = Arc::new(Semaphore::new(PROBE_MAX_FLOWS));
        if let Some(addr) = explicit_site {
            let relay = ProbeRelay::with_slots(addr, Arc::clone(&probe_slots));
            probe_relays.insert(addr, Arc::new(relay));
        }
        Self {
            explicit_site,
            learned_sites: RwLock::new(VecDeque::new()),
            resolved_cache: RwLock::new(HashMap::new()),
            probe_relays: RwLock::new(probe_relays),
            probe_slots,
            cache_ttl,
            visits: Arc::new(Semaphore::new(MAX_VISITS)),
            idle_timeout,
            shutdown: CancellationToken::new(),
        }
    }

    fn shutdown(&self) {
        self.shutdown.cancel();
        let relays: Vec<Arc<ProbeRelay>> = self
            .probe_relays
            .write()
            .drain()
            .map(|(_, pr)| pr)
            .collect();
        for pr in relays {
            pr.shutdown();
        }
    }

    fn active_probe_relay_for(&self, peer: SocketAddr) -> Option<Arc<ProbeRelay>> {
        self.probe_relays
            .read()
            .values()
            .find(|pr| pr.has_flow(peer))
            .cloned()
    }

    fn get_or_insert_probe_relay(&self, addr: SocketAddr) -> Arc<ProbeRelay> {
        if let Some(existing) = self.probe_relays.read().get(&addr) {
            return Arc::clone(existing);
        }
        let mut map = self.probe_relays.write();
        if let Some(existing) = map.get(&addr) {
            return Arc::clone(existing);
        }
        if map.len() > MAX_LEARNED_SITES {
            let live_addrs: Vec<SocketAddr> = self
                .resolved_cache
                .read()
                .values()
                .map(|c| c.addr)
                .chain(self.explicit_site)
                .collect();
            map.retain(|k, _| live_addrs.contains(k));
        }
        let created = Arc::new(ProbeRelay::with_slots(addr, Arc::clone(&self.probe_slots)));
        map.insert(addr, Arc::clone(&created));
        created
    }

    async fn probe_relay_for(
        &self,
        requested_name: &str,
        peer: SocketAddr,
    ) -> Option<Arc<ProbeRelay>> {
        if let Some(active) = self.active_probe_relay_for(peer) {
            return Some(active);
        }
        let addr = self.target_for(requested_name, peer.ip()).await?;
        Some(self.get_or_insert_probe_relay(addr))
    }

    /// Non-blocking UDP probe relay lookup for short-header datagrams (`wire[0] & 0x80 == 0`):
    /// - Reuses an active flow for `peer` first.
    /// - Forwards to an explicitly configured `look-site` immediately.
    /// - When `look-site` is omitted (and `look != LookMode::None`), reuses a non-expired cached
    ///   address of a learned client SNI without ever performing DNS resolution on the packet path.
    fn short_probe_relay_for(&self, peer: SocketAddr, now: Instant) -> Option<Arc<ProbeRelay>> {
        if let Some(active) = self.active_probe_relay_for(peer) {
            return Some(active);
        }
        let from_ip = canonical_ip(peer.ip());
        let addr = if let Some(explicit) = self.explicit_site {
            explicit
        } else {
            let list = self.learned_sites.read();
            list.iter().find_map(|name| self.cache_get(name, now))?
        };
        let target_ip = canonical_ip(addr.ip());
        if target_ip == from_ip && !from_ip.is_loopback() {
            return None;
        }
        Some(self.get_or_insert_probe_relay(addr))
    }

    fn cache_get(&self, name: &str, now: Instant) -> Option<SocketAddr> {
        let entry = *self.resolved_cache.read().get(name)?;
        (now < entry.expires_at).then_some(entry.addr)
    }

    fn cache_put(&self, name: String, addr: SocketAddr, now: Instant) {
        self.resolved_cache.write().insert(
            name,
            CachedSite {
                addr,
                expires_at: now + self.cache_ttl,
            },
        );
    }

    fn note_client_sni(self: &Arc<Self>, sni: &str) {
        if self.explicit_site.is_some() {
            return;
        }
        let sni = sni.trim().trim_end_matches('.').to_ascii_lowercase();
        if sni.is_empty() || sni.parse::<IpAddr>().is_ok() {
            return;
        }
        {
            let mut list = self.learned_sites.write();
            if list.iter().any(|existing| existing == &sni) {
                return;
            }
            if list.len() >= MAX_LEARNED_SITES
                && let Some(evicted) = list.pop_front()
            {
                self.resolved_cache.write().remove(&evicted);
            }
            list.push_back(sni.clone());
        }
        let this = Arc::clone(self);
        tokio::spawn(async move {
            if let Some(addr) = resolve_public_sni(&sni).await {
                this.cache_put(sni, addr, Instant::now());
            }
        });
    }

    fn has_multiple_learned(&self) -> bool {
        self.explicit_site.is_none() && self.learned_sites.read().len() > 1
    }

    async fn target_for(&self, requested_name: &str, from_ip: IpAddr) -> Option<SocketAddr> {
        let from_ip = canonical_ip(from_ip);
        let now = Instant::now();
        let addr = if let Some(explicit) = self.explicit_site {
            explicit
        } else {
            let name = {
                let list = self.learned_sites.read();
                let req = requested_name
                    .trim()
                    .trim_end_matches('.')
                    .to_ascii_lowercase();
                if !req.is_empty() && list.iter().any(|n| n == &req) {
                    req
                } else {
                    list.front()?.clone()
                }
            };
            if let Some(cached) = self.cache_get(&name, now) {
                cached
            } else {
                self.resolved_cache.write().remove(&name);
                let resolved = resolve_public_sni(&name).await?;
                self.cache_put(name, resolved, Instant::now());
                resolved
            }
        };
        let target_ip = canonical_ip(addr.ip());
        if target_ip == from_ip && !from_ip.is_loopback() {
            return None;
        }
        Some(addr)
    }

    async fn handle_doubt(
        self: Arc<Self>,
        known: CancellationToken,
        from: SocketAddr,
        give: GiveFn,
    ) {
        let stop = self.shutdown.clone();
        let _ = stop
            .run_until_cancelled(self.handle_doubt_inner(known, from, give))
            .await;
    }

    async fn handle_doubt_inner(
        self: Arc<Self>,
        known: CancellationToken,
        from: SocketAddr,
        give: GiveFn,
    ) {
        let mut giver = GiveOnDrop(Some(give));

        if known.is_cancelled() {
            let Some((mut client_tcp, _done)) = giver.take_stream() else {
                return;
            };
            enable_visitor_keepalive(&client_tcp);
            let Ok(_permit) = Arc::clone(&self.visits).try_acquire_owned() else {
                return;
            };
            let mut early_from_client = Vec::new();
            let target = if self.has_multiple_learned() {
                let (said, asked) = read_stranger_opening(&mut client_tcp).await;
                early_from_client = said;
                self.target_for(&asked, from.ip()).await
            } else {
                self.target_for("", from.ip()).await
            };
            let Some(target) = target else {
                return;
            };
            let Ok(Ok(mut site)) = timeout(DIAL_TIMEOUT, TcpStream::connect(target)).await else {
                return;
            };
            enable_visitor_keepalive(&site);
            if !early_from_client.is_empty() && site.write_all(&early_from_client).await.is_err() {
                return;
            }
            let _ =
                copy_bidirectional_with_idle(&mut client_tcp, &mut site, self.idle_timeout).await;
            return;
        }

        let Ok(_permit) = Arc::clone(&self.visits).try_acquire_owned() else {
            let _ = timeout(DOUBT_SETTLE_TIMEOUT, known.cancelled()).await;
            return;
        };
        let Some(initial_target) = self.target_for("", from.ip()).await else {
            let _ = timeout(DOUBT_SETTLE_TIMEOUT, known.cancelled()).await;
            return;
        };

        let mut early_from_site = Vec::new();
        let mut site_opt = match timeout(DIAL_TIMEOUT, TcpStream::connect(initial_target)).await {
            Ok(Ok(mut stream)) => {
                enable_visitor_keepalive(&stream);
                let mut chunk = [0u8; 2048];
                let wait_deadline = tokio::time::sleep(self.idle_timeout);
                tokio::pin!(wait_deadline);
                loop {
                    tokio::select! {
                        () = known.cancelled() => break,
                        () = &mut wait_deadline => break,
                        res = stream.read(&mut chunk) => {
                            match res {
                                Ok(0) | Err(_) => break,
                                Ok(n) => {
                                    wait_deadline.as_mut().reset(tokio::time::Instant::now() + self.idle_timeout);
                                    if early_from_site.len() + n <= 16 * 1024 {
                                        early_from_site.extend_from_slice(&chunk[..n]);
                                    } else {
                                        break;
                                    }
                                }
                            }
                        }
                    }
                }
                Some(stream)
            }
            _ => {
                let _ = timeout(DOUBT_SETTLE_TIMEOUT, known.cancelled()).await;
                None
            }
        };

        let shown = known.is_cancelled();
        let Some((mut client_tcp, _done)) = giver.take_stream() else {
            return;
        };
        enable_visitor_keepalive(&client_tcp);

        let mut early_from_client = Vec::new();
        if site_opt.is_some() && shown && self.has_multiple_learned() {
            let (said, asked) = read_stranger_opening(&mut client_tcp).await;
            early_from_client = said;
            if !asked.is_empty()
                && let Some(other_target) = self.target_for(&asked, from.ip()).await
                && other_target != initial_target
            {
                drop(site_opt.take());
                early_from_site.clear();
                site_opt = timeout(DIAL_TIMEOUT, TcpStream::connect(other_target))
                    .await
                    .ok()
                    .and_then(Result::ok);
                if let Some(ref s) = site_opt {
                    enable_visitor_keepalive(s);
                }
            }
        }

        let Some(mut site) = site_opt else {
            return;
        };
        if !early_from_client.is_empty() && site.write_all(&early_from_client).await.is_err() {
            return;
        }
        if !early_from_site.is_empty() && client_tcp.write_all(&early_from_site).await.is_err() {
            return;
        }
        let _ = copy_bidirectional_with_idle(&mut client_tcp, &mut site, self.idle_timeout).await;
    }
}

async fn resolve_public_sni(name: &str) -> Option<SocketAddr> {
    if name.is_empty() || name.parse::<IpAddr>().is_ok() {
        return None;
    }
    let addrs = tokio::net::lookup_host((name, 443)).await.ok()?;
    select_public_target_addr(addrs, 443)
}

async fn read_stranger_opening(stream: &mut TcpStream) -> (Vec<u8>, String) {
    let mut hdr = [0u8; 5];
    let deadline = tokio::time::Instant::now() + Duration::from_secs(1);
    let mut got = 0usize;
    while got < 5 {
        let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
        if rem.is_zero() {
            return (hdr[..got].to_vec(), String::new());
        }
        match timeout(rem, stream.read(&mut hdr[got..])).await {
            Ok(Ok(0)) | Ok(Err(_)) | Err(_) => return (hdr[..got].to_vec(), String::new()),
            Ok(Ok(n)) => got += n,
        }
    }
    if hdr[0] != 22 {
        return (hdr.to_vec(), String::new());
    }
    let body_len = usize::from(u16::from_be_bytes([hdr[3], hdr[4]])).min(16 * 1024);
    let mut buf = Vec::with_capacity(5 + body_len);
    buf.extend_from_slice(&hdr);
    buf.resize(5 + body_len, 0);
    let mut read_body = 0usize;
    while read_body < body_len {
        let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
        if rem.is_zero() {
            break;
        }
        match timeout(rem, stream.read(&mut buf[5 + read_body..])).await {
            Ok(Ok(0)) | Ok(Err(_)) | Err(_) => break,
            Ok(Ok(n)) => read_body += n,
        }
    }
    buf.truncate(5 + read_body);
    let sni = if buf.len() > 5 {
        asked_name(&buf[5..])
    } else {
        String::new()
    };
    (buf, sni)
}

pub async fn serve(
    listen: SocketAddr,
    name: String,
    config: Inbound,
    handler: Arc<dyn Handler>,
) -> Result<()> {
    prepare(listen, name, config, handler)?.await
}

pub fn prepare(
    listen: SocketAddr,
    name: String,
    config: Inbound,
    handler: Arc<dyn Handler>,
) -> Result<impl Future<Output = Result<()>> + Send> {
    prepare_with_interface(listen, name, config, None, handler)
}

pub fn prepare_with_interface(
    listen: SocketAddr,
    name: String,
    mut config: Inbound,
    interface: Option<&str>,
    handler: Arc<dyn Handler>,
) -> Result<impl Future<Output = Result<()>> + Send + use<>> {
    config.check()?;
    let max_rate_bps = config.max_rate_bps()?;
    let creds = config.credentials();
    let mut psks = Vec::with_capacity(creds.len());
    let mut user_keys = Vec::with_capacity(creds.len());

    for (_user_name, pw) in &creds {
        let psk = Psk::derive(pw)?;
        user_keys.push(UserKey::new(&psk));
        psks.push(psk);
    }

    let carry_cfg = match (&config.carry_listen, &config.carry_password) {
        (Some(addr_raw), Some(pw)) => {
            let carry_addr = resolve_carry_listen_addr(addr_raw)?;
            let carry_psk = Arc::new(Psk::derive(pw)?);
            let carry_obfs = (config.obfs && config.look != LookMode::Quic).then(|| {
                Arc::new(Obfuscator::with_mode(
                    &carry_psk,
                    config.obfs_prefix.to_mode_for(false),
                ))
            });
            let std_sock = calibox_transport::net::std_udp_listener_with_interface(
                carry_addr, true, interface,
            )
            .with_context(|| format!("binding tsubasa carry UDP {}", carry_addr))?;
            calibox_transport::net::tune_udp_socket(&std_sock, UDP_SOCKET_BUFFER);
            if !mtu::MARKS_ITSELF {
                mtu::set_dont_fragment(&std_sock, carry_addr.is_ipv6());
            }
            BatchSocket::enable_gro(&std_sock);
            let carry_sock = Arc::new(UdpSocket::from_std(std_sock)?);
            Some((carry_sock, carry_psk, carry_obfs))
        }
        _ => None,
    };

    let mut ports = vec![listen.port()];
    if let Some(spec) = &config.ports {
        for p in parse_port_range(spec)? {
            if !ports.contains(&p) {
                ports.push(p);
            }
        }
    }

    #[cfg(target_os = "linux")]
    let workers = config.workers.unwrap_or(1).max(1);
    #[cfg(not(target_os = "linux"))]
    let workers = 1usize;

    let mut sockets = Vec::new();
    if config.transport != Transport::Faketcp {
        sockets.reserve(ports.len() * workers);
        for &port in &ports {
            let addr = SocketAddr::new(listen.ip(), port);
            for _ in 0..workers {
                let std_sock = if workers > 1 {
                    bind_udp_reuseport(addr, interface, true)
                        .with_context(|| format!("binding tsubasa reuseport UDP port {port}"))?
                } else {
                    calibox_transport::net::std_udp_listener_with_interface(addr, true, interface)
                        .with_context(|| format!("binding tsubasa UDP port {port}"))?
                };
                calibox_transport::net::tune_udp_socket(&std_sock, UDP_SOCKET_BUFFER);
                if !mtu::MARKS_ITSELF {
                    mtu::set_dont_fragment(&std_sock, addr.is_ipv6());
                }
                BatchSocket::enable_gro(&std_sock);
                sockets.push(Arc::new(UdpSocket::from_std(std_sock)?));
            }
        }
    }

    let doubt_cell: Arc<RwLock<Option<DoubtHandler>>> = Arc::new(RwLock::new(None));
    let faketcp_listener = if config.transport != Transport::Udp {
        let cell = Arc::clone(&doubt_cell);
        let doubt_bridge: DoubtHandler = Arc::new(move |known, from, give| {
            let cb = cell.read().clone();
            if let Some(cb) = cb {
                cb(known, from, give);
            }
        });
        match ServerListener::bind(listen.ip(), &ports, interface, Some(doubt_bridge)) {
            Ok(listener) => Some(Arc::new(listener)),
            Err(err)
                if config.transport == Transport::Auto
                    && err.kind() == io::ErrorKind::AddrInUse =>
            {
                if config.look == LookMode::Tls {
                    config.look = LookMode::Quic;
                    tracing::warn!(
                        inbound = %name,
                        error = %err,
                        "tsubasa: TCP port already in use; serving transport=auto over UDP alone and changed look from 'tls' to 'quic'"
                    );
                } else {
                    tracing::warn!(
                        inbound = %name,
                        error = %err,
                        "tsubasa: TCP port already in use; serving transport=auto over UDP alone"
                    );
                }
                None
            }
            Err(err) => {
                return Err(err).with_context(|| {
                    format!(
                        "binding tsubasa FakeTCP listener on {}:{}",
                        listen.ip(),
                        listen.port()
                    )
                });
            }
        }
    } else {
        None
    };

    Ok(run(
        sockets,
        faketcp_listener,
        doubt_cell,
        ports,
        name,
        config,
        Arc::new(psks),
        Arc::new(user_keys),
        carry_cfg,
        max_rate_bps,
        handler,
    ))
}

fn resolve_carry_listen_addr(raw: &str) -> Result<SocketAddr> {
    if let Ok(sa) = raw.parse::<SocketAddr>() {
        return Ok(sa);
    }
    let (host, port) = parse_host_port(raw)?;
    let ip: IpAddr = host
        .parse()
        .with_context(|| format!("carry-listen must be an IP:port address, got {raw:?}"))?;
    Ok(SocketAddr::new(ip, port))
}

struct CarrySession {
    link: Arc<Link>,
    peer: RwLock<SocketAddr>,
    pq_exchange: Mutex<Option<PqServerExchange>>,
    last_seen: RwLock<Instant>,
    seq: AtomicU32,
}

impl CarrySession {
    fn next_seq(&self) -> u32 {
        self.seq.fetch_add(1, Ordering::Relaxed).wrapping_add(1)
    }
}

#[derive(Clone)]
enum ReplyTarget {
    Direct {
        socket: Arc<UdpSocket>,
        peer: SocketAddr,
    },
    FakeTcp {
        listener: Arc<ServerListener>,
        peer: SocketAddr,
        joined: bool,
    },
    Carry {
        socket: Arc<UdpSocket>,
        session: Arc<CarrySession>,
    },
}

impl ReplyTarget {
    fn is_faketcp(&self) -> bool {
        matches!(self, Self::FakeTcp { .. })
    }

    fn with_joined(&self, joined: bool) -> Self {
        match self {
            Self::FakeTcp { listener, peer, .. } => Self::FakeTcp {
                listener: Arc::clone(listener),
                peer: *peer,
                joined,
            },
            other => other.clone(),
        }
    }

    fn confirm_mine(&self) {
        if let Self::FakeTcp { listener, peer, .. } = self {
            listener.mine(*peer);
        }
    }

    fn mark_strange(&self) {
        if let Self::FakeTcp { listener, peer, .. } = self {
            listener.strange(*peer);
        }
    }

    fn send(&self, data: &[u8]) {
        match self {
            Self::Direct { socket, peer } => {
                let _ = socket.try_send_to(data, *peer);
            }
            Self::FakeTcp { listener, peer, .. } => {
                let _ = listener.send_to(data, *peer);
            }
            Self::Carry { socket, session } => {
                if !session.link.is_ready() {
                    return;
                }
                let now = Instant::now();
                let dest = *session.peer.read();
                if session.link.session().has_cap(CAP_CARRY)
                    && let Ok(wire) = session.link.seal_stream(0, data, false, now)
                {
                    let _ = socket.try_send_to(&wire, dest);
                    return;
                }
                let seq = session.next_seq();
                let mut carried = Vec::with_capacity(2 + data.len());
                carried.extend_from_slice(&0u16.to_be_bytes());
                carried.extend_from_slice(data);
                if let Ok(wire) = session.link.seal_data(0, seq, &carried, now) {
                    let _ = socket.try_send_to(&wire, dest);
                }
            }
        }
    }

    fn send_batch(&self, pkts: &[Vec<u8>]) {
        if pkts.is_empty() {
            return;
        }
        match self {
            Self::Direct { socket, peer } => {
                let refs: Vec<&[u8]> = pkts.iter().map(Vec::as_slice).collect();
                let s = Arc::clone(socket);
                let p = *peer;
                if s.try_send_to(refs[0], p).is_ok() {
                    if refs.len() > 1 {
                        let tail: Vec<Vec<u8>> = pkts[1..].to_vec();
                        tokio::spawn(async move {
                            let tre: Vec<&[u8]> = tail.iter().map(Vec::as_slice).collect();
                            let _ = BatchSocket::send_batch_async(&s, &tre, Some(p), true).await;
                        });
                    }
                } else {
                    let owned = pkts.to_vec();
                    tokio::spawn(async move {
                        let ore: Vec<&[u8]> = owned.iter().map(Vec::as_slice).collect();
                        let _ = BatchSocket::send_batch_async(&s, &ore, Some(p), true).await;
                    });
                }
            }
            Self::FakeTcp {
                listener,
                peer,
                joined,
            } => {
                let refs: Vec<&[u8]> = pkts.iter().map(Vec::as_slice).collect();
                let _ = listener.send_batch_to(&refs, *peer, *joined);
            }
            Self::Carry { .. } => {
                for p in pkts {
                    self.send(p);
                }
            }
        }
    }

    fn peer_addr(&self) -> SocketAddr {
        match self {
            Self::Direct { peer, .. } | Self::FakeTcp { peer, .. } => *peer,
            Self::Carry { session, .. } => *session.peer.read(),
        }
    }
}

struct ServerSession {
    user_idx: usize,
    link: Arc<Link>,
    default_reply: RwLock<ReplyTarget>,
    path_replies: Vec<RwLock<Option<ReplyTarget>>>,
    tcp_paths: AtomicU32,
    client_alone: AtomicBool,
    pq_exchange: Mutex<Option<PqServerExchange>>,
    last_seen: RwLock<Instant>,
}

impl ServerSession {
    fn reply_for_path(&self, path: u8) -> ReplyTarget {
        let idx = (path as usize).min(MAX_PATHS - 1);
        self.path_replies[idx]
            .read()
            .clone()
            .unwrap_or_else(|| self.default_reply.read().clone())
    }

    fn under_tcp(&self, path: u8) {
        let bit = 1u32 << (path.min(31));
        let prev = self.tcp_paths.fetch_or(bit, Ordering::AcqRel);
        if (prev & bit) != 0 {
            return;
        }
        if prev == 0 {
            self.link
                .set_apart(Some(path), self.client_alone.load(Ordering::Acquire));
        } else {
            self.link.set_apart(None, false);
        }
    }

    fn faketcp_peers(&self) -> Vec<(Arc<ServerListener>, SocketAddr)> {
        let mut out = Vec::new();
        let mut push = |rt: &ReplyTarget| {
            if let ReplyTarget::FakeTcp { listener, peer, .. } = rt
                && !out.iter().any(|(_, p)| *p == *peer)
            {
                out.push((Arc::clone(listener), *peer));
            }
        };
        push(&self.default_reply.read());
        for slot in &self.path_replies {
            if let Some(ref rt) = *slot.read() {
                push(rt);
            }
        }
        out
    }

    fn uses_faketcp_peer(&self, target_peer: SocketAddr) -> bool {
        if matches!(&*self.default_reply.read(), ReplyTarget::FakeTcp { peer, .. } if *peer == target_peer)
        {
            return true;
        }
        self.path_replies.iter().any(|slot| {
            matches!(
                slot.read().as_ref(),
                Some(ReplyTarget::FakeTcp { peer, .. }) if *peer == target_peer
            )
        })
    }
}

struct ServerStreamConn {
    conn: Arc<StreamConn>,
    cur: Arc<RwLock<Arc<ServerSession>>>,
    user_idx: usize,
    source_ip: IpAddr,
    resume_level: Option<usize>,
}

type StreamMap = Arc<RwLock<HashMap<(usize, u32), Arc<ServerStreamConn>>>>;

struct ServerState {
    name: String,
    config: Inbound,
    psks: Arc<Vec<Psk>>,
    user_keys: Arc<Vec<UserKey>>,
    mimic_acceptor: Arc<MimicAcceptor>,
    seg_acceptor: Option<Arc<SegAcceptor>>,
    visitor_relay: Arc<VisitorRelay>,
    replay_cache: ReplayCache,
    sessions: RwLock<HashMap<u32, Arc<ServerSession>>>,
    stream_conns: StreamMap,
    path_memory: Arc<PathMemory>,
    handler: Arc<dyn Handler>,
    shared_reserve: Option<ReserveFn>,
    idle_timeout: Duration,
    session_idle: Duration,
    plain_server_caps: u64,
    /// With `ext.send-earlydata`.
    tickets: Option<Arc<Tickets>>,
    declared_ports: Vec<u16>,
    base_sizing: sizing::Params,
}

impl ServerState {
    /// The session `sid`. `packet`, without its shape, may be the first of one that a ticket
    /// promised.
    fn session(
        self: &Arc<Self>,
        sid: u32,
        packet: &[u8],
        shaper: impl FnOnce() -> WireShaper,
        reply: &ReplyTarget,
        now: Instant,
    ) -> Option<Arc<ServerSession>> {
        let known = || self.sessions.read().get(&sid).cloned();
        known().or_else(|| {
            self.tickets
                .as_ref()?
                .redeem(sid, packet, |user_idx, session| {
                    reply.confirm_mine();
                    register_session(user_idx, session, shaper(), reply.clone(), "", now, self)
                })
                // Another packet of it may have been faster.
                .or_else(known)
        })
    }
}

struct ServerGuard {
    stream_conns: StreamMap,
    doubt_cell: Arc<RwLock<Option<DoubtHandler>>>,
    state: Option<Arc<ServerState>>,
    tasks: Vec<JoinHandle<()>>,
}

impl Drop for ServerGuard {
    fn drop(&mut self) {
        *self.doubt_cell.write() = None;
        for task in self.tasks.drain(..) {
            task.abort();
        }
        let conns: Vec<Arc<StreamConn>> = self
            .stream_conns
            .read()
            .values()
            .map(|st| Arc::clone(&st.conn))
            .collect();
        for conn in conns {
            conn.close();
        }
        if let Some(state) = self.state.take() {
            state.visitor_relay.shutdown();
            state.sessions.write().clear();
            state.stream_conns.write().clear();
        }
    }
}

type CarryCfg = (Arc<UdpSocket>, Arc<Psk>, Option<Arc<Obfuscator>>);

#[allow(clippy::too_many_arguments)]
async fn run(
    sockets: Vec<Arc<UdpSocket>>,
    faketcp_listener: Option<Arc<ServerListener>>,
    doubt_cell: Arc<RwLock<Option<DoubtHandler>>>,
    ports: Vec<u16>,
    name: String,
    config: Inbound,
    psks: Arc<Vec<Psk>>,
    user_keys: Arc<Vec<UserKey>>,
    carry_cfg: Option<CarryCfg>,
    max_rate_bps: Option<f64>,
    handler: Arc<dyn Handler>,
) -> Result<()> {
    let stream_conns: StreamMap = Arc::new(RwLock::new(HashMap::new()));
    let mut guard = ServerGuard {
        stream_conns: Arc::clone(&stream_conns),
        doubt_cell: Arc::clone(&doubt_cell),
        state: None,
        tasks: Vec::new(),
    };

    let idle_timeout = config
        .idle_timeout
        .map(Duration::from_secs)
        .unwrap_or(DEFAULT_IDLE_TIMEOUT);
    let session_idle = idle_timeout.max(MIN_SESSION_IDLE);

    let mut base_caps = CAP_STREAM | CAP_ALL_STRIPES | CAP_TWO_KEYS | CAP_ANY_CUT | CAP_BRIEF;
    if config.allow_udp {
        base_caps |= CAP_DATAGRAM;
    }
    if config.ext.send_earlydata {
        base_caps |= CAP_RESUME;
    }
    let mut plain_server_caps = base_caps;
    if config.pq || config.look != LookMode::None {
        plain_server_caps |= CAP_PQ;
    }
    let hybrid_server_caps = base_caps | CAP_PQ;

    let shaper_ov = match config.look {
        LookMode::Quic => 1,
        LookMode::Tls => RECORD_OVERHEAD,
        LookMode::None if config.obfs => OBFS_OVERHEAD,
        LookMode::None => 0,
    };
    let shared_reserve: Option<ReserveFn> =
        max_rate_bps.map(|bps| make_rate_reserve(bps, DATA_OVERHEAD + shaper_ov + STREAM_HDR));

    let mtu = config
        .mtu
        .unwrap_or(DEFAULT_MAX_UDP_PAYLOAD)
        .min(sizing::MAX_UDP_PAYLOAD);
    let win = match config.window.as_deref() {
        Some(raw) => match sizing::parse_window(raw)? {
            WindowSpec::Fixed(w) => w,
            WindowSpec::Auto | WindowSpec::None => Window::default(),
        },
        None => Window::default(),
    };
    let base_sizing = sizing::Params {
        overhead: DATA_OVERHEAD + shaper_ov,
        data_hdr: STREAM_HDR,
        frag_hdr: STREAM_HDR,
        max_wire: mtu,
        win,
        policy: config.policy,
    };

    let mimic_acceptor = Arc::new(MimicAcceptor::new(
        (*psks).clone(),
        hybrid_server_caps,
        Shape::default(),
    ));
    let seg_acceptor = faketcp_listener
        .is_some()
        .then(|| Arc::new(SegAcceptor::new((*psks).clone(), hybrid_server_caps)));

    let resolved_look_site = match config.look_site.as_deref() {
        Some(site) => resolve_configured_look_site(site).await,
        None => None,
    };

    let visitor_relay = Arc::new(VisitorRelay::new(resolved_look_site, idle_timeout));

    if faketcp_listener.is_some() {
        let vr = Arc::clone(&visitor_relay);
        *doubt_cell.write() = Some(Arc::new(move |known, from, give| {
            let vr = Arc::clone(&vr);
            tokio::spawn(async move {
                vr.handle_doubt(known, from, give).await;
            });
        }));
    }

    let state = Arc::new(ServerState {
        name,
        config: config.clone(),
        psks,
        user_keys,
        mimic_acceptor,
        seg_acceptor,
        visitor_relay,
        replay_cache: ReplayCache::new(),
        sessions: RwLock::new(HashMap::new()),
        stream_conns,
        path_memory: Arc::new(PathMemory::new()),
        handler,
        shared_reserve,
        idle_timeout,
        session_idle,
        plain_server_caps,
        tickets: config
            .ext
            .send_earlydata
            .then(|| Arc::new(Tickets::default())),
        declared_ports: ports,
        base_sizing,
    });
    guard.state = Some(Arc::clone(&state));

    for sock in sockets {
        let st = Arc::clone(&state);
        guard.tasks.push(tokio::spawn(async move {
            recv_loop(sock, st).await;
        }));
    }

    if let Some(listener) = faketcp_listener {
        let st = Arc::clone(&state);
        guard.tasks.push(tokio::spawn(async move {
            faketcp_recv_loop(listener, st).await;
        }));
    }

    if let Some((carry_sock, carry_psk, carry_obfs)) = carry_cfg {
        let st = Arc::clone(&state);
        guard.tasks.push(tokio::spawn(async move {
            carry_recv_loop(carry_sock, carry_psk, carry_obfs, st).await;
        }));
    }

    let mut prune_tick = tokio::time::interval(PRUNE_INTERVAL);
    prune_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let mut report_tick = tokio::time::interval(REPORT_TICK);
    report_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let mut save_tick = tokio::time::interval(PATH_MEMORY_SAVE_INTERVAL);
    save_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let mut score_tick = config.report_interval.filter(|&s| s > 0).map(|s| {
        let mut t = tokio::time::interval(Duration::from_secs(s));
        t.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        t
    });

    loop {
        tokio::select! {
            _ = prune_tick.tick() => {
                let now = Instant::now();
                state.stream_conns.write().retain(|_, st| !st.conn.is_closed());
                let mut expired = Vec::new();
                let remaining: Vec<Arc<ServerSession>> = {
                    let mut sessions = state.sessions.write();
                    sessions.retain(|_, ss| {
                        let alive =
                            now.saturating_duration_since(*ss.last_seen.read()) < state.session_idle;
                        if !alive {
                            expired.push(Arc::clone(ss));
                        }
                        alive
                    });
                    sessions.values().cloned().collect()
                };
                for ss in expired {
                    for (listener, peer) in ss.faketcp_peers() {
                        if !remaining.iter().any(|other| other.uses_faketcp_peer(peer)) {
                            listener.close_peer(peer);
                        }
                    }
                }
            }
            _ = report_tick.tick() => {
                let now = Instant::now();
                let list: Vec<Arc<ServerSession>> = state.sessions.read().values().cloned().collect();
                for ss in list {
                    if ss.link.is_ready()
                        && ss.link.report_owed()
                        && let Ok(reps) = ss.link.seal_owed_reports(now)
                    {
                        for (path, rep) in reps {
                            ss.reply_for_path(path).send(&rep);
                        }
                    }
                }
            }
            _ = save_tick.tick() => {
                let now = Instant::now();
                let conns: Vec<Arc<ServerStreamConn>> =
                    state.stream_conns.read().values().cloned().collect();
                for st in conns {
                    let stats = st.conn.stats();
                    if stats.resume == "retreated"
                        && let Some(lvl) = st.resume_level
                    {
                        state.path_memory.forget(st.user_idx, st.source_ip, lvl);
                    } else {
                        state.path_memory.remember(st.user_idx, st.source_ip, &stats, now);
                    }
                }
            }
            _ = async {
                if let Some(t) = score_tick.as_mut() {
                    t.tick().await;
                } else {
                    std::future::pending::<()>().await;
                }
            } => {
                let sessions = state.sessions.read().len();
                let conns: Vec<Arc<ServerStreamConn>> =
                    state.stream_conns.read().values().cloned().collect();
                let open_streams: usize = conns.iter().map(|st| st.conn.stats().open_streams).sum();
                let repaired: u64 = conns.iter().map(|st| st.conn.stats().repaired).sum();
                tracing::info!(
                    inbound = %state.name,
                    sessions,
                    conns = conns.len(),
                    open_streams,
                    repaired,
                    "tsubasa server scorecard"
                );
            }
        }
    }
}

async fn recv_loop(socket: Arc<UdpSocket>, state: Arc<ServerState>) {
    let mut buf = vec![0u8; 65536];
    loop {
        let Ok((n, peer, seg)) = BatchSocket::recv_gro_from_async(&socket, &mut buf).await else {
            continue;
        };
        let step = if seg > 0 && seg < n { seg } else { n };
        let now = Instant::now();
        for wire in buf[..n].chunks(step) {
            let reply = ReplyTarget::Direct {
                socket: Arc::clone(&socket),
                peer: canonical_addr(peer),
            };
            dispatch_udp_datagram(wire, reply, Some(&socket), now, &state);
        }
    }
}

async fn faketcp_recv_loop(listener: Arc<ServerListener>, state: Arc<ServerState>) {
    let mut buf = vec![0u8; 65536];
    loop {
        let Ok((n, peer, at, most)) = listener.recv_from(&mut buf).await else {
            continue;
        };
        let now = Instant::now();
        let peer = canonical_addr(peer);
        dispatch_faketcp_segment(&buf[..n], peer, at, most, &listener, now, &state);
    }
}

async fn carry_recv_loop(
    socket: Arc<UdpSocket>,
    carry_psk: Arc<Psk>,
    carry_obfs: Option<Arc<Obfuscator>>,
    state: Arc<ServerState>,
) {
    let replay_cache = ReplayCache::new();
    let sessions: Arc<RwLock<HashMap<u32, Arc<CarrySession>>>> =
        Arc::new(RwLock::new(HashMap::new()));
    let mut carry_caps = CAP_CARRY
        | CAP_STREAM
        | CAP_DATAGRAM
        | CAP_ALL_STRIPES
        | CAP_TWO_KEYS
        | CAP_ANY_CUT
        | CAP_BRIEF;
    if state.config.pq || state.config.look == LookMode::Quic {
        carry_caps |= CAP_PQ;
    }
    let carry_mimic = MimicAcceptor::new(
        vec![(*carry_psk).clone()],
        carry_caps | CAP_PQ,
        Shape::default(),
    );
    let carry_short = Arc::new(ShortHeader::new(&carry_psk, false));

    let mut buf = vec![0u8; 65536];
    let mut prune_tick = tokio::time::interval(PRUNE_INTERVAL);
    prune_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

    loop {
        tokio::select! {
            _ = prune_tick.tick() => {
                let now = Instant::now();
                sessions.write().retain(|_, cs| {
                    now.saturating_duration_since(*cs.last_seen.read()) < state.session_idle
                });
            }
            res = BatchSocket::recv_gro_from_async(&socket, &mut buf) => {
                let Ok((n, peer, seg)) = res else {
                    continue;
                };
                let peer = canonical_addr(peer);
                let step = if seg > 0 && seg < n { seg } else { n };
                let now = Instant::now();
                for wire in buf[..n].chunks(step) {
                    if ShortHeader::is_short_header(wire)
                        && let Some(sid) = carry_short.peek_sid(wire)
                        && let Some(cs) = sessions.read().get(&sid).cloned()
                        && let Some(mut inner) = carry_short.unwrap(wire)
                        && let Ok(outcome) = cs.link.open_unwrapped(&mut inner, 9, now)
                    {
                        *cs.last_seen.write() = now;
                        if outcome.newest {
                            *cs.peer.write() = peer;
                        }
                        match outcome.event {
                            LinkEvent::Stream { data, .. } => {
                                let inner_reply = ReplyTarget::Carry {
                                    socket: Arc::clone(&socket),
                                    session: Arc::clone(&cs),
                                };
                                dispatch_udp_datagram(data, inner_reply, None, now, &state);
                            }
                            LinkEvent::Data { data, .. } if data.len() >= 2 => {
                                let inner_reply = ReplyTarget::Carry {
                                    socket: Arc::clone(&socket),
                                    session: Arc::clone(&cs),
                                };
                                dispatch_udp_datagram(&data[2..], inner_reply, None, now, &state);
                            }
                            _ => {}
                        }
                        if outcome.report_due
                            && cs.link.is_ready()
                            && let Ok(Some(rep)) = cs.link.seal_report_on(outcome.path, now)
                        {
                            let dest = *cs.peer.read();
                            let _ = socket.try_send_to(&rep, dest);
                        }
                        continue;
                    }

                    if !wire.is_empty()
                        && (wire[0] & 0x80) != 0
                        && let Ok(Some(m_out)) = carry_mimic.on_datagram(peer, wire)
                    {
                        match m_out {
                            MimicOutcome::Session(out) => {
                                let out = *out;
                                let rt = ReplyTarget::Direct {
                                    socket: Arc::clone(&socket),
                                    peer,
                                };
                                rt.send_batch(&out.reply_datagrams);
                                let sid = out.session.id();
                                let sess = Arc::new(out.session);
                                let link = Arc::new(Link::new_with_shaper(
                                    sess,
                                    WireShaper::QuicShort(Arc::new(out.short_header)),
                                    state.base_sizing.max_wire,
                                    state.base_sizing,
                                ));
                                sessions.write().insert(
                                    sid,
                                    Arc::new(CarrySession {
                                        link,
                                        peer: RwLock::new(peer),
                                        pq_exchange: Mutex::new(None),
                                        last_seen: RwLock::new(now),
                                        seq: AtomicU32::new(0),
                                    }),
                                );
                            }
                            MimicOutcome::PathJoin { reply_datagrams, .. }
                            | MimicOutcome::Resend(reply_datagrams) => {
                                let rt = ReplyTarget::Direct {
                                    socket: Arc::clone(&socket),
                                    peer,
                                };
                                rt.send_batch(&reply_datagrams);
                            }
                        }
                        continue;
                    }

                    let inner_owned;
                    let inner = if let Some(obfs) = &carry_obfs {
                        let Some(u) = obfs.unwrap(wire) else {
                            continue;
                        };
                        inner_owned = u;
                        inner_owned.as_slice()
                    } else {
                        wire
                    };

                    if is_handshake_init(inner) {
                        match replay_cache.accept_init_multi_with_refusal(
                            std::slice::from_ref(&*carry_psk),
                            inner,
                            carry_caps,
                        ) {
                            Ok((_, resp, sess)) => {
                                let out = match &carry_obfs {
                                    Some(obfs) => obfs.wrap(&resp),
                                    None => resp,
                                };
                                let _ = socket.try_send_to(&out, peer);
                                let sid = sess.id();
                                let sess = Arc::new(sess);
                                let pq_exchange = (sess.has_cap(CAP_PQ) && !sess.is_upgraded())
                                    .then(PqServerExchange::new);
                                let shaper = match &carry_obfs {
                                    Some(obfs) => WireShaper::Obfs(Arc::clone(obfs)),
                                    None => WireShaper::None,
                                };
                                let link = Arc::new(Link::new_with_shaper(
                                    sess,
                                    shaper,
                                    state.base_sizing.max_wire,
                                    state.base_sizing,
                                ));
                                sessions.write().insert(
                                    sid,
                                    Arc::new(CarrySession {
                                        link,
                                        peer: RwLock::new(peer),
                                        pq_exchange: Mutex::new(pq_exchange),
                                        last_seen: RwLock::new(now),
                                        seq: AtomicU32::new(0),
                                    }),
                                );
                            }
                            Err((_, Some(refusal))) => {
                                let out = match &carry_obfs {
                                    Some(obfs) => obfs.wrap(&refusal),
                                    None => refusal,
                                };
                                let _ = socket.try_send_to(&out, peer);
                            }
                            Err(_) => {}
                        }
                        continue;
                    }

                    let Some(sid) = peek_session_id(inner) else {
                        continue;
                    };
                    let Some(cs) = sessions.read().get(&sid).cloned() else {
                        continue;
                    };
                    let recv_ov = if carry_obfs.is_some() { OBFS_OVERHEAD } else { 0 };
                    let mut own = inner.to_vec();
                    let Ok(outcome) = cs.link.open_unwrapped(&mut own, recv_ov, now)
                    else {
                        continue;
                    };
                    *cs.last_seen.write() = now;
                    if outcome.newest {
                        *cs.peer.write() = peer;
                    }
                    match outcome.event {
                        LinkEvent::Kem(kf) => {
                            let replies = cs
                                .pq_exchange
                                .lock()
                                .as_mut()
                                .and_then(|r| r.on_frame(&cs.link, &kf, Instant::now()).ok())
                                .unwrap_or_default();
                            let dest = *cs.peer.read();
                            for w in replies {
                                let _ = socket.try_send_to(&w, dest);
                            }
                        }
                        LinkEvent::Stream { data, .. } => {
                            let inner_reply = ReplyTarget::Carry {
                                socket: Arc::clone(&socket),
                                session: Arc::clone(&cs),
                            };
                            dispatch_udp_datagram(data, inner_reply, None, now, &state);
                        }
                        LinkEvent::Data { data, .. } if data.len() >= 2 => {
                            let inner_reply = ReplyTarget::Carry {
                                socket: Arc::clone(&socket),
                                session: Arc::clone(&cs),
                            };
                            dispatch_udp_datagram(&data[2..], inner_reply, None, now, &state);
                        }
                        _ => {}
                    }
                    if outcome.report_due
                        && cs.link.is_ready()
                        && let Ok(Some(rep)) = cs.link.seal_report_on(outcome.path, now)
                    {
                        let dest = *cs.peer.read();
                        let _ = socket.try_send_to(&rep, dest);
                    }
                }
            }
        }
    }
}

fn session_allows_joined_faketcp(shaper: &WireShaper, sess: &Session) -> bool {
    is_joined_shaper(shaper) && sess.peer_announced(CAP_312)
}

/// Auto-detects existing session packets or plain/obfs handshakes across all configured users.
/// Returns `true` if `wire` matched an active session or completed/refused a plain/obfs handshake.
fn try_dispatch_session_or_init(
    wire: &[u8],
    under_tcp: bool,
    base_reply: &ReplyTarget,
    now: Instant,
    state: &Arc<ServerState>,
) -> bool {
    // 1. Existing session packets: check QUIC ShortHeader (UDP), TLS RecordShaper (FakeTCP/TLS),
    //    Obfuscator (Plain or TLS prefix), and Bare (Plain).
    if !under_tcp && ShortHeader::is_short_header(wire) {
        let mut matched_known_cid = false;
        for (user_idx, uk) in state.user_keys.iter().enumerate() {
            let Some(sid) = uk.short_hdr.peek_sid(wire) else {
                continue;
            };
            if sid == 0 {
                continue;
            }
            // `ShortHeader::peek_sid` verified the 8-byte `conn_id = AES_psk(sid || path)[..8]`
            // (collision probability 2^-63 per user). Even if the session has just expired,
            // never leak late packets carrying our own derived CID to an external `look-site`.
            matched_known_cid = true;
            let Some(mut inner) = uk.short_hdr.unwrap(wire) else {
                continue;
            };
            let shaper = || WireShaper::QuicShort(Arc::clone(&uk.short_hdr));
            let Some(ss) = state.session(sid, &inner, shaper, base_reply, now) else {
                continue;
            };
            if ss.user_idx != user_idx {
                continue;
            }
            if let Ok(outcome) = ss.link.open_unwrapped(&mut inner, 9, now) {
                let shaper = WireShaper::QuicShort(Arc::clone(&uk.short_hdr));
                handle_outcome(&ss, base_reply.clone(), shaper, now, outcome, state);
                return true;
            }
        }
        if matched_known_cid {
            return true;
        }
    }

    if has_tls_app_prefix(wire) {
        for (user_idx, uk) in state.user_keys.iter().enumerate() {
            let Some(sid) = uk.record_shaper.peek_sid(wire) else {
                continue;
            };
            if sid == 0 {
                continue;
            }
            let Some(ss) = state.sessions.read().get(&sid).cloned() else {
                continue;
            };
            if ss.user_idx != user_idx {
                continue;
            }
            let Some(mut inner) = uk.record_shaper.unwrap(wire) else {
                continue;
            };
            if let Ok(outcome) = ss.link.open_unwrapped(&mut inner, RECORD_OVERHEAD, now) {
                let shaper = WireShaper::TlsRecord(Arc::clone(&uk.record_shaper));
                let joined = session_allows_joined_faketcp(&shaper, ss.link.session());
                handle_outcome(
                    &ss,
                    base_reply.with_joined(joined),
                    shaper,
                    now,
                    outcome,
                    state,
                );
                return true;
            }
        }
    }

    if wire.len() >= OBFS_OVERHEAD + DATA_OVERHEAD {
        for (user_idx, uk) in state.user_keys.iter().enumerate() {
            let Some(sid) = uk.obfs_plain.peek_sid(wire) else {
                continue;
            };
            if sid == 0 {
                continue;
            }
            let Some(mut inner) = uk.obfs_plain.unwrap(wire) else {
                continue;
            };
            let shaper = || WireShaper::Obfs(Arc::clone(uk.obfs_for_wire(wire, under_tcp)));
            let Some(ss) = state.session(sid, &inner, shaper, base_reply, now) else {
                continue;
            };
            if ss.user_idx != user_idx {
                continue;
            }
            if let Ok(outcome) = ss.link.open_unwrapped(&mut inner, OBFS_OVERHEAD, now) {
                let obfs = Arc::clone(uk.obfs_for_wire(wire, under_tcp));
                let shaper = WireShaper::Obfs(obfs);
                let joined = session_allows_joined_faketcp(&shaper, ss.link.session());
                handle_outcome(
                    &ss,
                    base_reply.with_joined(joined),
                    shaper,
                    now,
                    outcome,
                    state,
                );
                return true;
            }
        }
    }

    let mut own;
    if let Some(sid) = peek_session_id(wire)
        && sid != 0
        && let Some(ss) = state.session(sid, wire, || WireShaper::None, base_reply, now)
        && let Ok(outcome) = {
            own = wire.to_vec();
            ss.link.open_unwrapped(&mut own, 0, now)
        }
    {
        handle_outcome(
            &ss,
            base_reply.with_joined(false),
            WireShaper::None,
            now,
            outcome,
            state,
        );
        return true;
    }

    // 2. Plain or Obfuscated Handshake-Init (`sid == 0`).
    if is_handshake_init(wire) {
        match state.replay_cache.accept_init_multi_with_refusal(
            &state.psks,
            wire,
            state.plain_server_caps,
        ) {
            Ok((user_idx, resp, sess)) => {
                let reply = base_reply.with_joined(false);
                reply.confirm_mine();
                reply.send(&resp);
                register_session(user_idx, sess, WireShaper::None, reply, "", now, state);
                return true;
            }
            Err((_, Some(refusal))) => {
                let reply = base_reply.with_joined(false);
                reply.send(&refusal);
                return true;
            }
            Err(_) => {}
        }
    }

    if wire.len() >= OBFS_OVERHEAD + HANDSHAKE_MIN_LEN {
        for (user_idx, uk) in state.user_keys.iter().enumerate() {
            if uk.obfs_plain.peek_sid(wire) != Some(0) {
                continue;
            }
            let Some(inner) = uk.obfs_plain.unwrap(wire) else {
                continue;
            };
            if !is_handshake_init(&inner) {
                continue;
            }
            match state.replay_cache.accept_init_multi_with_refusal(
                std::slice::from_ref(&state.psks[user_idx]),
                &inner,
                state.plain_server_caps,
            ) {
                Ok((_, resp, sess)) => {
                    let obfs = Arc::clone(uk.obfs_for_wire(wire, under_tcp));
                    let wrapped = obfs.wrap(&resp);
                    let shaper = WireShaper::Obfs(obfs);
                    let reply = base_reply.with_joined(false);
                    reply.confirm_mine();
                    reply.send(&wrapped);
                    register_session(user_idx, sess, shaper, reply, "", now, state);
                    return true;
                }
                Err((_, Some(refusal))) => {
                    let obfs = Arc::clone(uk.obfs_for_wire(wire, under_tcp));
                    let wrapped = obfs.wrap(&refusal);
                    base_reply.send(&wrapped);
                    return true;
                }
                Err(_) => {}
            }
        }
    }

    false
}

fn dispatch_udp_datagram(
    wire: &[u8],
    reply: ReplyTarget,
    direct_sock: Option<&Arc<UdpSocket>>,
    now: Instant,
    state: &Arc<ServerState>,
) {
    if try_dispatch_session_or_init(wire, false, &reply, now, state) {
        return;
    }

    if wire.is_empty() {
        return;
    }

    if (wire[0] & 0x80) == 0 {
        if let Some(sock) = direct_sock
            && (state.config.look != LookMode::None || state.visitor_relay.explicit_site.is_some())
            && let Some(pr) = state
                .visitor_relay
                .short_probe_relay_for(reply.peer_addr(), now)
        {
            pr.dispatch(reply.peer_addr(), wire, sock);
        }
        return;
    }

    let peer = reply.peer_addr();
    match state.mimic_acceptor.on_datagram(peer, wire) {
        Ok(Some(MimicOutcome::Session(outcome))) => {
            let outcome = *outcome;
            reply.send_batch(&outcome.reply_datagrams);
            let sh = Arc::new(outcome.short_header);
            register_session(
                outcome.user_idx,
                outcome.session,
                WireShaper::QuicShort(sh),
                reply,
                &outcome.sni,
                now,
                state,
            );
        }
        Ok(Some(MimicOutcome::PathJoin {
            reply_datagrams, ..
        }))
        | Ok(Some(MimicOutcome::Resend(reply_datagrams))) => {
            reply.send_batch(&reply_datagrams);
        }
        Ok(None) => {}
        Err(MimicError::NotOurs(held)) => {
            if let Some(sock) = direct_sock
                && (state.config.look != LookMode::None
                    || state.visitor_relay.explicit_site.is_some())
            {
                if held.len() == 1
                    && let Some(existing) = state.visitor_relay.active_probe_relay_for(peer)
                {
                    existing.dispatch(peer, &held[0], sock);
                    return;
                }
                let vr = Arc::clone(&state.visitor_relay);
                let sock = Arc::clone(sock);
                let hint = peek_initial_sni(&held);
                tokio::spawn(async move {
                    if let Some(pr) = vr.probe_relay_for(&hint, peer).await {
                        for pkt in held {
                            pr.forward(peer, &pkt, Arc::clone(&sock)).await;
                        }
                    }
                });
            }
        }
        Err(_) => {}
    }
}

fn dispatch_faketcp_segment(
    wire: &[u8],
    peer: SocketAddr,
    at: isize,
    most: usize,
    listener: &Arc<ServerListener>,
    now: Instant,
    state: &Arc<ServerState>,
) {
    let base_reply = ReplyTarget::FakeTcp {
        listener: Arc::clone(listener),
        peer,
        joined: false,
    };

    if try_dispatch_session_or_init(wire, true, &base_reply, now, state) {
        return;
    }

    let Some(seg_acceptor) = &state.seg_acceptor else {
        base_reply.mark_strange();
        return;
    };

    let offered = seg_acceptor.offer(
        SegFrom {
            addr: peer,
            at,
            most,
        },
        wire,
    );
    match offered.verdict {
        SegVerdict::Wait => {}
        SegVerdict::NotOurs => {
            listener.strange(peer);
        }
        SegVerdict::False => {
            if let Some(alert) = offered.out.first() {
                listener.end_alert(peer, alert);
            }
        }
        SegVerdict::Repeat => {
            if !offered.out.is_empty() {
                let _ = listener.again(&offered.out, peer);
            }
        }
        SegVerdict::Answered => {
            let _ = listener.say(&offered.out, peer);
            if offered.path.is_some() {
                return;
            }
            if let (Some(sess), Some(rs)) = (offered.session, offered.shaper) {
                register_session(
                    offered.user_idx,
                    sess,
                    WireShaper::TlsRecord(Arc::new(rs)),
                    base_reply,
                    &offered.name,
                    now,
                    state,
                );
            }
        }
    }
}

fn register_session(
    user_idx: usize,
    sess: crate::crypto::Session,
    shaper: WireShaper,
    reply: ReplyTarget,
    sni: &str,
    now: Instant,
    state: &Arc<ServerState>,
) -> Arc<ServerSession> {
    if !sni.is_empty() {
        state.visitor_relay.note_client_sni(sni);
    }

    let reply = reply.with_joined(session_allows_joined_faketcp(&shaper, &sess));
    let sid = sess.id();
    let sess = Arc::new(sess);
    let pq_exchange = (sess.has_cap(CAP_PQ) && !sess.is_upgraded()).then(PqServerExchange::new);
    let is_quic = matches!(&shaper, WireShaper::QuicShort(_));
    let peer = reply.peer_addr();

    let mut session_sizing = state.base_sizing;
    session_sizing.max_wire = match &reply {
        ReplyTarget::FakeTcp { listener, peer, .. } => {
            if let Some(seg) = listener.peer_segment(*peer) {
                session_sizing.max_wire.min(seg)
            } else {
                mtu::max_payload_for_mtu(
                    session_sizing.max_wire,
                    mtu::mtu_to(*peer),
                    mtu::is_over_ipv6(*peer),
                    true,
                )
            }
        }
        ReplyTarget::Direct { .. } => mtu::max_payload_for_mtu(
            session_sizing.max_wire,
            mtu::mtu_to(peer),
            mtu::is_over_ipv6(peer),
            false,
        ),
        ReplyTarget::Carry { .. } => session_sizing.max_wire,
    };

    let link = Arc::new(Link::new_with_shaper(
        sess,
        shaper,
        session_sizing.max_wire,
        session_sizing,
    ));
    if is_quic {
        let ticket_pad = LOOK_TICKET_MIN + ((OsRng.next_u32() as usize) % LOOK_TICKET_SPAN);
        link.set_pad_words(ticket_pad);
    }
    if state.config.look == LookMode::Quic {
        link.grows_from(DEFAULT_DATAGRAM_SIZE);
    }
    if state.declared_ports.len() > 1 {
        link.declare_ports(&state.declared_ports);
    }

    let mut path_replies = Vec::with_capacity(MAX_PATHS);
    for idx in 0..MAX_PATHS {
        path_replies.push(RwLock::new((idx == 0).then(|| reply.clone())));
    }
    let tcp_paths = if reply.is_faketcp() { 1u32 } else { 0u32 };
    if reply.is_faketcp() {
        link.set_apart(Some(0), false);
    }

    let session = Arc::new(ServerSession {
        user_idx,
        link,
        default_reply: RwLock::new(reply),
        path_replies,
        tcp_paths: AtomicU32::new(tcp_paths),
        client_alone: AtomicBool::new(false),
        pq_exchange: Mutex::new(pq_exchange),
        last_seen: RwLock::new(now),
    });
    state.sessions.write().insert(sid, Arc::clone(&session));
    session
}

fn handle_outcome(
    ss: &Arc<ServerSession>,
    reply: ReplyTarget,
    path_shaper: WireShaper,
    now: Instant,
    outcome: OpenOutcome<'_>,
    state: &Arc<ServerState>,
) {
    *ss.last_seen.write() = now;
    if reply.is_faketcp() {
        reply.confirm_mine();
        ss.under_tcp(outcome.path);
    }

    if let Some((_count, alone)) = outcome.declared_carry {
        ss.client_alone.store(alone, Ordering::Release);
        ss.link.set_alone(alone);
    }

    if outcome.newest {
        let idx = (outcome.path as usize).min(MAX_PATHS - 1);
        ss.link.set_path_shaper(outcome.path, path_shaper);
        let before = ss.path_replies[idx].write().replace(reply.clone());
        if before.map(|r| r.peer_addr()) != Some(reply.peer_addr()) {
            ss.link.flow_begins(outcome.path);
        }
        *ss.default_reply.write() = reply;
    }

    if let Some((win, largest)) = outcome.declared_sizes {
        let mut params = ss.link.sizing();
        if largest > 0 {
            params.max_wire = params.max_wire.min(largest as usize);
        }
        if win.is_active() {
            params.win = win;
        }
        ss.link.set_sizing(params);
    }

    match outcome.event {
        LinkEvent::Kem(kf) => {
            let replies = ss
                .pq_exchange
                .lock()
                .as_mut()
                .and_then(|r| r.on_frame(&ss.link, &kf, Instant::now()).ok())
                .unwrap_or_default();
            if !replies.is_empty() {
                ss.reply_for_path(outcome.path).send_batch(&replies);
            }
        }
        LinkEvent::ProbeReq { round, specs } => {
            let mut burst = Vec::new();
            for spec in specs {
                for _ in 0..spec.count {
                    if let Ok(probe) = ss.link.seal_probe_on(
                        outcome.path,
                        round,
                        spec.size as usize,
                        Instant::now(),
                    ) {
                        burst.push(probe);
                    }
                }
            }
            if !burst.is_empty() {
                ss.reply_for_path(outcome.path).send_batch(&burst);
            }
        }
        LinkEvent::Stream { token, data } => {
            let key = (ss.user_idx, token);
            let existing = state.stream_conns.read().get(&key).cloned();
            let st = match existing {
                Some(st) if !st.conn.is_closed() => {
                    let before = {
                        let mut cur = st.cur.write();
                        (!Arc::ptr_eq(&*cur, ss))
                            .then(|| std::mem::replace(&mut *cur, Arc::clone(ss)))
                    };
                    if let Some(before) = before {
                        // Where the client went on by another session as this one fell
                        // silent, what went by it does not arrive.
                        let path = before.link.active_path();
                        let patience = (before.link.path_estimator(path).view().srtt * 3)
                            .clamp(SILENT_LEAST, SILENT_MOST);
                        if before.link.path_silent(path, now, patience) {
                            st.conn.astray();
                        }
                        let wake_conn = Arc::downgrade(&st.conn);
                        ss.link.on_report(Arc::new(move || {
                            if let Some(c) = wake_conn.upgrade() {
                                c.wake();
                            }
                        }));
                    }
                    st
                }
                _ => create_server_stream_conn(Arc::clone(ss), token, state),
            };
            st.conn.receive(data);
        }
        LinkEvent::Keepalive
        | LinkEvent::None
        | LinkEvent::Data { .. }
        | LinkEvent::Probe { .. } => {}
    }

    if outcome.report_due
        && ss.link.is_ready()
        && let Ok(Some(rep)) = ss.link.seal_report_on(outcome.path, now)
    {
        ss.reply_for_path(outcome.path).send(&rep);
    }
}

fn create_server_stream_conn(
    initial_ss: Arc<ServerSession>,
    token: u32,
    state: &Arc<ServerState>,
) -> Arc<ServerStreamConn> {
    let user_idx = initial_ss.user_idx;
    let key = (user_idx, token);
    let source_ip = initial_ss.default_reply.read().peer_addr().ip();
    let cur = Arc::new(RwLock::new(Arc::clone(&initial_ss)));

    let mut map = state.stream_conns.write();
    if let Some(existing) = map.get(&key)
        && !existing.conn.is_closed()
    {
        *existing.cur.write() = initial_ss;
        return Arc::clone(existing);
    }

    let recalled = state
        .path_memory
        .recall(user_idx, source_ip, Instant::now());
    let (resume, resume_level) = match recalled {
        Some((r, lvl)) => (Some(r), Some(lvl)),
        None => (None, None),
    };

    let send_cur = Arc::clone(&cur);
    let send_fn = Arc::new(move |pkt: &[u8], filler: bool| -> Result<()> {
        let ss = Arc::clone(&send_cur.read());
        let path = ss.link.active_path();
        let wire = ss
            .link
            .seal_stream_on(path, token, pkt, filler, Instant::now())?;
        ss.reply_for_path(path).send(&wire);
        Ok(())
    });

    let path_cur = Arc::clone(&cur);
    let rep_cur = Arc::clone(&cur);
    let mp_cur = Arc::clone(&cur);
    let reads_cur = Arc::clone(&cur);
    let overhead = initial_ss.link.stream_overhead();

    let conn = StreamConn::new(StreamConfig {
        client: false,
        send: send_fn,
        overhead,
        path: Arc::new(move || path_cur.read().link.steady()),
        reporting: Some(Arc::new(move |again| {
            let ss = Arc::clone(&rep_cur.read());
            ss.link.report_now(again);
        })),
        max_packet: Arc::new(move || mp_cur.read().link.max_stream_payload()),
        peer_reads: Arc::new(move || PeerReads::of(reads_cur.read().link.session())),
        stream_window: state.config.stream_window.unwrap_or(0),
        conn_window: state.config.conn_window.unwrap_or(0),
        send_buffer: state.config.send_buffer.unwrap_or(0),
        max_ack_delay: Duration::ZERO,
        max_streams: state.config.max_streams.unwrap_or(0),
        reserve: state.shared_reserve.clone(),
        tail_repair: state.config.tail_repair,
        idle_timeout: state.idle_timeout,
        keepalive: Duration::ZERO,
        resume,
    });

    let wake_conn = Arc::downgrade(&conn);
    initial_ss.link.on_report(Arc::new(move || {
        if let Some(c) = wake_conn.upgrade() {
            c.wake();
        }
    }));

    let st = Arc::new(ServerStreamConn {
        conn: Arc::clone(&conn),
        cur: Arc::clone(&cur),
        user_idx,
        source_ip,
        resume_level,
    });
    map.insert(key, Arc::clone(&st));
    drop(map);

    let allow_udp = state.config.allow_udp;
    let inbound_name = state.name.clone();
    let handler = Arc::clone(&state.handler);
    let idle_timeout = state.idle_timeout;
    let stream_conns = Arc::clone(&state.stream_conns);
    let tickets = state.tickets.clone();

    tokio::spawn(async move {
        while let Ok(mut stream) = conn.accept().await {
            if stream.addr() == tickets::ADDRESS
                && let Some(tickets) = &tickets
            {
                let ticket = tickets.issue(user_idx, cur.read().link.session());
                tokio::spawn(async move {
                    let _ = stream.write_all(&ticket).await;
                    let _ = stream.shutdown().await;
                });
                continue;
            }
            let source = cur.read().default_reply.read().peer_addr();
            let addr = stream.addr().to_owned();
            let (addr, is_udp) = match addr.strip_prefix(UDP_PREFIX) {
                Some(addr) => (addr, true),
                None => (addr.as_str(), false),
            };
            let Some((host, port)) = parse_host_port(addr).ok().filter(|_| allow_udp || !is_udp)
            else {
                stream.reset(RESET_DIAL_FAILED);
                continue;
            };
            let origin = Origin::new(inbound_name.clone(), source).user(user_idx);
            let flow = Flow::new(Target::new(host, port), origin);
            let handler = Arc::clone(&handler);
            if is_udp {
                tokio::spawn(serve_udp(stream, flow, handler, idle_timeout));
            } else {
                tokio::spawn(serve_tcp(stream, flow, handler));
            }
        }
        conn.close();
        let mut map = stream_conns.write();
        if let Some(cur_entry) = map.get(&key)
            && Arc::ptr_eq(&cur_entry.conn, &conn)
        {
            map.remove(&key);
        }
    });

    st
}

async fn serve_tcp(mut stream: TsubasaStream, flow: Flow, handler: Arc<dyn Handler>) {
    let Ok(Ok((mut upstream, close))) = timeout(DIAL_TIMEOUT, handler.open_tcp(flow)).await else {
        stream.reset(RESET_DIAL_FAILED);
        return;
    };
    let result = close
        .run_until_cancelled(tokio::io::copy_bidirectional_with_sizes(
            &mut stream,
            &mut upstream,
            65536,
            65536,
        ))
        .await;
    if let Some(Err(_)) = result {
        stream.reset(RESET_TARGET);
    }
}

async fn serve_udp(
    stream: TsubasaStream,
    flow: Flow,
    handler: Arc<dyn Handler>,
    idle_timeout: Duration,
) {
    let Ok(Ok(Some(mut assoc))) = timeout(DIAL_TIMEOUT, handler.associate(flow)).await else {
        stream.reset(RESET_DIAL_FAILED);
        return;
    };
    let deadline = tokio::time::sleep(idle_timeout);
    tokio::pin!(deadline);
    loop {
        tokio::select! {
            _ = &mut deadline => break,
            pkt = stream.read_datagram() => {
                let Ok(pkt) = pkt else { break };
                deadline.as_mut().reset(tokio::time::Instant::now() + idle_timeout);
                if assoc.send(pkt).await.is_err() {
                    break;
                }
            }
            reply = assoc.recv() => {
                let Ok(reply) = reply else { break };
                deadline.as_mut().reset(tokio::time::Instant::now() + idle_timeout);
                if let Err(err) = stream.send_datagram(&reply)
                    && err.kind() != std::io::ErrorKind::InvalidInput
                {
                    break;
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicUsize;
    use tokio::net::TcpListener;

    async fn connected_tcp_pair() -> (TcpStream, TcpStream, SocketAddr) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let client_fut = TcpStream::connect(addr);
        let accept_fut = listener.accept();
        let (cli, srv) = tokio::join!(client_fut, accept_fut);
        let cli = cli.unwrap();
        let (srv, peer_addr) = srv.unwrap();
        (cli, srv, peer_addr)
    }

    #[tokio::test]
    async fn handle_doubt_does_not_dial_look_site_when_give_returns_none() {
        let site_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let site_addr = site_listener.local_addr().unwrap();
        let relay = Arc::new(VisitorRelay::new(Some(site_addr), Duration::from_secs(5)));

        let tok = CancellationToken::new();
        tok.cancel();
        let give_called = Arc::new(AtomicBool::new(false));
        let gc = Arc::clone(&give_called);
        let give: GiveFn = Box::new(move || {
            gc.store(true, Ordering::Release);
            None
        });

        relay
            .handle_doubt(tok, "127.0.0.1:45000".parse().unwrap(), give)
            .await;
        assert!(give_called.load(Ordering::Acquire));
        assert!(
            timeout(Duration::from_millis(30), site_listener.accept())
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn handle_doubt_closes_client_socket_on_all_early_exit_paths() {
        // 1. Omitted look-site with zero learned client SNI (`target_for` == None).
        let relay_no_target = Arc::new(VisitorRelay::new(None, Duration::from_secs(5)));
        let (mut probe_cli, accepted_srv, peer_addr) = connected_tcp_pair().await;
        let done_called = Arc::new(AtomicBool::new(false));
        let dc = Arc::clone(&done_called);
        let tok = CancellationToken::new();
        tok.cancel();
        let give: GiveFn = Box::new(move || {
            Some((
                accepted_srv,
                Box::new(move || dc.store(true, Ordering::Release)),
            ))
        });
        relay_no_target.handle_doubt(tok, peer_addr, give).await;
        assert!(done_called.load(Ordering::Acquire));
        let mut buf = [0u8; 8];
        assert_eq!(
            timeout(Duration::from_secs(1), probe_cli.read(&mut buf))
                .await
                .unwrap()
                .unwrap(),
            0
        );

        // 2. Exhausted `MAX_VISITS` semaphore permits.
        let site_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let relay_full = Arc::new(VisitorRelay::new(
            Some(site_listener.local_addr().unwrap()),
            Duration::from_secs(5),
        ));
        let _permits = Arc::clone(&relay_full.visits)
            .acquire_many_owned(MAX_VISITS as u32)
            .await
            .unwrap();
        let (mut probe_cli2, accepted_srv2, peer_addr2) = connected_tcp_pair().await;
        let done_called2 = Arc::new(AtomicBool::new(false));
        let dc2 = Arc::clone(&done_called2);
        let tok2 = CancellationToken::new();
        tok2.cancel();
        let give2: GiveFn = Box::new(move || {
            Some((
                accepted_srv2,
                Box::new(move || dc2.store(true, Ordering::Release)),
            ))
        });
        relay_full.handle_doubt(tok2, peer_addr2, give2).await;
        assert!(done_called2.load(Ordering::Acquire));
        assert_eq!(
            timeout(Duration::from_secs(1), probe_cli2.read(&mut buf))
                .await
                .unwrap()
                .unwrap(),
            0
        );

        // 3. Unreachable `look-site` dial failure.
        let closed_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let closed_addr = closed_listener.local_addr().unwrap();
        drop(closed_listener);
        let relay_dead_site =
            Arc::new(VisitorRelay::new(Some(closed_addr), Duration::from_secs(5)));
        let (mut probe_cli3, accepted_srv3, peer_addr3) = connected_tcp_pair().await;
        let done_called3 = Arc::new(AtomicBool::new(false));
        let dc3 = Arc::clone(&done_called3);
        let tok3 = CancellationToken::new();
        tok3.cancel();
        let give3: GiveFn = Box::new(move || {
            Some((
                accepted_srv3,
                Box::new(move || dc3.store(true, Ordering::Release)),
            ))
        });
        relay_dead_site.handle_doubt(tok3, peer_addr3, give3).await;
        assert!(done_called3.load(Ordering::Acquire));
        assert_eq!(
            timeout(Duration::from_secs(1), probe_cli3.read(&mut buf))
                .await
                .unwrap()
                .unwrap(),
            0
        );
    }

    #[tokio::test]
    async fn visitor_relay_enforces_idle_timeout_and_releases_visit_permit() {
        let site_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let site_addr = site_listener.local_addr().unwrap();
        let idle = Duration::from_millis(60);
        let relay = Arc::new(VisitorRelay::new(Some(site_addr), idle));

        let site_hold = tokio::spawn(async move {
            let (mut sock, _) = site_listener.accept().await.unwrap();
            let mut b = [0u8; 16];
            let _ = sock.read(&mut b).await;
        });

        let (mut probe_cli, accepted_srv, peer_addr) = connected_tcp_pair().await;
        let done_count = Arc::new(AtomicUsize::new(0));
        let dc = Arc::clone(&done_count);
        let tok = CancellationToken::new();
        tok.cancel();
        let give: GiveFn = Box::new(move || {
            Some((
                accepted_srv,
                Box::new(move || {
                    dc.fetch_add(1, Ordering::AcqRel);
                }),
            ))
        });

        timeout(
            Duration::from_secs(2),
            Arc::clone(&relay).handle_doubt(tok, peer_addr, give),
        )
        .await
        .expect("idle visitor relay must terminate within idle timeout");

        assert_eq!(done_count.load(Ordering::Acquire), 1);
        assert_eq!(relay.visits.available_permits(), MAX_VISITS);
        let mut buf = [0u8; 8];
        assert_eq!(
            timeout(Duration::from_secs(1), probe_cli.read(&mut buf))
                .await
                .unwrap()
                .unwrap(),
            0
        );
        let _ = site_hold.await;
    }

    #[tokio::test]
    async fn look_site_domain_ssrf_ipv6_ranges_and_cache_ttl() {
        // 1. IPv6 public check excludes 2002::/16, 2001::/23, and 3fff::/20 while keeping real GUA.
        assert!(!is_public_internet_ip("2002:7f00:1::1".parse().unwrap()));
        assert!(!is_public_internet_ip("2002:c000:201::1".parse().unwrap()));
        assert!(!is_public_internet_ip("2001::1".parse().unwrap()));
        assert!(!is_public_internet_ip("2001:2::1".parse().unwrap()));
        assert!(!is_public_internet_ip("2001:1ff::1".parse().unwrap()));
        assert!(!is_public_internet_ip("3fff::1".parse().unwrap()));
        assert!(!is_public_internet_ip("3fff:0fff::1".parse().unwrap()));
        assert!(!is_public_internet_ip("2001:db8::1".parse().unwrap()));
        assert!(is_public_internet_ip("2001:200::1".parse().unwrap()));
        assert!(is_public_internet_ip(
            "2001:4860:4860::8888".parse().unwrap()
        ));
        assert!(is_public_internet_ip(
            "2606:4700:4700::1111".parse().unwrap()
        ));
        assert!(is_public_internet_ip("3fff:1000::1".parse().unwrap()));

        // 2. Domain `look-site` must resolve to a public IP; explicit IP literals (incl. 127.0.0.1) remain allowed.
        assert_eq!(
            select_public_target_addr(
                [
                    "127.0.0.1:8443".parse().unwrap(),
                    "10.0.0.8:8443".parse().unwrap(),
                    "[2002:7f00:1::1]:8443".parse().unwrap(),
                ],
                8443
            ),
            None
        );
        assert_eq!(
            select_public_target_addr(
                [
                    "127.0.0.1:8443".parse().unwrap(),
                    "93.184.216.34:8443".parse().unwrap(),
                ],
                8443
            ),
            Some("93.184.216.34:8443".parse().unwrap())
        );
        assert_eq!(
            resolve_configured_look_site("127.0.0.1:8443").await,
            Some("127.0.0.1:8443".parse().unwrap())
        );
        assert_eq!(
            resolve_configured_look_site("[::1]:8443").await,
            Some("[::1]:8443".parse().unwrap())
        );

        // 3. `VisitorRelay::resolved_cache` enforces TTL expiry.
        let ttl = Duration::from_secs(60);
        let relay = VisitorRelay::new_with_ttl(None, Duration::from_secs(30), ttl);
        let t0 = Instant::now();
        let pub_addr: SocketAddr = "93.184.216.34:443".parse().unwrap();
        relay.cache_put("cdn.example.org".to_owned(), pub_addr, t0);
        assert_eq!(
            relay.cache_get("cdn.example.org", t0 + Duration::from_secs(59)),
            Some(pub_addr)
        );
        assert_eq!(
            relay.cache_get("cdn.example.org", t0 + Duration::from_secs(60)),
            None
        );
    }

    #[tokio::test]
    async fn omitted_look_site_shares_learned_public_target_with_udp_probe_relay() {
        let site_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let site_addr = site_sock.local_addr().unwrap();
        let inbound_sock = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let inbound_addr = inbound_sock.local_addr().unwrap();
        let prober_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let prober_addr = prober_sock.local_addr().unwrap();

        let relay = Arc::new(VisitorRelay::new(None, Duration::from_secs(5)));
        assert!(relay.probe_relay_for("", prober_addr).await.is_none());
        assert!(relay.active_probe_relay_for(prober_addr).is_none());

        relay.note_client_sni("cdn.example.org");
        relay.cache_put("cdn.example.org".to_owned(), site_addr, Instant::now());

        let pr = relay
            .probe_relay_for("", prober_addr)
            .await
            .expect("learned SNI target must dynamically provision UDP ProbeRelay");
        pr.forward(
            prober_addr,
            b"quic-initial-probe",
            Arc::clone(&inbound_sock),
        )
        .await;
        assert!(relay.active_probe_relay_for(prober_addr).is_some());

        let mut buf = [0u8; 64];
        let (n, relay_ephemeral) = timeout(Duration::from_secs(1), site_sock.recv_from(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&buf[..n], b"quic-initial-probe");

        site_sock
            .send_to(b"quic-server-hello", relay_ephemeral)
            .await
            .unwrap();
        let (rn, from_addr) = timeout(Duration::from_secs(1), prober_sock.recv_from(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(from_addr, inbound_addr);
        assert_eq!(&buf[..rn], b"quic-server-hello");
    }

    #[test]
    fn faketcp_joined_psh_omission_requires_peer_cap_312() {
        use crate::crypto::{CAP_312, CAP_DATAGRAM, CAP_PQ, CAP_STREAM, CAPABILITIES, Psk};
        use crate::mimic::{SegAcceptor, SegClient, SegFrom, SegVerdict, TLS_SEGMENT};

        let psk = Psk::from_raw([0x52; 32]);
        let acc = SegAcceptor::new(vec![psk.clone()], CAPABILITIES);

        let caps_310 = CAP_PQ | CAP_STREAM | CAP_DATAGRAM;
        let cli_310 = SegClient::new(&psk, caps_310, "www.example.com", true, false).unwrap();
        let hello_310 = cli_310.hello();
        let addr_310: SocketAddr = "127.0.0.1:42010".parse().unwrap();
        assert_eq!(
            acc.offer(
                SegFrom {
                    addr: addr_310,
                    at: 0,
                    most: TLS_SEGMENT,
                },
                &hello_310[0],
            )
            .verdict,
            SegVerdict::Wait
        );
        let out_310 = acc.offer(
            SegFrom {
                addr: addr_310,
                at: hello_310[0].len() as isize,
                most: TLS_SEGMENT,
            },
            &hello_310[1],
        );
        let sess_310 = out_310.session.unwrap();
        let shaper_310 = WireShaper::TlsRecord(Arc::new(out_310.shaper.unwrap()));
        assert!(!session_allows_joined_faketcp(&shaper_310, &sess_310));

        let caps_312 = caps_310 | CAP_312;
        let cli_312 = SegClient::new(&psk, caps_312, "www.example.com", true, false).unwrap();
        let hello_312 = cli_312.hello();
        let addr_312: SocketAddr = "127.0.0.1:42012".parse().unwrap();
        let _ = acc.offer(
            SegFrom {
                addr: addr_312,
                at: 0,
                most: TLS_SEGMENT,
            },
            &hello_312[0],
        );
        let out_312 = acc.offer(
            SegFrom {
                addr: addr_312,
                at: hello_312[0].len() as isize,
                most: TLS_SEGMENT,
            },
            &hello_312[1],
        );
        let sess_312 = out_312.session.unwrap();
        let shaper_312 = WireShaper::TlsRecord(Arc::new(out_312.shaper.unwrap()));
        assert!(session_allows_joined_faketcp(&shaper_312, &sess_312));
        assert!(!session_allows_joined_faketcp(&WireShaper::None, &sess_312));
    }

    #[tokio::test]
    async fn short_header_stranger_dispatch_rules_and_expired_own_session_drop() {
        use crate::crypto::{CAP_DATAGRAM, CAP_STREAM, Psk, ReplayCache, client_hello};
        use calibox_transport::{Flow, Handler, Stream};

        struct NoopHandler;
        #[async_trait::async_trait]
        impl Handler for NoopHandler {
            async fn connect(&self, _flow: Flow) -> Result<Stream> {
                anyhow::bail!("unused")
            }
        }

        let make_state = |look: LookMode,
                          explicit_site: Option<SocketAddr>,
                          psk: Psk,
                          ttl: Duration|
         -> Arc<ServerState> {
            let psks = Arc::new(vec![psk.clone()]);
            let user_keys = Arc::new(vec![UserKey::new(&psk)]);
            let caps = CAP_STREAM | CAP_DATAGRAM;
            let mimic_acceptor = Arc::new(MimicAcceptor::new(
                (*psks).clone(),
                caps | CAP_PQ,
                Shape::default(),
            ));
            let visitor_relay = Arc::new(VisitorRelay::new_with_ttl(
                explicit_site,
                Duration::from_secs(10),
                ttl,
            ));
            Arc::new(ServerState {
                name: "test-in".into(),
                config: Inbound {
                    password: Some("test-pw".into()),
                    look,
                    look_site: explicit_site.map(|a| a.to_string()),
                    ..Default::default()
                },
                psks,
                user_keys,
                mimic_acceptor,
                seg_acceptor: None,
                visitor_relay,
                replay_cache: ReplayCache::new(),
                sessions: RwLock::new(HashMap::new()),
                stream_conns: Arc::new(RwLock::new(HashMap::new())),
                path_memory: Arc::new(PathMemory::new()),
                handler: Arc::new(NoopHandler),
                shared_reserve: None,
                idle_timeout: Duration::from_secs(10),
                session_idle: Duration::from_secs(180),
                plain_server_caps: caps,
                tickets: None,
                declared_ports: vec![12345],
                base_sizing: crate::link::default_sizing(1320, 0),
            })
        };

        let site_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let site_addr = site_sock.local_addr().unwrap();
        let inbound_sock = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let prober_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let prober_addr = prober_sock.local_addr().unwrap();
        let psk = Psk::from_raw([0x77; 32]);
        let mut buf = [0u8; 256];

        // 1. `look: none` with no `look-site` stays completely silent on stranger short-header packets.
        let st_silent = make_state(LookMode::None, None, psk.clone(), Duration::from_secs(60));
        let reply = ReplyTarget::Direct {
            socket: Arc::clone(&inbound_sock),
            peer: prober_addr,
        };
        dispatch_udp_datagram(
            b"stranger-short-probe",
            reply.clone(),
            Some(&inbound_sock),
            Instant::now(),
            &st_silent,
        );
        assert!(
            timeout(Duration::from_millis(50), prober_sock.recv_from(&mut buf))
                .await
                .is_err()
        );

        // 2. Explicit `look-site` forwards stranger short-header packets immediately even without a prior Initial.
        let st_explicit = make_state(
            LookMode::Quic,
            Some(site_addr),
            psk.clone(),
            Duration::from_secs(60),
        );
        dispatch_udp_datagram(
            b"stranger-short-probe",
            reply.clone(),
            Some(&inbound_sock),
            Instant::now(),
            &st_explicit,
        );
        let (n, eph) = timeout(Duration::from_secs(1), site_sock.recv_from(&mut buf))
            .await
            .expect("explicit look-site must receive stranger short-header packet")
            .unwrap();
        assert_eq!(&buf[..n], b"stranger-short-probe");
        site_sock.send_to(b"stateless-reset-42", eph).await.unwrap();
        let (rn, _) = timeout(Duration::from_secs(1), prober_sock.recv_from(&mut buf))
            .await
            .expect("stranger must receive site reply")
            .unwrap();
        assert_eq!(&buf[..rn], b"stateless-reset-42");

        // 3. Expired own-user QUIC short-header packet (valid PSK-derived CID, session pruned)
        //    must be consumed and NEVER leaked to `look-site`.
        let init = client_hello(&psk, CAP_STREAM | CAP_DATAGRAM).unwrap();
        let (resp, _srv_sess) = ReplayCache::new()
            .accept_init(&psk, &init.bytes, CAP_STREAM | CAP_DATAGRAM)
            .unwrap();
        let cli_sess = init.state.finish(&resp).unwrap();
        let cli_sh = ShortHeader::new(&psk, true);
        let (_, sealed_late) = cli_sess.seal(0, b"late-user-data-after-expiry").unwrap();
        let late_wire = cli_sh.wrap(&sealed_late);
        assert!(ShortHeader::is_short_header(&late_wire));

        let late_user_peer: SocketAddr = "127.0.0.1:49999".parse().unwrap();
        let late_reply = ReplyTarget::Direct {
            socket: Arc::clone(&inbound_sock),
            peer: late_user_peer,
        };
        dispatch_udp_datagram(
            &late_wire,
            late_reply,
            Some(&inbound_sock),
            Instant::now(),
            &st_explicit,
        );
        assert!(
            timeout(Duration::from_millis(80), site_sock.recv_from(&mut buf))
                .await
                .is_err(),
            "late short-header packet from an expired own session must never leak to look-site"
        );

        // 4. Omitted `look-site` with learned SNI: forwards only while cached entry is valid,
        //    and drops synchronously without DNS when uncached or expired.
        let st_learned = make_state(LookMode::Quic, None, psk, Duration::from_millis(40));
        // Unresolved domain present in `learned_sites` without a cached IP -> no DNS wait, silent drop.
        st_learned
            .visitor_relay
            .learned_sites
            .write()
            .push_back("unresolvable.invalid".to_owned());
        let prober2 = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let prober2_addr = prober2.local_addr().unwrap();
        let t0 = Instant::now();
        dispatch_udp_datagram(
            b"short-uncached",
            ReplyTarget::Direct {
                socket: Arc::clone(&inbound_sock),
                peer: prober2_addr,
            },
            Some(&inbound_sock),
            t0,
            &st_learned,
        );
        assert!(t0.elapsed() < Duration::from_millis(20));
        assert!(
            timeout(Duration::from_millis(40), site_sock.recv_from(&mut buf))
                .await
                .is_err()
        );

        // Once cached by an authenticated client handshake, stranger short-header packets relay cleanly.
        let now_cached = Instant::now();
        st_learned.visitor_relay.cache_put(
            "unresolvable.invalid".to_owned(),
            site_addr,
            now_cached,
        );
        dispatch_udp_datagram(
            b"short-cached-ok",
            ReplyTarget::Direct {
                socket: Arc::clone(&inbound_sock),
                peer: prober2_addr,
            },
            Some(&inbound_sock),
            now_cached + Duration::from_millis(5),
            &st_learned,
        );
        let (cn, _) = timeout(Duration::from_secs(1), site_sock.recv_from(&mut buf))
            .await
            .expect("cached learned site must receive stranger short-header packet")
            .unwrap();
        assert_eq!(&buf[..cn], b"short-cached-ok");

        // For a brand-new stranger after the cache entry expires, short-header lookup returns None without DNS.
        let prober3_addr: SocketAddr = "127.0.0.1:49998".parse().unwrap();
        assert!(
            st_learned
                .visitor_relay
                .short_probe_relay_for(prober3_addr, now_cached + Duration::from_millis(60))
                .is_none()
        );
    }
}
