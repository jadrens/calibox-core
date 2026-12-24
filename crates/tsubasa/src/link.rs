// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

//! Tunnel link layer binding `crypto::Session`, optional `obfs::Obfuscator`,
//! `cc::Estimator`, and the tsubasa v2 inner frame/field wire format (`PROTOCOL.md` §5).

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant};

use anyhow::{Result, bail};
use parking_lot::Mutex;

use crate::cc::{Ack, Estimator};
use crate::crypto::{DATA_OVERHEAD, Session, parse_counter};
use crate::obfs::{OVERHEAD as OBFS_OVERHEAD, Obfuscator};
use crate::stream::ReserveFn;

/// Frame type bits (low 6 bits of plaintext byte 0).
const TYPE_MASK: u8 = 0x3F;
/// Bit 6: sender asks for a report of this path (`FIELD_REPORT`).
const FLAG_WANT: u8 = 0x40;
/// Bit 7: trailing TLV fields follow the frame, ending with a `u16 BE` length.
const FLAG_FIELDS: u8 = 0x80;

/// Empty carrier frame (fields only; does not trigger a return report).
pub const FRAME_NONE: u8 = 0x00;
/// Keepalive frame.
pub const FRAME_KEEPALIVE: u8 = 0x03;
/// Reliable stream packet frame: `len u16 BE | token u32 BE | packet[len]`.
pub const FRAME_STREAM: u8 = 0x0F;

/// Fixed header length of a `FRAME_STREAM` body: `type(1) + len(2) + token(4)`.
pub const STREAM_HDR: usize = 7;

/// Field tag: path reception report (`Ack`, 37 bytes).
pub const FIELD_REPORT: u8 = 0x01;
/// Field tag: list of seen declaration `(tag u8, version u16 BE)` tuples.
pub const FIELD_SEEN: u8 = 0x02;
/// Field tag (declaration): report interval requested by the sender (`version u16 BE | interval_us u32 BE`).
pub const FIELD_REPORTS_WANTED: u8 = 0x17;

/// Fixed length of a `FIELD_REPORT` value (bytes).
pub const ACK_LEN: usize = 37;
/// Wire bytes needed for one `FIELD_REPORT` TLV: `tag(1) + len(1) + ACK_LEN(37)`.
const REPORT_TLV_LEN: usize = 2 + ACK_LEN;
/// Wire bytes needed for one `FIELD_REPORTS_WANTED` declaration TLV: `tag(1) + len(1) + ver(2) + interval(4)`.
const REPORTS_WANTED_TLV_LEN: usize = 2 + 6;
/// Wire bytes needed for one `FIELD_SEEN` TLV containing a single `(tag, ver)` pair.
const SEEN_ONE_TLV_LEN: usize = 2 + 3;
/// Total field budget reserved from `max_stream_payload()` so a report,
/// declaration, and seen TLV always fit behind a full stream packet without fragmenting.
const FIELDS_RESERVE: usize = REPORT_TLV_LEN + REPORTS_WANTED_TLV_LEN + SEEN_ONE_TLV_LEN + 2;

/// Default maximum outer UDP payload budget (fits comfortably inside PPPoE/IPv6/tunnel MTUs).
pub const DEFAULT_MAX_UDP_PAYLOAD: usize = 1320;
/// IPv4 (20) + UDP (8) header bytes used for wire-rate limiting.
const IP_UDP_HEADER: usize = 28;

/// Default interval between unsolicited reports while non-empty packets are arriving.
const DEFAULT_REPORT_EVERY: Duration = Duration::from_millis(20);
/// Default packet count between unsolicited reports while non-empty packets are arriving.
const REPORT_PACKETS: u64 = 16;
/// Default interval requested from upstream peers via `FIELD_REPORTS_WANTED`.
const WANT_REPORTS_US: u32 = 25_000;
/// Version stamped on our outgoing `FIELD_REPORTS_WANTED` declaration.
const WANT_REPORTS_VER: u16 = 1;

/// Callback invoked when a peer `FIELD_REPORT` has been applied to the path estimator.
pub type ReportCallback = Arc<dyn Fn() + Send + Sync>;

/// Decoded frame event returned by [`Link::open_packet`] and [`Link::open_unwrapped`].
#[derive(Debug)]
pub enum LinkEvent {
    Stream { token: u32, data: Vec<u8> },
    Keepalive,
    None,
}

/// Result of opening and processing an incoming authenticated data packet.
#[derive(Debug)]
pub struct OpenOutcome {
    pub event: LinkEvent,
    /// True if this packet carried the highest counter seen so far on its path.
    pub newest: bool,
    /// True if the peer explicitly requested a report (`FLAG_WANT`) or a periodic
    /// report became due and should be sent soon if nothing else goes out.
    pub report_due: bool,
}

struct RxState {
    epoch: Instant,
    packets: u64,
    bytes: u64,
    top_ctr: u64,
    top_at: Instant,
    told_at: Instant,
    told_packets: u64,
    report_owed: bool,
    retold: bool,
    peer_want_ver: Option<u16>,
    send_seen_want_ver: Option<u16>,
}

/// Stateful per-session tunnel link layer.
pub struct Link {
    session: Arc<Session>,
    obfs: Option<Arc<Obfuscator>>,
    estimator: Arc<Estimator>,
    max_udp_payload: usize,
    path: u8,
    rx: Mutex<RxState>,
    on_report: Mutex<Option<ReportCallback>>,
    /// Peer-declared report interval in nanoseconds (0 = default [`DEFAULT_REPORT_EVERY`]).
    peer_report_every_ns: AtomicU64,
    /// True until the peer acknowledges our `FIELD_REPORTS_WANTED` declaration.
    want_reports_unacked: AtomicBool,
}

impl Link {
    /// Creates a new link over an established `session` with optional outer obfuscation.
    pub fn new(session: Arc<Session>, obfs: Option<Arc<Obfuscator>>) -> Self {
        let now = Instant::now();
        let obfs_ov = if obfs.is_some() { OBFS_OVERHEAD } else { 0 };
        let estimator = Arc::new(Estimator::new_at(now));
        estimator.sizes(DEFAULT_MAX_UDP_PAYLOAD.saturating_sub(obfs_ov));
        Self {
            session,
            obfs,
            estimator,
            max_udp_payload: DEFAULT_MAX_UDP_PAYLOAD,
            path: 0,
            rx: Mutex::new(RxState {
                epoch: now,
                packets: 0,
                bytes: 0,
                top_ctr: 0,
                top_at: now,
                told_at: now,
                told_packets: 0,
                report_owed: false,
                retold: false,
                peer_want_ver: None,
                send_seen_want_ver: None,
            }),
            on_report: Mutex::new(None),
            peer_report_every_ns: AtomicU64::new(0),
            want_reports_unacked: AtomicBool::new(true),
        }
    }

    pub fn session(&self) -> &Arc<Session> {
        &self.session
    }

    pub fn steady(&self) -> Arc<Estimator> {
        Arc::clone(&self.estimator)
    }

    pub fn on_report(&self, cb: ReportCallback) {
        *self.on_report.lock() = Some(cb);
    }

    /// Marks a `FIELD_REPORT` owed so the next outgoing packet (or standalone report) carries it.
    ///
    /// When `again` is `true`, the previous report flag is re-armed even if no new packet
    /// arrived since (matching `link.ReportNow` in the Go reference).
    pub fn report_now(&self, again: bool) {
        let mut rx = self.rx.lock();
        if rx.packets == 0 {
            return;
        }
        let has_new = rx.packets != rx.told_packets;
        if again {
            if rx.retold || has_new {
                rx.report_owed = true;
            }
        } else if has_new {
            rx.retold = true;
            rx.report_owed = true;
        } else {
            rx.retold = false;
        }
    }

    /// Returns whether a report is currently owed for the peer.
    pub fn report_owed(&self) -> bool {
        self.rx.lock().report_owed
    }

    /// Wire overhead added around a stream-layer packet (crypto + obfs + `FRAME_STREAM` header).
    pub fn stream_overhead(&self) -> usize {
        let obfs_ov = if self.obfs.is_some() {
            OBFS_OVERHEAD
        } else {
            0
        };
        DATA_OVERHEAD + obfs_ov + STREAM_HDR
    }

    /// Maximum stream-layer packet size that fits inside one UDP datagram with room for fields.
    pub fn max_stream_payload(&self) -> usize {
        self.max_udp_payload
            .saturating_sub(self.stream_overhead() + FIELDS_RESERVE)
    }

    /// Seals one `FRAME_STREAM` packet, attaching pending fields if room permits,
    /// recording the send on [`Estimator`], and wrapping with [`Obfuscator`] if enabled.
    pub fn seal_stream(
        &self,
        token: u32,
        pkt: &[u8],
        filler: bool,
        now: Instant,
    ) -> Result<Vec<u8>> {
        if pkt.len() > u16::MAX as usize {
            bail!("link: stream packet {} B exceeds 65535", pkt.len());
        }
        let mut plain = Vec::with_capacity(STREAM_HDR + pkt.len() + FIELDS_RESERVE);
        plain.push(FRAME_STREAM);
        plain.extend_from_slice(&(pkt.len() as u16).to_be_bytes());
        plain.extend_from_slice(&token.to_be_bytes());
        plain.extend_from_slice(pkt);

        let room = self.room_behind(plain.len());
        self.append_pending_fields(&mut plain, room, now, true);

        self.seal_plain(&plain, filler, now)
    }

    /// Builds and seals a standalone `FRAME_NONE` report packet if a report or
    /// declaration/seen reply is owed. Returns `Ok(None)` when nothing needs sending.
    pub fn seal_report(&self, now: Instant) -> Result<Option<Vec<u8>>> {
        let mut plain = Vec::with_capacity(1 + FIELDS_RESERVE);
        plain.push(FRAME_NONE);

        let room = self.room_behind(plain.len());
        if !self.append_pending_fields(&mut plain, room, now, false) {
            return Ok(None);
        }
        Ok(Some(self.seal_plain(&plain, true, now)?))
    }

    /// Seals a `FRAME_KEEPALIVE` packet, optionally setting `FLAG_WANT`.
    pub fn seal_keepalive(&self, ask_report: bool, now: Instant) -> Result<Vec<u8>> {
        let mut plain = Vec::with_capacity(1 + FIELDS_RESERVE);
        plain.push(if ask_report {
            FRAME_KEEPALIVE | FLAG_WANT
        } else {
            FRAME_KEEPALIVE
        });

        let room = self.room_behind(plain.len());
        self.append_pending_fields(&mut plain, room, now, false);

        self.seal_plain(&plain, true, now)
    }

    /// Unwraps optional obfuscation, opens the AEAD session packet, updates reception
    /// state and path estimator, and returns the decoded [`LinkEvent`].
    pub fn open_packet(&self, wire: &[u8], now: Instant) -> Result<LinkEvent> {
        Ok(self.open_packet_outcome(wire, now)?.event)
    }

    /// Like [`Link::open_packet`], also returning counter recency and report status.
    pub fn open_packet_outcome(&self, wire: &[u8], now: Instant) -> Result<OpenOutcome> {
        if let Some(obfs) = &self.obfs {
            let inner = obfs
                .unwrap(wire)
                .ok_or_else(|| anyhow::anyhow!("link: obfuscated packet too short"))?;
            self.open_unwrapped(&inner, now)
        } else {
            self.open_unwrapped(wire, now)
        }
    }

    /// Opens an already-unobfuscated data packet (useful on multi-user servers that
    /// already unwrapped the packet to identify the session).
    pub fn open_unwrapped(&self, inner: &[u8], now: Instant) -> Result<OpenOutcome> {
        let inner_len = inner.len();
        let (_path, ctr, pt) = self.session.open(inner)?;
        if pt.is_empty() {
            bail!("link: empty plaintext");
        }

        let first = pt[0];
        let frame_type = first & TYPE_MASK;
        let want = (first & FLAG_WANT) != 0;
        let has_fields = (first & FLAG_FIELDS) != 0;

        let (body, fields) = if has_fields {
            if pt.len() < 3 {
                bail!("link: truncated fields trailer");
            }
            let flen = u16::from_be_bytes([pt[pt.len() - 2], pt[pt.len() - 1]]) as usize;
            if flen > pt.len() - 3 {
                bail!("link: fields length out of bounds");
            }
            let split = pt.len() - 2 - flen;
            (&pt[..split], &pt[split..pt.len() - 2])
        } else {
            (&pt[..], &[][..])
        };

        // Record every authenticated packet (including FRAME_NONE) so peer packet-number
        // spans in cc::Estimator::span() never miscount report-only packets as lost.
        let (newest, report_due) = {
            let mut rx = self.rx.lock();
            let newest = if rx.packets == 0 || ctr > rx.top_ctr {
                rx.top_ctr = ctr;
                rx.top_at = now;
                true
            } else {
                false
            };
            rx.packets += 1;
            rx.bytes += inner_len as u64;

            let interval = self.effective_report_interval();
            let periodic_due = frame_type != FRAME_NONE
                && (now.saturating_duration_since(rx.told_at) >= interval
                    || rx.packets.saturating_sub(rx.told_packets) >= REPORT_PACKETS);

            if want || periodic_due {
                rx.report_owed = true;
            }
            (newest, want || rx.report_owed && periodic_due)
        };

        let mut got_report = false;
        let mut seen_reply_needed = false;
        if !fields.is_empty() {
            let mut cur = fields;
            while cur.len() >= 2 {
                let tag = cur[0];
                let len = cur[1] as usize;
                if cur.len() < 2 + len {
                    break;
                }
                let val = &cur[2..2 + len];
                cur = &cur[2 + len..];

                match tag {
                    FIELD_REPORT if val.len() >= ACK_LEN => {
                        let ack_ctr = u64::from_be_bytes(val[1..9].try_into().unwrap());
                        let packets = u64::from_be_bytes(val[9..17].try_into().unwrap());
                        let bytes = u64::from_be_bytes(val[17..25].try_into().unwrap());
                        let recv_at_us = u64::from_be_bytes(val[25..33].try_into().unwrap());
                        let hold_us = u32::from_be_bytes(val[33..37].try_into().unwrap());
                        let (_, _, number) = parse_counter(ack_ctr);
                        self.estimator.on_ack(
                            Ack {
                                ctr: ack_ctr,
                                number,
                                packets,
                                bytes,
                                recv_at: Duration::from_micros(recv_at_us),
                                hold: Duration::from_micros(hold_us as u64),
                            },
                            now,
                        );
                        got_report = true;
                    }
                    FIELD_SEEN => {
                        let mut s = val;
                        while s.len() >= 3 {
                            let dtag = s[0];
                            let dver = u16::from_be_bytes([s[1], s[2]]);
                            if dtag == FIELD_REPORTS_WANTED && dver == WANT_REPORTS_VER {
                                self.want_reports_unacked.store(false, Ordering::Release);
                            }
                            s = &s[3..];
                        }
                    }
                    FIELD_REPORTS_WANTED if val.len() >= 6 => {
                        let ver = u16::from_be_bytes([val[0], val[1]]);
                        let interval_us = u32::from_be_bytes(val[2..6].try_into().unwrap());
                        let mut rx = self.rx.lock();
                        let is_new = match rx.peer_want_ver {
                            None => true,
                            Some(prev) => (ver.wrapping_sub(prev) as i16) > 0,
                        };
                        if is_new {
                            rx.peer_want_ver = Some(ver);
                            if interval_us > 0 {
                                let clamped_ns = (interval_us as u64)
                                    .saturating_mul(1_000)
                                    .clamp(1_000_000, 250_000_000);
                                self.peer_report_every_ns
                                    .store(clamped_ns, Ordering::Release);
                            }
                        }
                        rx.send_seen_want_ver = Some(rx.peer_want_ver.unwrap_or(ver));
                        seen_reply_needed = true;
                    }
                    _ => {}
                }
            }
        }

        if got_report {
            let cb = self.on_report.lock().clone();
            if let Some(cb) = cb {
                cb();
            }
        }

        let event = match frame_type {
            FRAME_STREAM => {
                if body.len() < STREAM_HDR {
                    bail!("link: truncated STREAM frame");
                }
                let n = u16::from_be_bytes([body[1], body[2]]) as usize;
                let token = u32::from_be_bytes([body[3], body[4], body[5], body[6]]);
                if STREAM_HDR + n > body.len() {
                    bail!("link: STREAM frame length out of bounds");
                }
                LinkEvent::Stream {
                    token,
                    data: body[STREAM_HDR..STREAM_HDR + n].to_vec(),
                }
            }
            FRAME_KEEPALIVE => LinkEvent::Keepalive,
            _ => LinkEvent::None,
        };

        Ok(OpenOutcome {
            event,
            newest,
            report_due: report_due || seen_reply_needed,
        })
    }

    fn effective_report_interval(&self) -> Duration {
        let peer_ns = self.peer_report_every_ns.load(Ordering::Acquire);
        if peer_ns > 0 {
            Duration::from_nanos(peer_ns).min(DEFAULT_REPORT_EVERY)
        } else {
            DEFAULT_REPORT_EVERY
        }
    }

    fn room_behind(&self, plain_len: usize) -> usize {
        let obfs_ov = if self.obfs.is_some() {
            OBFS_OVERHEAD
        } else {
            0
        };
        self.max_udp_payload
            .saturating_sub(obfs_ov + DATA_OVERHEAD + plain_len + 2)
    }

    fn append_pending_fields(
        &self,
        plain: &mut Vec<u8>,
        room: usize,
        now: Instant,
        allow_periodic: bool,
    ) -> bool {
        let mut fields_start = None;
        let mut appended = 0usize;

        let ensure_started = |plain: &mut Vec<u8>, fs: &mut Option<usize>| {
            if fs.is_none() {
                *fs = Some(plain.len());
            }
        };

        // Acknowledge peer's FIELD_REPORTS_WANTED if pending.
        let seen_ver = {
            let mut rx = self.rx.lock();
            rx.send_seen_want_ver.take()
        };
        if let Some(ver) = seen_ver {
            if appended + SEEN_ONE_TLV_LEN <= room {
                ensure_started(plain, &mut fields_start);
                plain.push(FIELD_SEEN);
                plain.push(3);
                plain.push(FIELD_REPORTS_WANTED);
                plain.extend_from_slice(&ver.to_be_bytes());
                appended += SEEN_ONE_TLV_LEN;
            } else {
                self.rx.lock().send_seen_want_ver = Some(ver);
            }
        }

        // Send our own FIELD_REPORTS_WANTED until peer acknowledges it.
        if self.want_reports_unacked.load(Ordering::Acquire)
            && appended + REPORTS_WANTED_TLV_LEN <= room
        {
            ensure_started(plain, &mut fields_start);
            plain.push(FIELD_REPORTS_WANTED);
            plain.push(6);
            plain.extend_from_slice(&WANT_REPORTS_VER.to_be_bytes());
            plain.extend_from_slice(&WANT_REPORTS_US.to_be_bytes());
            appended += REPORTS_WANTED_TLV_LEN;
        }

        // Attach FIELD_REPORT if owed (or periodically due on outgoing traffic).
        if appended + REPORT_TLV_LEN <= room {
            let interval = self.effective_report_interval();
            let report_payload = {
                let mut rx = self.rx.lock();
                let periodic = allow_periodic
                    && rx.packets != rx.told_packets
                    && (now.saturating_duration_since(rx.told_at) >= interval
                        || rx.packets.saturating_sub(rx.told_packets) >= REPORT_PACKETS);
                if (rx.report_owed || periodic) && rx.packets > 0 {
                    rx.report_owed = false;
                    rx.told_at = now;
                    rx.told_packets = rx.packets;
                    let recv_at_us = rx
                        .top_at
                        .saturating_duration_since(rx.epoch)
                        .as_micros()
                        .min(u64::MAX as u128) as u64;
                    let hold_us = now
                        .saturating_duration_since(rx.top_at)
                        .as_micros()
                        .min(u32::MAX as u128) as u32;
                    Some((rx.top_ctr, rx.packets, rx.bytes, recv_at_us, hold_us))
                } else {
                    None
                }
            };
            if let Some((ctr, packets, bytes, recv_at_us, hold_us)) = report_payload {
                ensure_started(plain, &mut fields_start);
                plain.push(FIELD_REPORT);
                plain.push(ACK_LEN as u8);
                plain.push(self.path);
                plain.extend_from_slice(&ctr.to_be_bytes());
                plain.extend_from_slice(&packets.to_be_bytes());
                plain.extend_from_slice(&bytes.to_be_bytes());
                plain.extend_from_slice(&recv_at_us.to_be_bytes());
                plain.extend_from_slice(&hold_us.to_be_bytes());
                appended += REPORT_TLV_LEN;
            }
        }

        if fields_start.is_some() && appended > 0 {
            plain[0] |= FLAG_FIELDS;
            plain.extend_from_slice(&(appended as u16).to_be_bytes());
            true
        } else {
            false
        }
    }

    fn seal_plain(&self, plain: &[u8], filler: bool, now: Instant) -> Result<Vec<u8>> {
        let (ctr, sealed) = self.session.seal(self.path, plain)?;
        self.estimator.on_send(ctr, sealed.len(), filler, now);
        if let Some(obfs) = &self.obfs {
            Ok(obfs.wrap(&sealed))
        } else {
            Ok(sealed)
        }
    }
}

/// Formats `(host, port)` as `host:port`, bracketing IPv6 literals.
pub fn format_host_port(host: &str, port: u16) -> String {
    let trimmed = host.trim_start_matches('[').trim_end_matches(']');
    if trimmed.contains(':') {
        format!("[{trimmed}]:{port}")
    } else {
        format!("{trimmed}:{port}")
    }
}

/// Parses `host:port` (including bracketed IPv6 `[::1]:443` and domain names).
pub fn parse_host_port(addr: &str) -> Result<(String, u16)> {
    let addr = addr.trim();
    if let Some(rest) = addr.strip_prefix('[') {
        let (host, tail) = rest
            .split_once(']')
            .ok_or_else(|| anyhow::anyhow!("invalid IPv6 address: {addr}"))?;
        let port_str = tail
            .strip_prefix(':')
            .ok_or_else(|| anyhow::anyhow!("missing port in address: {addr}"))?;
        let port: u16 = port_str
            .parse()
            .map_err(|_| anyhow::anyhow!("invalid port in address: {addr}"))?;
        if host.is_empty() || port == 0 {
            bail!("invalid host:port address: {addr}");
        }
        return Ok((host.to_owned(), port));
    }
    let (host, port_str) = addr
        .rsplit_once(':')
        .ok_or_else(|| anyhow::anyhow!("missing port in address: {addr}"))?;
    let port: u16 = port_str
        .parse()
        .map_err(|_| anyhow::anyhow!("invalid port in address: {addr}"))?;
    if host.is_empty() || host.contains(':') || port == 0 {
        bail!("invalid host:port address: {addr}");
    }
    Ok((host.to_owned(), port))
}

/// Builds a shared wire-rate reservation limiter matching `relay/maxrate.go`.
///
/// `max_rate_bps` is expressed in **bytes per second**.
pub fn make_rate_reserve(max_rate_bps: f64, overhead: usize) -> ReserveFn {
    let next = Arc::new(Mutex::new(Instant::now()));
    Arc::new(move |n: usize| {
        let now = Instant::now();
        let floor = now.checked_sub(Duration::from_millis(2)).unwrap_or(now);
        let mut guard = next.lock();
        if *guard < floor {
            *guard = floor;
        }
        let wire_bytes = (n + overhead + IP_UDP_HEADER) as f64;
        let step = Duration::from_secs_f64((wire_bytes / max_rate_bps).max(0.0));
        *guard += step;
        *guard
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::{CAP_DATAGRAM, CAP_STREAM, Psk, ReplayCache, client_hello};

    fn make_pair(with_obfs: bool) -> (Link, Link) {
        let psk = Psk::from_raw([0x33; 32]);
        let caps = CAP_STREAM | CAP_DATAGRAM;
        let init = client_hello(&psk, caps).unwrap();
        let cache = ReplayCache::new();
        let (resp, srv_sess) = cache.accept_init(&psk, &init.bytes, caps).unwrap();
        let cli_sess = init.state.finish(&resp).unwrap();
        let obfs = with_obfs.then(|| Arc::new(Obfuscator::new(&psk)));
        (
            Link::new(Arc::new(cli_sess), obfs.clone()),
            Link::new(Arc::new(srv_sess), obfs),
        )
    }

    #[test]
    fn stream_and_report_round_trip() {
        let (client, server) = make_pair(true);
        let t0 = Instant::now();

        let pkt = client.seal_stream(0x1234_5678, b"hello", false, t0).unwrap();
        let out = server
            .open_packet_outcome(&pkt, t0 + Duration::from_millis(10))
            .unwrap();
        match out.event {
            LinkEvent::Stream { token, data } => {
                assert_eq!(token, 0x1234_5678);
                assert_eq!(data, b"hello");
            }
            other => panic!("unexpected event: {other:?}"),
        }
        assert!(out.newest);

        // Trigger a report and send it back standalone.
        server.report_now(false);
        let report = server
            .seal_report(t0 + Duration::from_millis(12))
            .unwrap()
            .expect("report should be emitted");
        let rep_out = client
            .open_packet_outcome(&report, t0 + Duration::from_millis(22))
            .unwrap();
        assert!(matches!(rep_out.event, LinkEvent::None));
        let view = client.steady().view();
        assert!(view.srtt > Duration::ZERO);
        assert!(view.delivered > 0);
    }

    #[test]
    fn host_port_helpers() {
        assert_eq!(format_host_port("example.com", 443), "example.com:443");
        assert_eq!(format_host_port("::1", 8443), "[::1]:8443");
        assert_eq!(
            parse_host_port("example.com:443").unwrap(),
            ("example.com".to_owned(), 443)
        );
        assert_eq!(parse_host_port("[::1]:8443").unwrap(), ("::1".to_owned(), 8443));
        assert!(parse_host_port("badaddr").is_err());
        assert!(parse_host_port("example.com:0").is_err());
    }
}
