// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

//! Portable FakeTCP per-connection [`Endpoint`] state machine and SYN ISN HMAC token
//! matching `internal/faketcp/{conn,stack}.go` and `relay/syntoken.go`.

use std::net::IpAddr;

use aws_lc_rs::hmac;
use hkdf::Hkdf;
use parking_lot::Mutex;
use rand::RngCore;
use rand::rngs::OsRng;
use sha2::Sha256;

use crate::crypto::Psk;

use super::wire::{
    DIALER_MOST, DIALER_SCALE, DIALER_TTL, DIALER_WINDOW, FLAG_ACK, FLAG_PSH, FLAG_RST, FLAG_SYN,
    HDR_MOST, LISTENER_MOST, LISTENER_TTL, MAX_PAYLOAD, SIX_TTL, Segment, build_packet,
    complete_checksum, mss_to, parse_segment, parse_syn_options, put_header, record_len,
    server_mss, syn_options,
};

const SYN_MINUTE_SECS: u64 = 60;
const FAR_AHEAD: i32 = 1 << 20;

/// Derives the 32-byte key used to authenticate client SYN sequence numbers for <= 312.25 servers.
pub fn syn_key(psk: &Psk) -> [u8; 32] {
    let hk = Hkdf::<Sha256>::from_prk(psk.as_bytes()).expect("PSK length is valid PRK");
    let mut out = [0u8; 32];
    hk.expand(b"tsubasa fake-TCP SYN", &mut out)
        .expect("32 bytes is below HKDF limit");
    out
}

/// Computes the deterministic SYN ISN token `(nonce << 16) | HMAC(syn_key, minute || nonce)[0..2]`.
pub fn syn_token(key: &[u8; 32], minute: u64, nonce: u16) -> u32 {
    let mut msg = [0u8; 10];
    msg[..8].copy_from_slice(&minute.to_be_bytes());
    msg[8..].copy_from_slice(&nonce.to_be_bytes());
    let hkey = hmac::Key::new(hmac::HMAC_SHA256, key);
    let tag = hmac::sign(&hkey, &msg);
    let mac_b = tag.as_ref();
    (u32::from(nonce) << 16) | u32::from(u16::from_be_bytes([mac_b[0], mac_b[1]]))
}

/// Generates a fresh client SYN initial sequence number under `psk` at `now_unix_secs`.
pub fn syn_isn(psk: &Psk, now_unix_secs: u64) -> u32 {
    let key = syn_key(psk);
    let nonce = (OsRng.next_u32() & 0xffff) as u16;
    syn_token(&key, now_unix_secs / SYN_MINUTE_SECS, nonce)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum State {
    Init,
    SynSent,
    Estab,
    Closed,
}

struct Inner {
    st: State,
    snd_seq: u32,
    rcv_seq: u32,
    syn_seq: u32,
    refused: bool,
    mss: u32,
    most: u32,
    theirs: i8,
    own: u8,
    hops: u8,
    win: u32,
    unread: u32,
    tuned: u32,
    ip_id: u16,
    label: u32,
}

/// Snapshot of kernel TCP state handed to [`Endpoint::from_kernel`] upon server takeover.
#[derive(Clone, Copy, Debug)]
pub struct KernelHandover {
    pub snd_seq: u32,
    pub rcv_seq: u32,
    pub theirs_scale: i8,
    pub own_scale: u8,
    pub maxseg: Option<u32>,
    pub repair_window: Option<u32>,
    pub hops: Option<u8>,
    pub last_ip_id: Option<u16>,
    pub last_label: Option<u32>,
}

fn whole(n: u32, unit: u32) -> u32 {
    n.checked_div(unit).map_or(n, |q| q * unit)
}

impl Inner {
    fn syn_window(&self) -> u32 {
        whole(65535, self.mss)
    }

    fn first_window(&self) -> u32 {
        whole(
            whole(DIALER_WINDOW + self.mss.saturating_sub(1), self.mss),
            1 << DIALER_SCALE,
        )
    }

    fn scale(&self) -> u8 {
        if self.theirs < 0 { 0 } else { self.own }
    }

    fn window_field(&mut self, flags: u8) -> u16 {
        if (flags & FLAG_SYN) != 0 {
            return self.syn_window().min(0xffff) as u16;
        }
        if self.win == 0 {
            self.win = self.first_window();
        }
        let free = self.win - self.unread.min(self.win / 4);
        self.unread = 0;
        let s = self.scale();
        if s > 0 {
            (free >> s).min(0xffff) as u16
        } else {
            free.min(0xffff) as u16
        }
    }

    fn arrived(&mut self, n: u32, is_server: bool) {
        if self.win == 0 {
            let _ = self.window_field(0);
        }
        self.unread = self.unread.saturating_add(n);
        self.tuned = self.tuned.saturating_add(n);
        if self.tuned >= self.win / 2 {
            let mut most = if is_server {
                LISTENER_MOST
            } else {
                DIALER_MOST
            };
            if self.scale() == 0 {
                most = 0xffff;
            }
            self.win = self.win.saturating_mul(2).min(most);
            self.tuned = 0;
        }
    }

    fn next_id(&mut self) -> u16 {
        self.ip_id = self.ip_id.wrapping_add(1);
        self.ip_id
    }
}

/// Thread-safe, syscall-free FakeTCP connection state machine.
pub struct Endpoint {
    local_ip: IpAddr,
    remote_ip: IpAddr,
    local_port: u16,
    remote_port: u16,
    is_server: bool,
    inner: Mutex<Inner>,
}

impl Endpoint {
    /// Creates a client endpoint before SYN transmission.
    pub fn new_client(
        local_ip: IpAddr,
        local_port: u16,
        remote_ip: IpAddr,
        remote_port: u16,
        isn: u32,
    ) -> Self {
        let hops = if local_ip.is_ipv6() {
            SIX_TTL
        } else {
            DIALER_TTL
        };
        let mss = mss_to(remote_ip);
        let ip_id = ((isn >> 16) as u16) ^ (isn as u16);
        let label = ((isn.wrapping_mul(2_654_435_769)) >> 12) | 1;
        Self {
            local_ip,
            remote_ip,
            local_port,
            remote_port,
            is_server: false,
            inner: Mutex::new(Inner {
                st: State::Init,
                snd_seq: isn,
                rcv_seq: 0,
                syn_seq: isn,
                refused: false,
                mss,
                most: mss,
                theirs: -1,
                own: DIALER_SCALE,
                hops,
                win: 0,
                unread: 0,
                tuned: 0,
                ip_id,
                label,
            }),
        }
    }

    /// Creates an established server endpoint taking over an accepted kernel TCP connection.
    pub fn from_kernel(
        local_ip: IpAddr,
        local_port: u16,
        remote_ip: IpAddr,
        remote_port: u16,
        h: KernelHandover,
    ) -> Self {
        let ep = Self::new_client(local_ip, local_port, remote_ip, remote_port, h.snd_seq);
        let mss = server_mss(remote_ip);
        let mut st = ep.inner.lock();
        st.st = State::Estab;
        st.rcv_seq = h.rcv_seq;
        st.hops = h.hops.unwrap_or(if local_ip.is_ipv6() {
            SIX_TTL
        } else {
            LISTENER_TTL
        });
        st.mss = mss;
        st.most = h.maxseg.filter(|&m| m > 0).unwrap_or(mss);
        st.theirs = h.theirs_scale.min(14);
        st.own = h.own_scale.min(14);
        let scale_unit = 1u32 << st.scale();
        st.win = match h.repair_window.filter(|&w| w > 0) {
            Some(w) => whole(w, scale_unit),
            None => whole(st.syn_window(), scale_unit),
        };
        if let Some(id) = h.last_ip_id {
            st.ip_id = id.wrapping_add(2);
        }
        if let Some(lbl) = h.last_label {
            st.label = lbl;
        }
        drop(st);
        Self {
            is_server: true,
            ..ep
        }
    }

    /// Creates a pure in-memory server endpoint (for unit testing against [`Endpoint::new_client`])
    /// that answers an incoming client SYN directly with SYN-ACK.
    #[cfg(test)]
    pub fn new_responder_for_test(
        local_ip: IpAddr,
        local_port: u16,
        remote_ip: IpAddr,
        remote_port: u16,
        isn: u32,
    ) -> Self {
        let mut ep = Self::new_client(local_ip, local_port, remote_ip, remote_port, isn);
        ep.is_server = true;
        {
            let mut st = ep.inner.lock();
            st.mss = server_mss(remote_ip);
            st.most = st.mss;
            st.hops = if local_ip.is_ipv6() {
                SIX_TTL
            } else {
                LISTENER_TTL
            };
        }
        ep
    }

    pub fn local_ip(&self) -> IpAddr {
        self.local_ip
    }

    pub fn remote_ip(&self) -> IpAddr {
        self.remote_ip
    }

    pub fn local_port(&self) -> u16 {
        self.local_port
    }

    pub fn remote_port(&self) -> u16 {
        self.remote_port
    }

    pub fn set_mss(&self, mss: u32) {
        let mut st = self.inner.lock();
        st.mss = mss.max(1);
        st.most = st.most.min(st.mss);
    }

    pub fn clamp_most(&self, mss: u32) {
        let mut st = self.inner.lock();
        st.most = st.most.min(mss.max(1));
    }

    pub fn most(&self) -> u32 {
        self.inner.lock().most
    }

    pub fn syn_seq(&self) -> u32 {
        self.inner.lock().syn_seq
    }

    pub fn rcv_seq(&self) -> u32 {
        self.inner.lock().rcv_seq
    }

    pub fn established(&self) -> bool {
        self.inner.lock().st == State::Estab
    }

    pub fn refused(&self) -> bool {
        self.inner.lock().refused
    }

    pub fn is_over(&self) -> bool {
        self.inner.lock().st == State::Closed
    }

    fn build_seg(&self, st: &mut Inner, flags: u8, seq: u32, payload: &[u8]) -> Option<Vec<u8>> {
        let opts_buf;
        let options: &[u8] = if (flags & FLAG_SYN) != 0 {
            opts_buf = syn_options(st.mss);
            &opts_buf
        } else {
            &[]
        };
        let window = st.window_field(flags);
        let id = st.next_id();
        build_packet(&Segment {
            src_ip: self.local_ip,
            dst_ip: self.remote_ip,
            src_port: self.local_port,
            dst_port: self.remote_port,
            seq,
            ack: st.rcv_seq,
            flags,
            window,
            ttl: st.hops,
            id,
            label: st.label,
            options,
            payload,
            whole_tcp: &[],
        })
    }

    /// Emits (or retransmits) the client SYN packet while not yet established.
    pub fn open(&self) -> Option<Vec<u8>> {
        let mut st = self.inner.lock();
        if matches!(st.st, State::Estab | State::Closed) {
            return None;
        }
        st.st = State::SynSent;
        st.snd_seq = st.syn_seq;
        let seq = st.snd_seq;
        self.build_seg(&mut st, FLAG_SYN, seq, &[])
    }

    /// Wraps a single tunnel datagram as an IP+TCP `PSH|ACK` data packet.
    pub fn seal(&self, data: &[u8]) -> Option<Vec<u8>> {
        if data.len() > MAX_PAYLOAD {
            return None;
        }
        let mut hdr = [[0u8; HDR_MOST]; 1];
        let hlen = self.seal_headers(&mut hdr, &[data], false);
        if hlen == 0 {
            return None;
        }
        let mut out = Vec::with_capacity(hlen + data.len());
        out.extend_from_slice(&hdr[0][..hlen]);
        out.extend_from_slice(data);
        Some(out)
    }

    /// Writes IP+TCP headers for a batch of datagrams into `hdrs`, advancing `snd_seq`
    /// monotonically. When `joined` is `true`, non-final TLS records omit `PSH` so NICs/GRO
    /// may coalesce them cleanly.
    pub fn seal_headers(&self, hdrs: &mut [[u8; HDR_MOST]], data: &[&[u8]], joined: bool) -> usize {
        assert!(hdrs.len() >= data.len());
        let mut st = self.inner.lock();
        if st.st != State::Estab || data.is_empty() {
            return 0;
        }
        let window = st.window_field(FLAG_ACK);
        let ack = st.rcv_seq;
        let ttl = st.hops;
        let label = st.label;
        let mut hlen = 0usize;

        for (i, &d) in data.iter().enumerate() {
            let id = st.next_id();
            let seq = st.snd_seq;
            let mut flags = FLAG_ACK | FLAG_PSH;
            if joined && i + 1 < data.len() && record_len(d) == d.len() {
                flags = FLAG_ACK;
            }
            let seg = Segment {
                src_ip: self.local_ip,
                dst_ip: self.remote_ip,
                src_port: self.local_port,
                dst_port: self.remote_port,
                seq,
                ack,
                flags,
                window,
                ttl,
                id,
                label,
                options: &[],
                payload: &[],
                whole_tcp: &[],
            };
            hlen = put_header(&mut hdrs[i], &seg, d.len());
            complete_checksum(&mut hdrs[i][..hlen], 0, d);
            st.snd_seq = st.snd_seq.wrapping_add(d.len() as u32);
        }
        hlen
    }

    fn stream_at(&self, st: &mut Inner, mut seq: u32, mut b: &[u8], most: u32) -> Vec<Vec<u8>> {
        let step = (most.max(1)) as usize;
        let mut pkts = Vec::with_capacity(b.len().div_ceil(step).max(1));
        while !b.is_empty() {
            let take = b.len().min(step);
            let flags = if take == b.len() {
                FLAG_ACK | FLAG_PSH
            } else {
                FLAG_ACK
            };
            if let Some(pkt) = self.build_seg(st, flags, seq, &b[..take]) {
                pkts.push(pkt);
            }
            seq = seq.wrapping_add(take as u32);
            b = &b[take..];
        }
        pkts
    }

    /// Segments a stream chunk (such as a TLS ClientHello or ServerHello flight) into `most`-sized
    /// TCP segments with `PSH` on the final segment only, advancing `snd_seq`.
    pub fn say(&self, b: &[u8]) -> Option<Vec<Vec<u8>>> {
        let mut st = self.inner.lock();
        if st.st != State::Estab {
            return None;
        }
        let seq = st.snd_seq;
        let most = st.most;
        let pkts = self.stream_at(&mut st, seq, b, most);
        st.snd_seq = st.snd_seq.wrapping_add(b.len() as u32);
        Some(pkts)
    }

    /// Retransmits stream bytes `b` at their original starting `seq` in segments of at most `most`.
    pub fn again(&self, seq: u32, b: &[u8], most: u32) -> Option<Vec<Vec<u8>>> {
        let mut st = self.inner.lock();
        if st.st != State::Estab {
            return None;
        }
        let limit = st.most.min(most.max(1));
        Some(self.stream_at(&mut st, seq, b, limit))
    }

    /// Emits a pure `ACK` packet if `rcv_seq` has advanced past `since` by more than one `most`.
    pub fn acks(&self, since: u32) -> Option<Vec<u8>> {
        let mut st = self.inner.lock();
        if st.st != State::Estab || st.rcv_seq.wrapping_sub(since) <= st.most {
            return None;
        }
        let seq = st.snd_seq;
        self.build_seg(&mut st, FLAG_ACK, seq, &[])
    }

    /// Processes a raw incoming IP+TCP packet, returning `(optional_reply_packet, optional_payload)`.
    pub fn on_packet<'a>(&self, raw: &'a [u8]) -> (Option<Vec<u8>>, Option<&'a [u8]>) {
        let Ok(seg) = parse_segment(raw) else {
            return (None, None);
        };
        self.take(&seg)
    }

    /// Processes a pre-parsed incoming [`Segment`], returning `(optional_reply_packet, optional_payload)`.
    pub fn take<'a>(&self, s: &Segment<'a>) -> (Option<Vec<u8>>, Option<&'a [u8]>) {
        let mut st = self.inner.lock();

        if (st.st != State::Estab || (s.flags & (FLAG_SYN | FLAG_RST)) != 0) && !s.is_sound() {
            return (None, None);
        }
        if (s.flags & FLAG_RST) != 0 {
            return (self.on_reset(&mut st, s), None);
        }

        // In-memory responder SYN handling (used in unit tests).
        if self.is_server && st.st == State::Init && (s.flags & (FLAG_SYN | FLAG_ACK)) == FLAG_SYN {
            let (theirs_mss, scale) = parse_syn_options(s.options);
            st.theirs = scale;
            st.most = st.mss.min(theirs_mss);
            st.rcv_seq = s.seq.wrapping_add(1);
            st.st = State::SynSent;
            let seq = st.syn_seq;
            return (self.build_seg(&mut st, FLAG_SYN | FLAG_ACK, seq, &[]), None);
        }
        if self.is_server
            && st.st == State::SynSent
            && (s.flags & (FLAG_SYN | FLAG_ACK)) == FLAG_ACK
            && s.ack == st.syn_seq.wrapping_add(1)
        {
            st.snd_seq = st.syn_seq.wrapping_add(1);
            st.st = State::Estab;
            if s.payload.is_empty() {
                return (None, None);
            }
        }

        if !self.is_server
            && st.st == State::SynSent
            && (s.flags & FLAG_SYN) != 0
            && (s.flags & FLAG_ACK) != 0
            && s.ack == st.syn_seq.wrapping_add(1)
        {
            let (theirs_mss, scale) = parse_syn_options(s.options);
            st.theirs = scale;
            st.most = st.mss.min(theirs_mss);
            st.rcv_seq = s.seq.wrapping_add(1);
            st.snd_seq = st.syn_seq.wrapping_add(1);
            st.st = State::Estab;
            let seq = st.snd_seq;
            return (self.build_seg(&mut st, FLAG_ACK, seq, &[]), None);
        }

        if !self.is_server
            && st.st == State::SynSent
            && (s.flags & (FLAG_SYN | FLAG_ACK)) == FLAG_ACK
            && s.ack != st.syn_seq.wrapping_add(1)
        {
            let window = st.window_field(FLAG_RST);
            let id = st.next_id();
            let rst = build_packet(&Segment {
                src_ip: self.local_ip,
                dst_ip: self.remote_ip,
                src_port: self.local_port,
                dst_port: self.remote_port,
                seq: s.ack,
                ack: 0,
                flags: FLAG_RST,
                window,
                ttl: st.hops,
                id,
                label: st.label,
                options: &[],
                payload: &[],
                whole_tcp: &[],
            });
            return (rst, None);
        }

        if st.st != State::Estab {
            return (None, None);
        }
        if (s.flags & FLAG_SYN) != 0 {
            let seq = st.snd_seq;
            return (self.build_seg(&mut st, FLAG_ACK, seq, &[]), None);
        }
        if s.payload.is_empty() {
            return (None, None);
        }

        let end = s.seq.wrapping_add(s.payload.len() as u32);
        let ahead = end.wrapping_sub(st.rcv_seq) as i32;
        if ahead > 0 && (ahead < FAR_AHEAD || s.is_sound()) {
            st.rcv_seq = end;
        }
        st.arrived(s.payload.len() as u32, self.is_server);
        (None, Some(s.payload))
    }

    fn on_reset(&self, st: &mut Inner, s: &Segment<'_>) -> Option<Vec<u8>> {
        match st.st {
            State::SynSent => {
                if (s.flags & FLAG_ACK) != 0 && s.ack == st.syn_seq.wrapping_add(1) {
                    st.refused = true;
                }
                None
            }
            State::Estab => {
                let win = if st.win == 0 { st.syn_window() } else { st.win };
                let d = s.seq.wrapping_sub(st.rcv_seq);
                if d == 0 {
                    st.st = State::Closed;
                    None
                } else if d < win {
                    let seq = st.snd_seq;
                    self.build_seg(st, FLAG_ACK, seq, &[])
                } else {
                    None
                }
            }
            _ => None,
        }
    }

    /// Emits a `RST|ACK` packet for clean flow teardown.
    pub fn reset(&self) -> Option<Vec<u8>> {
        let mut st = self.inner.lock();
        let seq = st.snd_seq;
        self.build_seg(&mut st, FLAG_RST | FLAG_ACK, seq, &[])
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::faketcp::wire::parse_packet;

    #[test]
    fn syn_token_deterministic_and_password_bound() {
        let psk1 = Psk::from_raw([0x11; 32]);
        let psk2 = Psk::from_raw([0x22; 32]);
        let k1 = syn_key(&psk1);
        let k2 = syn_key(&psk2);
        let t1 = syn_token(&k1, 28_000_000, 0xabcd);
        assert_eq!(t1 >> 16, 0xabcd);
        assert_eq!(t1, syn_token(&k1, 28_000_000, 0xabcd));
        assert_ne!(t1, syn_token(&k2, 28_000_000, 0xabcd));
    }

    #[test]
    fn endpoint_in_memory_handshake_data_and_rfc5961_rst() {
        let cli_ip: IpAddr = "10.0.0.1".parse().unwrap();
        let srv_ip: IpAddr = "10.0.0.2".parse().unwrap();
        let client = Endpoint::new_client(cli_ip, 51000, srv_ip, 443, 0x1000_0000);
        let server = Endpoint::new_responder_for_test(srv_ip, 443, cli_ip, 51000, 0x2000_0000);

        // 3-way handshake in memory.
        let syn = client.open().unwrap();
        assert!(!client.established());
        let (syn_ack, none) = server.on_packet(&syn);
        assert!(none.is_none());
        let syn_ack = syn_ack.unwrap();
        let (ack, none) = client.on_packet(&syn_ack);
        assert!(none.is_none());
        assert!(client.established());
        let ack_pkt = ack.unwrap();
        let (none1, none2) = server.on_packet(&ack_pkt);
        assert!(none1.is_none() && none2.is_none());
        assert!(server.established());

        // Bidirectional datagram transport + multi-segment `say`.
        let c2s = client.seal(b"client-datagram").unwrap();
        let (_, got_c2s) = server.on_packet(&c2s);
        assert_eq!(got_c2s, Some(&b"client-datagram"[..]));

        let big = vec![0x5a; 3200];
        let segs = server.say(&big).unwrap();
        assert_eq!(segs.len(), 3); // 1440 + 1440 + 320
        assert_eq!(parse_packet(&segs[0]).unwrap().flags, FLAG_ACK);
        assert_eq!(parse_packet(&segs[1]).unwrap().flags, FLAG_ACK);
        assert_eq!(parse_packet(&segs[2]).unwrap().flags, FLAG_ACK | FLAG_PSH);
        let mut reassembled = Vec::new();
        for seg in &segs {
            let (_, pay) = client.on_packet(seg);
            reassembled.extend_from_slice(pay.unwrap());
        }
        assert_eq!(reassembled, big);
        assert!(client.acks(0x2000_0001).is_some());

        // RFC 5961 RST handling:
        // 1) Out-of-window RST is silently ignored.
        let expected_seq = client.rcv_seq();
        let oow_rst = build_packet(&Segment {
            src_ip: srv_ip,
            dst_ip: cli_ip,
            src_port: 443,
            dst_port: 51000,
            seq: expected_seq.wrapping_add(20_000_000),
            ack: 0,
            flags: FLAG_RST,
            window: 0,
            ttl: 64,
            id: 1,
            label: 0,
            options: &[],
            payload: &[],
            whole_tcp: &[],
        })
        .unwrap();
        let (rep, _) = client.on_packet(&oow_rst);
        assert!(rep.is_none());
        assert!(!client.is_over());

        // 2) In-window non-exact RST elicits a Challenge ACK without closing the connection.
        let inwin_rst = build_packet(&Segment {
            src_ip: srv_ip,
            dst_ip: cli_ip,
            src_port: 443,
            dst_port: 51000,
            seq: expected_seq.wrapping_add(10),
            ack: 0,
            flags: FLAG_RST,
            window: 0,
            ttl: 64,
            id: 2,
            label: 0,
            options: &[],
            payload: &[],
            whole_tcp: &[],
        })
        .unwrap();
        let (challenge, _) = client.on_packet(&inwin_rst);
        let challenge_pkt = challenge.expect("challenge ACK expected");
        let challenge_seg = parse_packet(&challenge_pkt).unwrap();
        assert_eq!(challenge_seg.flags, FLAG_ACK);
        assert_eq!(challenge_seg.ack, expected_seq);
        assert!(!client.is_over());

        // 3) Exact-sequence RST closes the connection.
        let exact_rst = server.reset().unwrap();
        let (rep, _) = client.on_packet(&exact_rst);
        assert!(rep.is_none());
        assert!(client.is_over());
    }

    #[test]
    fn endpoint_from_kernel_scale_bounds() {
        let ep = Endpoint::from_kernel(
            "10.0.0.2".parse().unwrap(),
            443,
            "10.0.0.1".parse().unwrap(),
            51001,
            KernelHandover {
                snd_seq: 100,
                rcv_seq: 200,
                theirs_scale: 64,
                own_scale: 64,
                maxseg: Some(1440),
                repair_window: Some(65535),
                hops: None,
                last_ip_id: None,
                last_label: None,
            },
        );
        assert!(ep.established());
        let pkt = ep.seal(b"ping").unwrap();
        let seg = parse_packet(&pkt).unwrap();
        assert_eq!(seg.payload, b"ping");
    }
}
