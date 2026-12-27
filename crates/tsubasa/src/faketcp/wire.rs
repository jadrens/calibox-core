// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

//! Portable IPv4/IPv6 + TCP packet codec, Internet checksums (full & partial offload),
//! SYN options, and coalesced TLS record splitter matching `internal/faketcp/{faketcp,stack}.go`.

use std::net::IpAddr;

use anyhow::{Result, bail, ensure};

pub const FLAG_FIN: u8 = 1 << 0;
pub const FLAG_SYN: u8 = 1 << 1;
pub const FLAG_RST: u8 = 1 << 2;
pub const FLAG_PSH: u8 = 1 << 3;
pub const FLAG_ACK: u8 = 1 << 4;

pub const IPV4_HDR_LEN: usize = 20;
pub const IPV6_HDR_LEN: usize = 40;
pub const TCP_HDR_LEN: usize = 20;
pub const HDR_MOST: usize = IPV6_HDR_LEN + TCP_HDR_LEN;
pub const MAX_PAYLOAD: usize = 0xFFFF - IPV4_HDR_LEN - TCP_HDR_LEN;
pub const WIRE_OVERHEAD_OVER_UDP: usize = 12;

pub const DIALER_TTL: u8 = 128;
pub const DIALER_SCALE: u8 = 8;
pub const DIALER_WINDOW: u32 = 256 << 10;
pub const DIALER_MOST: u32 = 65535 << 8;
pub const LISTENER_TTL: u8 = 64;
pub const LISTENER_MOST: u32 = 3 << 20;
pub const SIX_TTL: u8 = 64;
pub const AGAIN_MOST: u32 = 1400;

/// Parsed or outgoing IPv4/IPv6 + TCP segment fields.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Segment<'a> {
    pub src_ip: IpAddr,
    pub dst_ip: IpAddr,
    pub src_port: u16,
    pub dst_port: u16,
    pub seq: u32,
    pub ack: u32,
    pub flags: u8,
    pub window: u16,
    pub ttl: u8,
    pub id: u16,
    pub label: u32,
    pub options: &'a [u8],
    pub payload: &'a [u8],
    pub whole_tcp: &'a [u8],
}

impl<'a> Segment<'a> {
    /// Verifies the TCP checksum, accepting both a complete RFC 1071 one's-complement checksum
    /// and a Linux `CHECKSUM_PARTIAL` pseudo-header seed left by GRO or loopback.
    pub fn is_sound(&self) -> bool {
        if self.whole_tcp.len() < TCP_HDR_LEN {
            return false;
        }
        let beside = pseudo_sum(self.src_ip, self.dst_ip, self.whole_tcp.len());
        let wire_csum = u16::from_be_bytes([self.whole_tcp[16], self.whole_tcp[17]]);
        wire_csum == !finish_sum(beside) || finish_sum(add_bytes(beside, self.whole_tcp)) == 0
    }
}

/// Computes the Ethernet MSS for `ip` at a standard 1500-byte link MTU (`1460` v4, `1440` v6).
pub fn mss_to(ip: IpAddr) -> u32 {
    mss_in(1500, ip)
}

/// Computes the TCP MSS for `ip` inside an IP packet of at most `mtu` bytes.
pub fn mss_in(mtu: usize, ip: IpAddr) -> u32 {
    let ip_hdr = match ip {
        IpAddr::V4(_) => IPV4_HDR_LEN,
        IpAddr::V6(_) => IPV6_HDR_LEN,
    };
    mtu.saturating_sub(ip_hdr + TCP_HDR_LEN).max(1) as u32
}

/// Server-side TCP MSS (`1440` IPv4, `1420` IPv6), matching `stack.go:serverMSS`.
pub fn server_mss(ip: IpAddr) -> u32 {
    mss_to(ip).saturating_sub(20).max(1)
}

/// Encodes the 12-byte Windows-ordered client SYN options (`MSS`, `NOP`, `WScale(8)`, `NOP`, `NOP`, `SACKPerm`).
pub fn syn_options(mss: u32) -> [u8; 12] {
    let m = mss.min(u16::MAX as u32) as u16;
    let mb = m.to_be_bytes();
    [2, 4, mb[0], mb[1], 1, 3, 3, DIALER_SCALE, 1, 1, 4, 2]
}

/// Extracts `(mss, window_scale)` from a SYN or SYN-ACK's TCP option bytes (`scale = -1` if absent).
pub fn parse_syn_options(opts: &[u8]) -> (u32, i8) {
    let mut mss = 536u32;
    let mut scale = -1i8;
    let mut i = 0usize;
    while i < opts.len() && opts[i] != 0 {
        if opts[i] == 1 {
            i += 1;
            continue;
        }
        if i + 1 >= opts.len() || opts[i + 1] < 2 {
            break;
        }
        let len = opts[i + 1] as usize;
        if i + len > opts.len() {
            break;
        }
        if opts[i] == 2 && len == 4 {
            mss = u32::from(u16::from_be_bytes([opts[i + 2], opts[i + 3]])).max(1);
        } else if opts[i] == 3 && len == 3 {
            scale = opts[i + 2].min(14) as i8;
        }
        i += len;
    }
    (mss, scale)
}

/// Serializes the IPv4/IPv6 + TCP headers (including options) for a segment carrying `payload_len`
/// bytes into `out`, seeding the TCP checksum field with the pseudo-header complement for
/// [`complete_checksum`]. Returns total header length written.
pub fn put_header(out: &mut [u8], s: &Segment<'_>, payload_len: usize) -> usize {
    let tcp_hdr_len = TCP_HDR_LEN + s.options.len();
    assert!(tcp_hdr_len.is_multiple_of(4));
    let ip_hdr_len = match (s.src_ip, s.dst_ip) {
        (IpAddr::V4(src), IpAddr::V4(dst)) => {
            let total = (IPV4_HDR_LEN + tcp_hdr_len + payload_len) as u16;
            out[0] = 0x45;
            out[1] = 0;
            out[2..4].copy_from_slice(&total.to_be_bytes());
            out[4..6].copy_from_slice(&s.id.to_be_bytes());
            out[6] = 0x40; // Don't Fragment
            out[7] = 0;
            out[8] = s.ttl;
            out[9] = 6; // IPPROTO_TCP
            out[10] = 0;
            out[11] = 0;
            out[12..16].copy_from_slice(&src.octets());
            out[16..20].copy_from_slice(&dst.octets());
            let csum = checksum(&out[..IPV4_HDR_LEN]);
            out[10..12].copy_from_slice(&csum.to_be_bytes());
            IPV4_HDR_LEN
        }
        (IpAddr::V6(src), IpAddr::V6(dst)) => {
            let vtf = (6u32 << 28) | (s.label & 0x000F_FFFF);
            let plen = (tcp_hdr_len + payload_len) as u16;
            out[0..4].copy_from_slice(&vtf.to_be_bytes());
            out[4..6].copy_from_slice(&plen.to_be_bytes());
            out[6] = 6; // IPPROTO_TCP
            out[7] = s.ttl;
            out[8..24].copy_from_slice(&src.octets());
            out[24..40].copy_from_slice(&dst.octets());
            IPV6_HDR_LEN
        }
        _ => panic!("faketcp: mismatched IP address families"),
    };

    let t = &mut out[ip_hdr_len..ip_hdr_len + tcp_hdr_len];
    t[0..2].copy_from_slice(&s.src_port.to_be_bytes());
    t[2..4].copy_from_slice(&s.dst_port.to_be_bytes());
    t[4..8].copy_from_slice(&s.seq.to_be_bytes());
    t[8..12].copy_from_slice(&s.ack.to_be_bytes());
    t[12] = ((tcp_hdr_len / 4) as u8) << 4;
    t[13] = s.flags;
    t[14..16].copy_from_slice(&s.window.to_be_bytes());
    let seed = !finish_sum(pseudo_sum(s.src_ip, s.dst_ip, tcp_hdr_len + payload_len));
    t[16..18].copy_from_slice(&seed.to_be_bytes());
    t[18] = 0;
    t[19] = 0;
    t[TCP_HDR_LEN..].copy_from_slice(s.options);
    ip_hdr_len + tcp_hdr_len
}

/// Finalizes the TCP checksum in `hdr` (written by [`put_header`]) over `payload`.
pub fn complete_checksum(hdr: &mut [u8], options_len: usize, payload: &[u8]) {
    let tcp_start = hdr.len() - options_len - TCP_HDR_LEN;
    let t = &mut hdr[tcp_start..];
    let csum = finish_sum(add_bytes(add_bytes(0, t), payload));
    t[16..18].copy_from_slice(&csum.to_be_bytes());
}

/// Marshals a complete IPv4/IPv6 + TCP packet with verified IP and TCP checksums.
pub fn build_packet(s: &Segment<'_>) -> Option<Vec<u8>> {
    let max_total = HDR_MOST + s.options.len() + s.payload.len();
    if max_total > 0xFFFF {
        return None;
    }
    let mut buf = vec![0u8; max_total];
    let hdr_len = put_header(&mut buf, s, s.payload.len());
    complete_checksum(&mut buf[..hdr_len], s.options.len(), s.payload);
    buf[hdr_len..hdr_len + s.payload.len()].copy_from_slice(s.payload);
    buf.truncate(hdr_len + s.payload.len());
    Some(buf)
}

/// Parses an IPv4 or IPv6 + TCP packet without verifying the TCP checksum.
pub fn parse_segment(b: &[u8]) -> Result<Segment<'_>> {
    ensure!(b.len() >= IPV4_HDR_LEN, "faketcp: packet too short");
    let version = b[0] >> 4;
    let (ip_hdr_len, total, proto, src_ip, dst_ip, id, label, ttl) = match version {
        4 => {
            let ihl = usize::from(b[0] & 0x0f) * 4;
            let total = usize::from(u16::from_be_bytes([b[2], b[3]]));
            let proto = b[9];
            let src = IpAddr::from([b[12], b[13], b[14], b[15]]);
            let dst = IpAddr::from([b[16], b[17], b[18], b[19]]);
            let id = u16::from_be_bytes([b[4], b[5]]);
            (ihl, total, proto, src, dst, id, 0u32, b[8])
        }
        6 => {
            ensure!(b.len() >= IPV6_HDR_LEN, "faketcp: IPv6 packet too short");
            let total = IPV6_HDR_LEN + usize::from(u16::from_be_bytes([b[4], b[5]]));
            let proto = b[6];
            let mut src_oct = [0u8; 16];
            let mut dst_oct = [0u8; 16];
            src_oct.copy_from_slice(&b[8..24]);
            dst_oct.copy_from_slice(&b[24..40]);
            let label = u32::from_be_bytes([b[0], b[1], b[2], b[3]]) & 0x000F_FFFF;
            (
                IPV6_HDR_LEN,
                total,
                proto,
                IpAddr::from(src_oct),
                IpAddr::from(dst_oct),
                0u16,
                label,
                b[7],
            )
        }
        _ => bail!("faketcp: unknown IP version {version}"),
    };
    ensure!(proto == 6, "faketcp: not a TCP packet");
    ensure!(
        ip_hdr_len >= IPV4_HDR_LEN && total >= ip_hdr_len + TCP_HDR_LEN && total <= b.len(),
        "faketcp: truncated IP/TCP packet"
    );
    let t = &b[ip_hdr_len..total];
    let data_off = usize::from(t[12] >> 4) * 4;
    ensure!(
        data_off >= TCP_HDR_LEN && data_off <= t.len(),
        "faketcp: invalid TCP data offset"
    );

    Ok(Segment {
        src_ip,
        dst_ip,
        src_port: u16::from_be_bytes([t[0], t[1]]),
        dst_port: u16::from_be_bytes([t[2], t[3]]),
        seq: u32::from_be_bytes([t[4], t[5], t[6], t[7]]),
        ack: u32::from_be_bytes([t[8], t[9], t[10], t[11]]),
        flags: t[13],
        window: u16::from_be_bytes([t[14], t[15]]),
        ttl,
        id,
        label,
        options: &t[TCP_HDR_LEN..data_off],
        payload: &t[data_off..],
        whole_tcp: t,
    })
}

/// Parses an IPv4 or IPv6 + TCP packet and verifies its TCP checksum.
pub fn parse_packet(b: &[u8]) -> Result<Segment<'_>> {
    let seg = parse_segment(b)?;
    ensure!(seg.is_sound(), "faketcp: bad TCP checksum");
    Ok(seg)
}

/// Returns the total length of a leading TLS 1.3 ApplicationData record (`0x17 0x03 0x03 | len`),
/// or `0` if `b` does not start with one.
pub fn record_len(b: &[u8]) -> usize {
    if b.len() < 5 || b[0] != 0x17 || b[1] != 3 || b[2] != 3 {
        return 0;
    }
    5 + usize::from(u16::from_be_bytes([b[3], b[4]]))
}

/// Peels the first datagram from a TCP segment payload when GRO/TSO coalesced multiple
/// TLS-framed tunnel datagrams into one read (`faketcp.go:cut`).
pub fn cut(b: &[u8]) -> (&[u8], &[u8]) {
    let n = record_len(b);
    if n > 0 && n < b.len() {
        (&b[..n], &b[n..])
    } else {
        (b, &[])
    }
}

/// RFC 1071 one's-complement checksum over `b`.
pub fn checksum(b: &[u8]) -> u16 {
    finish_sum(add_bytes(0, b))
}

fn add_bytes(mut sum: u64, b: &[u8]) -> u64 {
    let mut chunks = b.chunks_exact(2);
    for pair in &mut chunks {
        sum += u64::from(u16::from_be_bytes([pair[0], pair[1]]));
    }
    if let Some(&rem) = chunks.remainder().first() {
        sum += u64::from(u16::from_be_bytes([rem, 0]));
    }
    sum
}

fn finish_sum(mut s: u64) -> u16 {
    while (s >> 16) != 0 {
        s = (s & 0xffff) + (s >> 16);
    }
    !(s as u16)
}

fn pseudo_sum(src: IpAddr, dst: IpAddr, tcp_len: usize) -> u64 {
    let mut s = 0u64;
    match (src, dst) {
        (IpAddr::V4(a), IpAddr::V4(b)) => {
            s = add_bytes(s, &a.octets());
            s = add_bytes(s, &b.octets());
        }
        (IpAddr::V6(a), IpAddr::V6(b)) => {
            s = add_bytes(s, &a.octets());
            s = add_bytes(s, &b.octets());
        }
        _ => {}
    }
    s += 6; // IPPROTO_TCP
    s += tcp_len as u64;
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ipv4_and_ipv6_tcp_packet_codec_and_checksums() {
        let opts = syn_options(1460);
        let seg_v4 = Segment {
            src_ip: "198.51.100.2".parse().unwrap(),
            dst_ip: "203.0.113.9".parse().unwrap(),
            src_port: 54321,
            dst_port: 443,
            seq: 0x1122_3344,
            ack: 0,
            flags: FLAG_SYN,
            window: 64240,
            ttl: DIALER_TTL,
            id: 0x4242,
            label: 0,
            options: &opts,
            payload: &[],
            whole_tcp: &[],
        };
        let wire_v4 = build_packet(&seg_v4).unwrap();
        assert_eq!(wire_v4.len(), IPV4_HDR_LEN + TCP_HDR_LEN + 12);
        assert_eq!(checksum(&wire_v4[..IPV4_HDR_LEN]), 0);
        let parsed_v4 = parse_packet(&wire_v4).unwrap();
        assert_eq!(parsed_v4.src_ip, seg_v4.src_ip);
        assert_eq!(parsed_v4.dst_ip, seg_v4.dst_ip);
        assert_eq!(parsed_v4.src_port, 54321);
        assert_eq!(parsed_v4.dst_port, 443);
        assert_eq!(parsed_v4.seq, 0x1122_3344);
        assert_eq!(parse_syn_options(parsed_v4.options), (1460, 8));

        // Corrupting a byte fails checksum verification.
        let mut bad_v4 = wire_v4.clone();
        bad_v4[25] ^= 0x01;
        assert!(parse_packet(&bad_v4).is_err());

        // Linux CHECKSUM_PARTIAL header (before `complete_checksum`) must also pass `is_sound()`.
        let mut partial = vec![0u8; IPV4_HDR_LEN + TCP_HDR_LEN + 5];
        let mut data_seg = seg_v4.clone();
        data_seg.flags = FLAG_PSH | FLAG_ACK;
        data_seg.options = &[];
        data_seg.payload = b"hello";
        let hlen = put_header(&mut partial, &data_seg, 5);
        partial[hlen..].copy_from_slice(b"hello");
        assert!(parse_segment(&partial).unwrap().is_sound());

        // IPv6 data segment with odd-length payload.
        let seg_v6 = Segment {
            src_ip: "2001:db8::1".parse().unwrap(),
            dst_ip: "2001:db8::2".parse().unwrap(),
            src_port: 50000,
            dst_port: 8443,
            seq: 99,
            ack: 201,
            flags: FLAG_PSH | FLAG_ACK,
            window: 1024,
            ttl: SIX_TTL,
            id: 0,
            label: 0xabcde,
            options: &[],
            payload: b"odd-len",
            whole_tcp: &[],
        };
        let wire_v6 = build_packet(&seg_v6).unwrap();
        let parsed_v6 = parse_packet(&wire_v6).unwrap();
        assert_eq!(parsed_v6.payload, b"odd-len");
        assert_eq!(parsed_v6.label, 0xabcde);
    }

    #[test]
    fn cut_splits_coalesced_tls_application_records() {
        let mut coalesced = Vec::new();
        for msg in [&b"first"[..], &b"second-record"[..], &b"third"[..]] {
            coalesced.extend_from_slice(&[0x17, 0x03, 0x03]);
            coalesced.extend_from_slice(&(msg.len() as u16).to_be_bytes());
            coalesced.extend_from_slice(msg);
        }
        let (first, rem1) = cut(&coalesced);
        assert_eq!(&first[5..], b"first");
        let (second, rem2) = cut(rem1);
        assert_eq!(&second[5..], b"second-record");
        let (third, rem3) = cut(rem2);
        assert_eq!(&third[5..], b"third");
        assert!(rem3.is_empty());

        // Non-TLS or single datagram returns whole slice untouched.
        assert_eq!(cut(b"plain-datagram"), (&b"plain-datagram"[..], &[][..]));
    }
}
