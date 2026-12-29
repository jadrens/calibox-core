//! IP + TCP header encoding, checksums and length framing.

use std::net::{IpAddr, SocketAddr};

use super::device::Outbound;
use super::fastopen::{COOKIE_OPTION_LEN, Tfo, parse_options};

const IPPROTO_TCP: u8 = 6;
/// Window scale of SYN and SYN-ACK: 65535 << 9, about 32 MiB.
pub(crate) const WINDOW_SCALE: u8 = 9;

pub(crate) const FIN: u8 = 0x01;
pub(crate) const SYN: u8 = 0x02;
pub(crate) const RST: u8 = 0x04;
pub(crate) const PSH: u8 = 0x08;
pub(crate) const ACK: u8 = 0x10;

/// Largest header: IPv6 (40) + TCP with SACK options (56).
const MAX_HEADER: usize = 40 + 20 + Sack::MAX_LEN;

const OPTION_SACK: u8 = 5;

pub(crate) const fn ip_header_len(v6: bool) -> usize {
    if v6 { 40 } else { 20 }
}

/// IP header, TCP header and `u16` length prefix around one inner packet.
#[cfg(target_os = "linux")]
pub(crate) const fn overhead(v6: bool) -> usize {
    ip_header_len(v6) + 20 + 2
}

/// The blocks of a selective acknowledgment (RFC 2018), the latest first.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct Sack {
    blocks: [(u32, u32); Sack::MAX_BLOCKS],
    count: usize,
}

impl Sack {
    pub(crate) const MAX_BLOCKS: usize = 4;
    /// Two NOPs, kind and length, and the blocks.
    pub(crate) const MAX_LEN: usize = 4 + 8 * Self::MAX_BLOCKS;

    pub(crate) fn blocks(&self) -> &[(u32, u32)] {
        &self.blocks[..self.count]
    }

    /// Ignored when there are [`Self::MAX_BLOCKS`] already.
    pub(crate) fn push(&mut self, start: u32, end: u32) {
        if let Some(block) = self.blocks.get_mut(self.count) {
            *block = (start, end);
            self.count += 1;
        }
    }

    fn encode(&self) -> ([u8; Self::MAX_LEN], usize) {
        let mut out = [0; Self::MAX_LEN];
        if self.count == 0 {
            return (out, 0);
        }
        let len = 8 * self.count;
        out[..4].copy_from_slice(&[1, 1, OPTION_SACK, 2 + len as u8]);
        for (to, (start, end)) in out[4..].chunks_exact_mut(8).zip(self.blocks()) {
            to[..4].copy_from_slice(&start.to_be_bytes());
            to[4..].copy_from_slice(&end.to_be_bytes());
        }
        (out, 4 + len)
    }

    fn parse(mut options: &[u8]) -> Self {
        let mut sack = Self::default();
        while let [kind, rest @ ..] = options {
            options = match (*kind, rest) {
                (0, _) => break,
                (1, _) => rest,
                (_, [len, ..]) if (2..=options.len()).contains(&usize::from(*len)) => {
                    let (option, rest) = options.split_at(usize::from(*len));
                    if *kind == OPTION_SACK {
                        for block in option[2..].chunks_exact(8) {
                            let [a, b, c, d, e, f, g, h] = *block else {
                                break;
                            };
                            let (start, end) = ([a, b, c, d], [e, f, g, h]);
                            sack.push(u32::from_be_bytes(start), u32::from_be_bytes(end));
                        }
                    }
                    rest
                }
                _ => break,
            };
        }
        sack
    }
}

/// Everything that varies between outgoing segments.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Header {
    pub(crate) src: SocketAddr,
    pub(crate) dst: SocketAddr,
    pub(crate) seq: u32,
    pub(crate) ack: u32,
    pub(crate) flags: u8,
    /// IPv4 identification.
    pub(crate) ip_id: u16,
    /// IPv6 flow label.
    pub(crate) flow_label: u32,
    /// Options, sent on SYN and SYN-ACK only.
    pub(crate) mss: u16,
    pub(crate) tfo: Tfo,
    /// Sent on all other segments.
    pub(crate) sack: Sack,
}

/// Encoded headers, to be sent in front of the inner packet.
pub(crate) struct Encoded {
    buf: [u8; MAX_HEADER],
    len: usize,
}

impl Encoded {
    pub(crate) fn as_slice(&self) -> &[u8] {
        &self.buf[..self.len]
    }
}

/// One's-complement sum over native-endian words. `data` must start at an even offset of the
/// checksummed range.
fn sum(data: &[u8], mut acc: u64) -> u64 {
    let mut words = data.chunks_exact(4);
    for w in &mut words {
        acc += u64::from(u32::from_ne_bytes([w[0], w[1], w[2], w[3]]));
    }
    let rest = words.remainder();
    let mut tail = [0u8; 4];
    tail[..rest.len()].copy_from_slice(rest);
    acc + u64::from(u32::from_ne_bytes(tail))
}

fn fold(mut acc: u64) -> u16 {
    while acc > 0xffff {
        acc = (acc & 0xffff) + (acc >> 16);
    }
    acc as u16
}

fn v6_octets(ip: IpAddr) -> [u8; 16] {
    match ip {
        IpAddr::V4(ip) => ip.to_ipv6_mapped().octets(),
        IpAddr::V6(ip) => ip.octets(),
    }
}

fn pseudo_sum(src: IpAddr, dst: IpAddr, tcp_len: usize) -> u64 {
    let acc = sum(&[0, 0, 0, IPPROTO_TCP], 0);
    let acc = sum(&(tcp_len as u32).to_be_bytes(), acc);
    match (src, dst) {
        (IpAddr::V4(s), IpAddr::V4(d)) => sum(&d.octets(), sum(&s.octets(), acc)),
        (s, d) => sum(&v6_octets(d), sum(&v6_octets(s), acc)),
    }
}

/// Options of a SYN or SYN-ACK: MSS, SACK permitted, three NOPs, window scale and Fast Open.
/// Without timestamps, because PAWS would drop reordered packets.
fn handshake_options(h: &Header) -> ([u8; 12 + COOKIE_OPTION_LEN], usize) {
    let [hi, lo] = h.mss.to_be_bytes();
    let mut out = [0; 12 + COOKIE_OPTION_LEN];
    out[..12].copy_from_slice(&[2, 4, hi, lo, 4, 2, 1, 1, 1, 3, 3, WINDOW_SCALE]);
    let (tfo, len) = h.tfo.encode();
    out[12..].copy_from_slice(&tfo);
    (out, 12 + len)
}

/// The options of any segment.
pub(crate) fn options(h: &Header) -> ([u8; Sack::MAX_LEN], usize) {
    if h.flags & SYN == 0 {
        return h.sack.encode();
    }
    let mut out = [0; Sack::MAX_LEN];
    let (options, len) = handshake_options(h);
    out[..len].copy_from_slice(&options[..len]);
    (out, len)
}

/// MSS, Fast Open and selective acknowledgment in the options of a received segment.
pub(crate) fn read_options(flags: u8, options: &[u8]) -> (Option<u16>, Tfo, Sack) {
    match flags & SYN {
        0 => (None, Tfo::None, Sack::parse(options)),
        _ => {
            let (mss, tfo) = parse_options(options);
            (mss, tfo, Sack::default())
        }
    }
}

/// Encode the headers, including the length prefix and the full TCP checksum. The IPv4 header
/// checksum is left to the kernel, which always writes it for header-included raw sockets.
#[inline]
pub(crate) fn encode(segment: &Outbound<'_>) -> Encoded {
    let (h, inner) = (&segment.header, segment.payload);
    let mut buf = [0u8; MAX_HEADER];
    let ip = ip_header_len(h.dst.is_ipv6());
    let (options, options_len) = options(h);
    let tcp_header = 20 + options_len;
    let prefix = if segment.framed { 2 } else { 0 };
    let tcp_len = tcp_header + prefix + inner.len();

    match (h.src.ip(), h.dst.ip()) {
        (IpAddr::V4(s), IpAddr::V4(d)) => {
            buf[0] = 0x45;
            buf[2..4].copy_from_slice(&((ip + tcp_len) as u16).to_be_bytes());
            buf[4..6].copy_from_slice(&h.ip_id.to_be_bytes());
            buf[6] = 0x40; // don't fragment
            buf[8] = 64;
            buf[9] = IPPROTO_TCP;
            buf[12..16].copy_from_slice(&s.octets());
            buf[16..20].copy_from_slice(&d.octets());
        }
        (s, d) => {
            buf[..4].copy_from_slice(&(0x6000_0000 | (h.flow_label & 0xf_ffff)).to_be_bytes());
            buf[4..6].copy_from_slice(&(tcp_len as u16).to_be_bytes());
            buf[6] = IPPROTO_TCP;
            buf[7] = 64;
            buf[8..24].copy_from_slice(&v6_octets(s));
            buf[24..40].copy_from_slice(&v6_octets(d));
        }
    }

    let end = ip + tcp_header + prefix;
    let tcp = &mut buf[ip..end];
    tcp[0..2].copy_from_slice(&h.src.port().to_be_bytes());
    tcp[2..4].copy_from_slice(&h.dst.port().to_be_bytes());
    tcp[4..8].copy_from_slice(&h.seq.to_be_bytes());
    tcp[8..12].copy_from_slice(&h.ack.to_be_bytes());
    tcp[12] = ((tcp_header / 4) as u8) << 4;
    tcp[13] = h.flags;
    tcp[14..16].copy_from_slice(&segment.window.to_be_bytes());
    tcp[20..tcp_header].copy_from_slice(&options[..options_len]);
    if prefix != 0 {
        tcp[tcp_header..].copy_from_slice(&(inner.len() as u16).to_be_bytes());
    }
    let acc = sum(inner, sum(tcp, pseudo_sum(h.src.ip(), h.dst.ip(), tcp_len)));
    tcp[16..18].copy_from_slice(&(!fold(acc)).to_ne_bytes());
    Encoded { buf, len: end }
}

/// Append a complete IP packet, for a device that does not fill in the IPv4 header checksum.
pub(crate) fn append_packet(out: &mut Vec<u8>, segment: &Outbound<'_>) {
    let head = encode(segment);
    let start = out.len();
    out.extend_from_slice(head.as_slice());
    out.extend_from_slice(segment.payload);
    if segment.header.dst.is_ipv4() {
        let checksum = !fold(sum(&out[start..start + 20], 0));
        out[start + 10..start + 12].copy_from_slice(&checksum.to_ne_bytes());
    }
}

/// Fields of a received TCP header.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Tcp {
    pub(crate) src_port: u16,
    pub(crate) dst_port: u16,
    pub(crate) seq: u32,
    pub(crate) ack: u32,
    pub(crate) flags: u8,
    pub(crate) header_len: usize,
    pub(crate) mss: Option<u16>,
    pub(crate) tfo: Tfo,
    pub(crate) sack: Sack,
}

pub(crate) fn parse_tcp(seg: &[u8]) -> Option<Tcp> {
    let h = seg.first_chunk::<20>()?;
    let header_len = usize::from(h[12] >> 4) * 4;
    if header_len < 20 || header_len > seg.len() {
        return None;
    }
    let (mss, tfo, sack) = read_options(h[13], &seg[20..header_len]);
    Some(Tcp {
        src_port: u16::from_be_bytes([h[0], h[1]]),
        dst_port: u16::from_be_bytes([h[2], h[3]]),
        seq: u32::from_be_bytes([h[4], h[5], h[6], h[7]]),
        ack: u32::from_be_bytes([h[8], h[9], h[10], h[11]]),
        flags: h[13],
        header_len,
        mss,
        tfo,
        sack,
    })
}

/// Source, destination and TCP offset of an IPv4 packet as a raw socket delivers it.
pub(crate) fn parse_ipv4(pkt: &[u8]) -> Option<(IpAddr, IpAddr, usize)> {
    let h = pkt.first_chunk::<20>()?;
    let len = usize::from(h[0] & 0x0f) * 4;
    if h[0] >> 4 != 4 || len < 20 || len > pkt.len() || h[9] != IPPROTO_TCP {
        return None;
    }
    let ip = |at: usize| IpAddr::from([h[at], h[at + 1], h[at + 2], h[at + 3]]);
    Some((ip(12), ip(16), len))
}

/// Source, destination and TCP segment of an IP packet.
pub(crate) fn parse_ip(pkt: &[u8]) -> Option<(IpAddr, IpAddr, &[u8])> {
    if pkt.first()? >> 4 == 4 {
        let (src, dst, at) = parse_ipv4(pkt)?;
        let total = usize::from(u16::from_be_bytes([pkt[2], pkt[3]]));
        return Some((src, dst, pkt.get(at..total)?));
    }
    let h = pkt.first_chunk::<40>()?;
    let ip = |at: usize| <[u8; 16]>::try_from(&h[at..at + 16]).ok().map(IpAddr::from);
    let len = usize::from(u16::from_be_bytes([h[4], h[5]]));
    (h[0] >> 4 == 6 && h[6] == IPPROTO_TCP).then_some(())?;
    Some((ip(8)?, ip(24)?, pkt.get(40..40 + len)?))
}

/// Verify the checksum of a segment that [`parse_tcp`] accepted.
///
/// Segments that never crossed a wire (loopback, veth, a VM's virtio NIC) and segments merged
/// by GRO carry only the pseudo-header sum, so that form is valid as well.
pub(crate) fn checksum_ok(src: IpAddr, dst: IpAddr, seg: &[u8]) -> bool {
    let pseudo = pseudo_sum(src, dst, seg.len());
    u16::from_ne_bytes([seg[16], seg[17]]) == fold(pseudo) || fold(sum(seg, pseudo)) == 0xffff
}

/// Split the next `[u16 length][packet]` frame off a segment payload.
///
/// Segments sent as one packet each may arrive merged, so a payload holds any number of frames.
/// Nothing after a malformed frame can be trusted; framing restarts with the next segment.
pub(crate) fn next_frame(payload: &[u8]) -> Option<(&[u8], &[u8])> {
    let (len, rest) = payload.split_first_chunk::<2>()?;
    let len = usize::from(u16::from_be_bytes(*len));
    if len == 0 {
        return None;
    }
    rest.split_at_checked(len)
}

#[cfg(test)]
mod tests {
    use etherparse::PacketBuilder;

    use super::*;

    fn packet(h: &Header, inner: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        append_packet(&mut out, &Outbound::packet(*h, inner));
        out
    }

    fn header(v6: bool, flags: u8) -> Header {
        let (src, dst) = if v6 {
            ("[fd00::1]:40000", "[fd00::2]:443")
        } else {
            ("10.0.0.1:40000", "10.0.0.2:443")
        };
        Header {
            src: src.parse().unwrap(),
            dst: dst.parse().unwrap(),
            seq: 0xfedc_ba98,
            ack: 0x0123_4567,
            flags,
            ip_id: 0,
            flow_label: 0,
            mss: if v6 { 1440 } else { 1460 },
            tfo: Tfo::None,
            sack: Sack::default(),
        }
    }

    /// The same segment from an independent encoder.
    fn reference(h: &Header, payload: &[u8]) -> Vec<u8> {
        let ip = match (h.src.ip(), h.dst.ip()) {
            (IpAddr::V4(s), IpAddr::V4(d)) => PacketBuilder::ipv4(s.octets(), d.octets(), 64),
            (IpAddr::V6(s), IpAddr::V6(d)) => PacketBuilder::ipv6(s.octets(), d.octets(), 64),
            _ => unreachable!(),
        };
        let mut tcp = ip.tcp(h.src.port(), h.dst.port(), h.seq, u16::MAX);
        if h.flags & SYN != 0 {
            let (options, len) = handshake_options(h);
            tcp = tcp.syn().options_raw(&options[..len]).unwrap();
        }
        if h.flags & ACK != 0 {
            tcp = tcp.ack(h.ack);
        }
        if h.flags & PSH != 0 {
            tcp = tcp.psh();
        }
        let mut out = Vec::new();
        tcp.write(&mut out, payload).unwrap();
        out
    }

    #[test]
    fn segments_match_an_independent_encoder() {
        for v6 in [false, true] {
            for flags in [SYN, SYN | ACK, ACK, PSH | ACK] {
                for len in [0usize, 1, 2, 3, 1399, 1400] {
                    if (flags & PSH != 0) == (len == 0) {
                        continue;
                    }
                    let inner: Vec<u8> = (0..len).map(|i| (i * 7 + 1) as u8).collect();
                    let framed = if len == 0 {
                        Vec::new()
                    } else {
                        [&(len as u16).to_be_bytes()[..], &inner].concat()
                    };
                    let mut h = header(v6, flags);
                    if flags & ACK == 0 {
                        h.ack = 0;
                    }
                    let ours = packet(&h, &inner);
                    assert_eq!(
                        ours,
                        reference(&h, &framed),
                        "v6={v6} flags={flags:#x} len={len}"
                    );
                    let (src, dst, tcp) = parse_ip(&ours).unwrap();
                    assert_eq!((src, dst), (h.src.ip(), h.dst.ip()));
                    let at = parse_tcp(tcp).unwrap().header_len;
                    assert_eq!(&tcp[at..], framed);
                    assert!(parse_ip(&ours[..ours.len() - 1]).is_none());
                }
            }
        }
    }

    #[test]
    fn a_syn_carries_the_cookie_and_framed_packets() {
        for v6 in [false, true] {
            for tfo in [Tfo::Request, Tfo::Cookie(*b"cookies!")] {
                let mut h = header(v6, SYN);
                (h.ack, h.tfo) = (0, tfo);
                let payload = b"\0\x03one\0\x05three";
                let ours = packet(&h, payload);
                assert_eq!(ours, reference(&h, payload));
                let (_, _, segment) = parse_ip(&ours).unwrap();
                let tcp = parse_tcp(segment).unwrap();
                assert_eq!((tcp.mss, tcp.tfo), (Some(h.mss), tfo));
                let (first, rest) = next_frame(&segment[tcp.header_len..]).unwrap();
                assert_eq!(first, b"one");
                assert_eq!(next_frame(rest), Some((&b"three"[..], &b""[..])));
            }
        }
    }

    #[test]
    fn selective_acknowledgments_round_trip() {
        for count in 0..=Sack::MAX_BLOCKS as u32 {
            let mut h = header(true, ACK);
            for i in 0..count {
                h.sack.push((i * 200).wrapping_sub(10), i * 200 + 90);
            }
            let ours = packet(&h, b"");
            let (options, len) = options(&h);
            let mut expected =
                PacketBuilder::ipv6(v6_octets(h.src.ip()), v6_octets(h.dst.ip()), 64)
                    .tcp(h.src.port(), h.dst.port(), h.seq, u16::MAX)
                    .ack(h.ack);
            expected = expected.options_raw(&options[..len]).unwrap();
            let mut reference = Vec::new();
            expected.write(&mut reference, b"").unwrap();
            assert_eq!(ours, reference);
            let tcp = parse_tcp(&ours[40..]).unwrap();
            assert_eq!((tcp.sack, tcp.header_len), (h.sack, 20 + len));
        }
        for broken in [
            &[5][..],
            &[5, 0],
            &[5, 1],
            &[5, 10, 1],
            &[1, 1, 5, 9, 0, 0, 0, 0, 0, 0, 0],
        ] {
            assert_eq!(Sack::parse(broken), Sack::default());
        }
    }

    #[test]
    fn checksum_accepts_full_and_partial_and_rejects_corruption() {
        for v6 in [false, true] {
            for len in [1usize, 2, 3, 64, 1401, 30_001] {
                let h = header(v6, PSH | ACK);
                let inner: Vec<u8> = (0..len).map(|i| (i ^ (i >> 3)) as u8).collect();
                let mut seg = packet(&h, &inner)[ip_header_len(v6)..].to_vec();
                let ok = |seg: &[u8]| checksum_ok(h.src.ip(), h.dst.ip(), seg);
                assert!(ok(&seg));
                *seg.last_mut().unwrap() ^= 0x40;
                assert!(!ok(&seg));
                // CHECKSUM_PARTIAL: only the pseudo header is summed so far.
                let partial = fold(pseudo_sum(h.src.ip(), h.dst.ip(), seg.len()));
                seg[16..18].copy_from_slice(&partial.to_ne_bytes());
                assert!(ok(&seg));
            }
        }
    }

    #[test]
    fn headers_round_trip_and_reject_bad_lengths() {
        let h = header(false, PSH | ACK);
        let pkt = packet(&h, b"payload");
        let (src, dst, off) = parse_ipv4(&pkt).unwrap();
        assert_eq!((src, dst, off), (h.src.ip(), h.dst.ip(), 20));
        let tcp = parse_tcp(&pkt[off..]).unwrap();
        assert_eq!((tcp.src_port, tcp.dst_port), (40000, 443));
        assert_eq!((tcp.seq, tcp.ack, tcp.flags), (h.seq, h.ack, PSH | ACK));
        assert_eq!(&pkt[off + tcp.header_len + 2..], b"payload");

        assert!(parse_ipv4(&pkt[..19]).is_none());
        assert!(parse_tcp(&pkt[off..off + 19]).is_none());
        let mut bad = pkt[off..].to_vec();
        bad[12] = 4 << 4; // header shorter than 20 bytes
        assert!(parse_tcp(&bad).is_none());
        bad[12] = 15 << 4; // options longer than the segment
        assert!(parse_tcp(&bad).is_none());
    }

    #[test]
    fn merged_segments_split_into_frames_and_garbage_stops() {
        let mut payload = Vec::new();
        for f in [&b"one"[..], b"three", b"x"] {
            payload.extend_from_slice(&(f.len() as u16).to_be_bytes());
            payload.extend_from_slice(f);
        }
        let mut rest = &payload[..];
        let mut got = Vec::new();
        while let Some((frame, tail)) = next_frame(rest) {
            got.push(frame);
            rest = tail;
        }
        assert_eq!(got, [&b"one"[..], b"three", b"x"]);
        assert!(rest.is_empty());
        for bad in [&[][..], &[0], &[0, 0, 1], &[0, 4, 1, 2, 3]] {
            assert!(next_frame(bad).is_none());
        }
    }
}
