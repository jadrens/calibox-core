// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

//! Packet and frame wire encoding for the tsubasa stream layer.
//!
//! Uses Go's unsigned LEB128 varint (`encoding/binary.Uvarint`), NOT QUIC 2-bit-prefix varints.
//!
//! Packet layout:
//! ```text
//! packet = [ 0x00 | n uv | report[n] ] [ pn uv | below uv | frame... ]
//! report = TALLY | GONE
//! ```

use super::tally::{Tally, read_tally};

pub const F_STREAM: u8 = 0x01;
pub const F_MAX_DATA: u8 = 0x03;
pub const F_RESET: u8 = 0x04;
pub const F_OPEN: u8 = 0x05;
pub const F_PING: u8 = 0x06;
pub const F_REPAIR: u8 = 0x07;
pub const F_ACK_FREQ: u8 = 0x09;
pub const F_DATAGRAM: u8 = 0x0A;
pub const F_MEMBER: u8 = 0x0B;
pub const F_SEEN: u8 = 0x0C;
pub const F_TALLY: u8 = 0x0D;
pub const F_WINDOWS: u8 = 0x0E;
pub const F_GONE: u8 = 0x0F;
/// Goes behind a `TALLY`, to peers that read it (`CAP_DATAGRAM_STRIPES`, `CAP_312`).
pub const F_AGAIN: u8 = 0x12;

pub const FLAG_FIN: u8 = 0x01;

/// Maximum header overhead of a `STREAM` frame beyond its payload.
pub const STREAM_FRAME_OVERHEAD: usize = 1 + 1 + 10 + 10 + 10;

/// Maximum size of a trailing `MEMBER` frame.
pub const MEMBER_ROOM: usize = 1 + 2 + 3;

pub const ERR_SHORT: &str = "stream: frame truncated";
pub const ERR_WRONG_PART: &str = "stream: a frame in the wrong part of its packet";
pub const ERR_UNKNOWN_FRAME: &str = "stream: unknown frame type";

/// Appends a Go-compatible unsigned LEB128 varint.
#[inline]
pub fn put_uv(b: &mut Vec<u8>, mut v: u64) {
    while v >= 0x80 {
        b.push((v as u8) | 0x80);
        v >>= 7;
    }
    b.push(v as u8);
}

/// Reads a Go-compatible unsigned LEB128 varint.
///
/// Returns `Some((value, bytes_consumed))`, or `None` on truncation or overflow (> 64 bits).
#[inline]
pub fn read_uv(b: &[u8]) -> Option<(u64, usize)> {
    let mut x: u64 = 0;
    let mut s: u32 = 0;
    for (i, &byte) in b.iter().enumerate() {
        if i == 10 {
            return None;
        }
        if byte < 0x80 {
            if i == 9 && byte > 1 {
                return None; // overflow
            }
            return Some((x | ((byte as u64) << s), i + 1));
        }
        x |= ((byte & 0x7f) as u64) << s;
        s += 7;
    }
    None
}

/// Returns the encoded byte length of `v` as an unsigned LEB128 varint.
#[inline]
pub fn uv_len(mut v: u64) -> usize {
    let mut n = 1;
    while v >= 0x80 {
        v >>= 7;
        n += 1;
    }
    n
}

/// Slice reader for decoding frames.
pub struct Reader<'a> {
    pub b: &'a [u8],
    pub err: Option<&'static str>,
}

impl<'a> Reader<'a> {
    pub fn new(b: &'a [u8]) -> Self {
        Self { b, err: None }
    }

    pub fn uv(&mut self) -> u64 {
        if self.err.is_some() {
            return 0;
        }
        match read_uv(self.b) {
            Some((v, n)) => {
                self.b = &self.b[n..];
                v
            }
            None => {
                self.err = Some(ERR_SHORT);
                0
            }
        }
    }

    pub fn byte(&mut self) -> u8 {
        if self.err.is_some() || self.b.is_empty() {
            self.err = Some(ERR_SHORT);
            return 0;
        }
        let v = self.b[0];
        self.b = &self.b[1..];
        v
    }

    pub fn bytes(&mut self, n: usize) -> &'a [u8] {
        if self.err.is_some() || self.b.len() < n {
            self.err = Some(ERR_SHORT);
            return &[];
        }
        let (head, tail) = self.b.split_at(n);
        self.b = tail;
        head
    }
}

/// One parsed frame. `data` and `addr` borrow from the packet buffer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Frame<'a> {
    pub typ: u8,
    pub id: u64,
    pub off: u64,
    pub fin: bool,
    pub data: &'a [u8],
    pub max: u64,
    pub code: u8,
    pub addr: &'a str,
    pub seed: u32,
    pub tally: Option<Tally>,
}

impl<'a> Frame<'a> {
    fn new(typ: u8) -> Self {
        Self {
            typ,
            id: 0,
            off: 0,
            fin: false,
            data: &[],
            max: 0,
            code: 0,
            addr: "",
            seed: 0,
            tally: None,
        }
    }
}

/// Appends a `STREAM` frame header for `n` bytes to follow.
pub fn append_stream_header(b: &mut Vec<u8>, id: u64, off: u64, n: u64, fin: bool) {
    let flags = if fin { FLAG_FIN } else { 0 };
    b.push(F_STREAM);
    b.push(flags);
    put_uv(b, id);
    put_uv(b, off);
    put_uv(b, n);
}

/// Appends a complete `STREAM` frame.
pub fn append_stream(b: &mut Vec<u8>, id: u64, off: u64, data: &[u8], fin: bool) {
    append_stream_header(b, id, off, data.len() as u64, fin);
    b.extend_from_slice(data);
}

/// Appends a `REPAIR` frame.
pub fn append_repair(b: &mut Vec<u8>, first: u64, span: u64, k: usize, seed: u32, coded: &[u8]) {
    b.push(F_REPAIR);
    put_uv(b, first);
    put_uv(b, span);
    put_uv(b, k as u64);
    b.extend_from_slice(&seed.to_be_bytes());
    put_uv(b, coded.len() as u64);
    b.extend_from_slice(coded);
}

/// Appends a `MEMBER` frame.
pub fn append_member(b: &mut Vec<u8>, index: usize, off: u64) {
    b.push(F_MEMBER);
    put_uv(b, index as u64);
    put_uv(b, off);
}

/// Appends a `DATAGRAM` frame.
pub fn append_datagram(b: &mut Vec<u8>, id: u64, data: &[u8]) {
    b.push(F_DATAGRAM);
    put_uv(b, id);
    put_uv(b, data.len() as u64);
    b.extend_from_slice(data);
}

/// Appends an `OPEN` frame.
pub fn append_open(b: &mut Vec<u8>, id: u64, addr: &str) {
    b.push(F_OPEN);
    put_uv(b, id);
    b.push(addr.len() as u8);
    b.extend_from_slice(addr.as_bytes());
}

/// Appends a `WINDOWS` frame.
pub fn append_windows(b: &mut Vec<u8>, stream_win: u64, conn_win: u64) {
    b.push(F_WINDOWS);
    put_uv(b, stream_win);
    put_uv(b, conn_win);
}

/// Appends a `MAXDATA` frame.
pub fn append_max_data(b: &mut Vec<u8>, id: u64, max: u64) {
    b.push(F_MAX_DATA);
    put_uv(b, id);
    put_uv(b, max);
}

/// Appends an `ACK_FREQ` frame.
pub fn append_ack_freq(b: &mut Vec<u8>, seq: u64, every: u64, delay_us: u64) {
    b.push(F_ACK_FREQ);
    put_uv(b, seq);
    put_uv(b, every);
    put_uv(b, delay_us);
}

/// Appends a `RESET` frame.
pub fn append_reset(b: &mut Vec<u8>, id: u64, code: u8) {
    b.push(F_RESET);
    put_uv(b, id);
    b.push(code);
}

/// Writes the optional report prefix (`0x00 | len uv | reports`) into `b`.
pub fn append_report_part(b: &mut Vec<u8>, reports: &[u8]) {
    if reports.is_empty() {
        return;
    }
    b.push(0x00);
    put_uv(b, reports.len() as u64);
    b.extend_from_slice(reports);
}

/// Returns the packet bytes without the leading report prefix (its own content).
/// Returns an empty slice for a reports-only or malformed packet.
pub fn own_part(p: &[u8]) -> &[u8] {
    if p.is_empty() || p[0] != 0 {
        return p;
    }
    let Some((n, consumed)) = read_uv(&p[1..]) else {
        return &[];
    };
    let rest = &p[1 + consumed..];
    if n > rest.len() as u64 {
        return &[];
    }
    &rest[n as usize..]
}

/// Returns true if `typ` is a report frame (`TALLY` or `GONE`).
#[inline]
pub fn is_report(typ: u8) -> bool {
    typ == F_TALLY || typ == F_GONE
}

/// Result of parsing a single stream-layer packet.
pub struct ParsedPacket<'a> {
    pub pn: u64,
    pub below: u64,
    pub frames: Vec<Frame<'a>>,
}

/// Parses a packet into `(pn, below, frames)`.
///
/// For reports-only packets, `pn == 0` and `below == 0`.
pub fn parse_packet<'a>(p: &'a [u8]) -> Result<ParsedPacket<'a>, &'static str> {
    let mut r = Reader::new(p);
    let mut out = Vec::with_capacity(4);
    if !p.is_empty() && p[0] == 0 {
        r.byte();
        let n = r.uv();
        if r.err.is_some() || n > r.b.len() as u64 {
            return Err(ERR_SHORT);
        }
        let report_bytes = r.bytes(n as usize);
        let mut rr = Reader::new(report_bytes);
        parse_frames(&mut rr, &mut out, true)?;
        if r.b.is_empty() {
            return Ok(ParsedPacket {
                pn: 0,
                below: 0,
                frames: out,
            });
        }
    }
    let pn = r.uv();
    let below = r.uv();
    if r.err.is_some() || pn == 0 || pn == u64::MAX {
        return Err(ERR_SHORT);
    }
    parse_frames(&mut r, &mut out, false)?;
    Ok(ParsedPacket {
        pn,
        below,
        frames: out,
    })
}

/// Reads frames to the end of `r` and appends them to `out`.
pub fn parse_frames<'a>(
    r: &mut Reader<'a>,
    out: &mut Vec<Frame<'a>>,
    reports: bool,
) -> Result<(), &'static str> {
    while !r.b.is_empty() && r.err.is_none() {
        let typ = r.byte();
        if is_report(typ) != reports {
            return Err(ERR_WRONG_PART);
        }
        let mut f = Frame::new(typ);
        match typ {
            F_STREAM => {
                let flags = r.byte();
                f.fin = (flags & FLAG_FIN) != 0;
                f.id = r.uv();
                f.off = r.uv();
                let n = r.uv();
                if r.err.is_some() || n > r.b.len() as u64 {
                    return Err(ERR_SHORT);
                }
                f.data = r.bytes(n as usize);
            }
            F_MAX_DATA | F_WINDOWS => {
                f.id = r.uv();
                f.max = r.uv();
            }
            F_RESET => {
                f.id = r.uv();
                f.code = r.byte();
            }
            F_OPEN => {
                f.id = r.uv();
                let n = r.byte() as usize;
                let bytes = r.bytes(n);
                if r.err.is_some() {
                    return Err(ERR_SHORT);
                }
                f.addr = std::str::from_utf8(bytes).map_err(|_| ERR_SHORT)?;
            }
            F_PING | F_GONE => {}
            F_TALLY => match read_tally(r) {
                Some(t) => f.tally = Some(t),
                None => return Err(ERR_SHORT),
            },
            F_ACK_FREQ => {
                f.id = r.uv();
                f.max = r.uv();
                f.off = r.uv();
            }
            F_DATAGRAM => {
                f.id = r.uv();
                let n = r.uv();
                if r.err.is_some() || n > r.b.len() as u64 {
                    return Err(ERR_SHORT);
                }
                f.data = r.bytes(n as usize);
            }
            F_MEMBER => {
                f.id = r.uv();
                f.off = r.uv();
            }
            F_REPAIR => {
                f.off = r.uv();
                f.max = r.uv();
                f.id = r.uv();
                let sb = r.bytes(4);
                if r.err.is_none() {
                    f.seed = u32::from_be_bytes([sb[0], sb[1], sb[2], sb[3]]);
                }
                let n = r.uv();
                if r.err.is_some() || n > (1 << 16) || n > r.b.len() as u64 {
                    return Err(ERR_SHORT);
                }
                f.data = r.bytes(n as usize);
            }
            _ => return Err(ERR_UNKNOWN_FRAME),
        }
        if let Some(e) = r.err {
            return Err(e);
        }
        out.push(f);
    }
    if let Some(e) = r.err { Err(e) } else { Ok(()) }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::stream::tally::{HeldStripe, append_tally};

    #[test]
    fn uvarint_round_trip() {
        let values = [
            0u64,
            1,
            0x7f,
            0x80,
            0x3fff,
            0x4000,
            (1 << 21) - 1,
            1 << 21,
            u32::MAX as u64,
            u64::MAX,
        ];
        for &v in &values {
            let mut buf = Vec::new();
            put_uv(&mut buf, v);
            assert_eq!(buf.len(), uv_len(v), "uv_len mismatch for {v}");
            let (got, n) = read_uv(&buf).expect("read_uv failed");
            assert_eq!(got, v);
            assert_eq!(n, buf.len());
        }
        // Truncated
        assert!(read_uv(&[0x80]).is_none());
        // Overflow (10th byte > 1)
        let mut bad = [0x80u8; 10];
        bad[9] = 0x02;
        assert!(read_uv(&bad).is_none());
    }

    #[test]
    fn packet_and_frames_round_trip() {
        let t = Tally {
            largest: 100,
            settled: 90,
            next: 85,
            stripes: vec![
                HeldStripe {
                    first: 80,
                    whole: false,
                    packets: 12,
                    repairs: 3,
                },
                HeldStripe {
                    first: 95,
                    whole: true,
                    packets: 0,
                    repairs: 0,
                },
            ],
            more: true,
        };
        let mut reports = Vec::new();
        append_tally(&mut reports, &t);

        let mut pkt = Vec::new();
        append_report_part(&mut pkt, &reports);
        let own_start = pkt.len();
        put_uv(&mut pkt, 101); // pn
        put_uv(&mut pkt, 21); // below
        append_windows(&mut pkt, 8 << 20, 32 << 20);
        append_open(&mut pkt, 1, "example.com:443");
        append_stream(&mut pkt, 1, 0, b"hello world", true);
        append_max_data(&mut pkt, 0, 64 << 20);
        append_ack_freq(&mut pkt, 2, 4, 2500);
        append_datagram(&mut pkt, 3, b"udp!");
        append_reset(&mut pkt, 5, 4);
        pkt.push(F_PING);
        append_repair(&mut pkt, 80, 10, 5, 0xdead_beef, &[1, 2, 3, 4]);
        append_member(&mut pkt, 7, 21);

        assert_eq!(own_part(&pkt), &pkt[own_start..]);

        let parsed = parse_packet(&pkt).expect("parse_packet failed");
        assert_eq!(parsed.pn, 101);
        assert_eq!(parsed.below, 21);
        assert_eq!(parsed.frames.len(), 11);

        let got_t = parsed.frames[0].tally.as_ref().expect("tally frame");
        assert_eq!(got_t.largest, 100);
        assert_eq!(got_t.settled, 90);
        assert_eq!(got_t.next, 85);
        assert!(got_t.more);
        assert_eq!(got_t.stripes.len(), 2);
        assert_eq!(got_t.stripes[0].first, 80);
        assert!(!got_t.stripes[0].whole);
        assert_eq!(got_t.stripes[0].packets, 12);
        assert_eq!(got_t.stripes[0].repairs, 3);
        assert_eq!(got_t.stripes[1].first, 95);
        assert!(got_t.stripes[1].whole);

        assert_eq!(parsed.frames[1].typ, F_WINDOWS);
        assert_eq!(parsed.frames[1].id, 8 << 20);
        assert_eq!(parsed.frames[1].max, 32 << 20);

        assert_eq!(parsed.frames[2].typ, F_OPEN);
        assert_eq!(parsed.frames[2].id, 1);
        assert_eq!(parsed.frames[2].addr, "example.com:443");

        assert_eq!(parsed.frames[3].typ, F_STREAM);
        assert_eq!(parsed.frames[3].id, 1);
        assert_eq!(parsed.frames[3].off, 0);
        assert_eq!(parsed.frames[3].data, b"hello world");
        assert!(parsed.frames[3].fin);

        assert_eq!(parsed.frames[4].typ, F_MAX_DATA);
        assert_eq!(parsed.frames[5].typ, F_ACK_FREQ);
        assert_eq!(parsed.frames[5].id, 2);
        assert_eq!(parsed.frames[5].max, 4);
        assert_eq!(parsed.frames[5].off, 2500);

        assert_eq!(parsed.frames[6].typ, F_DATAGRAM);
        assert_eq!(parsed.frames[6].id, 3);
        assert_eq!(parsed.frames[6].data, b"udp!");

        assert_eq!(parsed.frames[7].typ, F_RESET);
        assert_eq!(parsed.frames[7].id, 5);
        assert_eq!(parsed.frames[7].code, 4);

        assert_eq!(parsed.frames[8].typ, F_PING);

        assert_eq!(parsed.frames[9].typ, F_REPAIR);
        assert_eq!(parsed.frames[9].off, 80);
        assert_eq!(parsed.frames[9].max, 10);
        assert_eq!(parsed.frames[9].id, 5);
        assert_eq!(parsed.frames[9].seed, 0xdead_beef);
        assert_eq!(parsed.frames[9].data, &[1, 2, 3, 4]);

        assert_eq!(parsed.frames[10].typ, F_MEMBER);
        assert_eq!(parsed.frames[10].id, 7);
        assert_eq!(parsed.frames[10].off, 21);
    }

    #[test]
    fn reports_only_packet() {
        let mut pkt = Vec::new();
        append_report_part(&mut pkt, &[F_GONE]);
        assert!(own_part(&pkt).is_empty());
        let parsed = parse_packet(&pkt).expect("parse reports-only");
        assert_eq!(parsed.pn, 0);
        assert_eq!(parsed.below, 0);
        assert_eq!(parsed.frames.len(), 1);
        assert_eq!(parsed.frames[0].typ, F_GONE);
    }

    #[test]
    fn wrong_part_rejected() {
        let mut pkt = Vec::new();
        append_report_part(&mut pkt, &[F_PING]);
        assert!(parse_packet(&pkt).is_err());

        let mut pkt2 = Vec::new();
        put_uv(&mut pkt2, 1);
        put_uv(&mut pkt2, 0);
        pkt2.push(F_GONE);
        assert!(parse_packet(&pkt2).is_err());
    }

    #[test]
    fn repair_frame_length_bounds() {
        let mut pkt = Vec::new();
        put_uv(&mut pkt, 1);
        put_uv(&mut pkt, 0);
        pkt.push(F_REPAIR);
        put_uv(&mut pkt, 1);
        put_uv(&mut pkt, 1);
        put_uv(&mut pkt, 1);
        pkt.extend_from_slice(&0x1234_5678u32.to_be_bytes());
        put_uv(&mut pkt, (1 << 16) + 1);
        pkt.resize(pkt.len() + (1 << 16) + 1, F_PING);
        assert!(parse_packet(&pkt).is_err());
    }

    #[test]
    fn packet_number_bounds() {
        let mut pkt = Vec::new();
        put_uv(&mut pkt, u64::MAX);
        put_uv(&mut pkt, 0);
        pkt.push(F_PING);
        assert!(parse_packet(&pkt).is_err());
    }
}
