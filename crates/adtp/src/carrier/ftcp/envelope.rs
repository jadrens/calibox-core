//! Segments as a kernel driver and `calibox` hand them to each other: UDP datagrams that begin with
//! what the TCP header needs. Both headers together are as long as a TCP header.

use super::fastopen::{Tfo, parse_options};
use super::segment::{Header, SYN, Tcp, handshake_options};

/// Marks a datagram for the driver, in the byte with the header length. Without it, two
/// ends whose drivers do nothing would understand each other, in plain sight as UDP.
pub(crate) const TO_CONVERT: u8 = 0x80;

/// The datagram that the driver turns into this segment. The payload of a SYN brings its
/// own length prefixes.
pub(crate) fn datagram(h: &Header, inner: &[u8]) -> Vec<u8> {
    datagram_inner(h, inner, true)
}

/// Like [`datagram`], without prepending a 2-byte length prefix (`raw_payload` already carries
/// raw TCP stream / TLS record bytes).
pub(crate) fn datagram_raw(h: &Header, raw_payload: &[u8]) -> Vec<u8> {
    datagram_inner(h, raw_payload, false)
}

fn datagram_inner(h: &Header, inner: &[u8], with_len_prefix: bool) -> Vec<u8> {
    let syn = h.flags & SYN != 0;
    let (options, options_len) = if syn {
        handshake_options(h)
    } else {
        ([0; 24], 0)
    };
    let mut out = Vec::with_capacity(12 + options_len + 2 + inner.len());
    out.extend_from_slice(&[b'M', b'M', TO_CONVERT | (20 + options_len as u8), h.flags]);
    out.extend_from_slice(&h.seq.to_be_bytes());
    out.extend_from_slice(&h.ack.to_be_bytes());
    out.extend_from_slice(&options[..options_len]);
    if with_len_prefix && !inner.is_empty() && !syn {
        out.extend_from_slice(&(inner.len() as u16).to_be_bytes());
    }
    out.extend_from_slice(inner);
    out
}

/// The TCP header and the payload that the driver put into a datagram.
pub(crate) fn parse_datagram(data: &[u8], src_port: u16, dst_port: u16) -> Option<(Tcp, &[u8])> {
    let h = data
        .first_chunk::<12>()
        .filter(|h| h.starts_with(b"MM") && h[2] & TO_CONVERT == 0)?;
    let header_len = usize::from(h[2]).max(20);
    let (mss, tfo) = match h[3] & SYN {
        0 => (None, Tfo::None),
        _ => parse_options(data.get(12..header_len - 8)?),
    };
    let tcp = Tcp {
        src_port,
        dst_port,
        seq: u32::from_be_bytes([h[4], h[5], h[6], h[7]]),
        ack: u32::from_be_bytes([h[8], h[9], h[10], h[11]]),
        flags: h[3],
        header_len,
        mss,
        tfo,
    };
    Some((tcp, data.get(header_len - 8..)?))
}
