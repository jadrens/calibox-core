//! Bounded IPv4 and IPv6 fragment reassembly and outbound MTU fragmentation.
use std::{
    collections::HashMap,
    net::{Ipv4Addr, Ipv6Addr},
    sync::atomic::{AtomicU32, Ordering},
    time::{Duration, Instant},
};

use anyhow::{Result, bail};
use etherparse::{IpNumber, IpSlice, Ipv4Header, Ipv6FragmentHeader, Ipv6Header, Ipv6HeaderSlice};

const MAX_BUFFERS: usize = 256;
const MAX_PAYLOAD: usize = 65535;
const FRAG_TIMEOUT: Duration = Duration::from_secs(30);

static FRAG_ID: AtomicU32 = AtomicU32::new(1);

#[derive(Clone, Copy, Debug, Hash, Eq, PartialEq)]
enum FragKey {
    V4 {
        src: Ipv4Addr,
        dst: Ipv4Addr,
        id: u16,
        proto: u8,
    },
    V6 {
        src: Ipv6Addr,
        dst: Ipv6Addr,
        id: u32,
    },
}

struct ReassemblyBuffer {
    created: Instant,
    header_v4: Option<Ipv4Header>,
    header_v6: Option<(Ipv6Header, IpNumber)>,
    total_len: Option<usize>,
    data: Vec<u8>,
    /// Merged non-overlapping half-open byte intervals `[start, end)` received so far.
    intervals: Vec<(usize, usize)>,
}

impl ReassemblyBuffer {
    fn new(now: Instant) -> Self {
        Self {
            created: now,
            header_v4: None,
            header_v6: None,
            total_len: None,
            data: Vec::new(),
            intervals: Vec::new(),
        }
    }

    fn insert(&mut self, offset: usize, chunk: &[u8], more_fragments: bool) -> bool {
        if chunk.is_empty() && more_fragments {
            return false;
        }
        if more_fragments && !chunk.len().is_multiple_of(8) {
            return false;
        }
        let Some(end) = offset.checked_add(chunk.len()) else {
            return false;
        };
        if end > MAX_PAYLOAD {
            return false;
        }
        if !more_fragments {
            if let Some(prev) = self.total_len
                && prev != end
            {
                return false;
            }
            self.total_len = Some(end);
        } else if let Some(total) = self.total_len
            && end > total
        {
            return false;
        }

        if end > self.data.len() {
            self.data.resize(end, 0);
        }
        self.data[offset..end].copy_from_slice(chunk);

        if offset < end {
            self.intervals.push((offset, end));
            self.intervals.sort_unstable_by_key(|&(s, _)| s);
            let mut merged: Vec<(usize, usize)> = Vec::with_capacity(self.intervals.len());
            for (s, e) in self.intervals.drain(..) {
                if let Some(last) = merged.last_mut()
                    && s <= last.1
                {
                    last.1 = last.1.max(e);
                    continue;
                }
                merged.push((s, e));
            }
            self.intervals = merged;
        }
        true
    }

    fn is_complete(&self) -> bool {
        let Some(total) = self.total_len else {
            return false;
        };
        if self.header_v4.is_none() && self.header_v6.is_none() {
            return false;
        }
        if total == 0 {
            return true;
        }
        self.intervals.len() == 1 && self.intervals[0] == (0, total)
    }

    fn finish(self) -> Option<Vec<u8>> {
        let total = self.total_len?;
        if let Some(mut hdr) = self.header_v4 {
            hdr.more_fragments = false;
            hdr.fragment_offset = etherparse::IpFragOffset::ZERO;
            hdr.set_payload_len(total).ok()?;
            let mut out = Vec::with_capacity(hdr.header_len() + total);
            hdr.write(&mut out).ok()?;
            out.extend_from_slice(&self.data[..total]);
            return Some(out);
        }
        if let Some((mut hdr, next)) = self.header_v6 {
            let payload_len = u16::try_from(total).ok()?;
            hdr.payload_length = payload_len;
            hdr.next_header = next;
            let mut out = Vec::with_capacity(Ipv6Header::LEN + total);
            hdr.write(&mut out).ok()?;
            out.extend_from_slice(&self.data[..total]);
            return Some(out);
        }
        None
    }
}

#[derive(Default)]
pub(crate) struct Reassembler {
    buffers: HashMap<FragKey, ReassemblyBuffer>,
}

impl Reassembler {
    pub(crate) fn expire(&mut self, now: Instant) {
        self.buffers
            .retain(|_, buf| now.duration_since(buf.created) < FRAG_TIMEOUT);
    }

    fn ensure_capacity(&mut self, now: Instant) {
        if self.buffers.len() < MAX_BUFFERS {
            return;
        }
        self.expire(now);
        if self.buffers.len() >= MAX_BUFFERS
            && let Some(oldest) = self
                .buffers
                .iter()
                .min_by_key(|(_, b)| b.created)
                .map(|(k, _)| *k)
        {
            self.buffers.remove(&oldest);
        }
    }

    /// Processes an IP fragment. Returns `Some(reassembled_packet)` once all
    /// fragments have arrived, or `None` if more fragments are still pending
    /// (or the fragment was malformed).
    pub(crate) fn push(&mut self, bytes: &[u8], now: Instant) -> Option<Vec<u8>> {
        let ip = IpSlice::from_slice(bytes).ok()?;
        match ip {
            IpSlice::Ipv4(v4) => {
                let hdr = v4.header();
                let more = hdr.more_fragments();
                let offset = usize::from(hdr.fragments_offset().value()) * 8;
                if !more && offset == 0 {
                    return Some(bytes.to_vec());
                }
                let key = FragKey::V4 {
                    src: hdr.source_addr(),
                    dst: hdr.destination_addr(),
                    id: hdr.identification(),
                    proto: hdr.protocol().0,
                };
                if !self.buffers.contains_key(&key) {
                    self.ensure_capacity(now);
                }
                let entry = self
                    .buffers
                    .entry(key)
                    .or_insert_with(|| ReassemblyBuffer::new(now));
                if offset == 0 {
                    entry.header_v4 = Some(hdr.to_header());
                }
                if !entry.insert(offset, v4.payload().payload, more) {
                    self.buffers.remove(&key);
                    return None;
                }
                if entry.is_complete() {
                    let buf = self.buffers.remove(&key)?;
                    buf.finish()
                } else {
                    None
                }
            }
            IpSlice::Ipv6(v6) => {
                let frag = v6
                    .extensions()
                    .clone()
                    .into_iter()
                    .find_map(|ext| match ext {
                        etherparse::Ipv6ExtensionSlice::Fragment(f) => Some(f),
                        _ => None,
                    })?;
                let more = frag.more_fragments();
                let offset = usize::from(frag.fragment_offset().value()) * 8;
                let hdr = v6.header();
                if !more && offset == 0 {
                    let mut out_hdr = hdr.to_header();
                    out_hdr.next_header = frag.next_header();
                    let payload = v6.payload().payload;
                    out_hdr.payload_length = u16::try_from(payload.len()).ok()?;
                    let mut out = Vec::with_capacity(Ipv6Header::LEN + payload.len());
                    out_hdr.write(&mut out).ok()?;
                    out.extend_from_slice(payload);
                    return Some(out);
                }
                let key = FragKey::V6 {
                    src: hdr.source_addr(),
                    dst: hdr.destination_addr(),
                    id: frag.identification(),
                };
                if !self.buffers.contains_key(&key) {
                    self.ensure_capacity(now);
                }
                let entry = self
                    .buffers
                    .entry(key)
                    .or_insert_with(|| ReassemblyBuffer::new(now));
                if offset == 0 {
                    entry.header_v6 = Some((hdr.to_header(), frag.next_header()));
                }
                if !entry.insert(offset, v6.payload().payload, more) {
                    self.buffers.remove(&key);
                    return None;
                }
                if entry.is_complete() {
                    let buf = self.buffers.remove(&key)?;
                    buf.finish()
                } else {
                    None
                }
            }
        }
    }
}

/// Splits an outbound IP packet into MTU-sized fragments if it exceeds `mtu`.
pub(crate) fn fragment_if_needed(packet: Vec<u8>, mtu: u16) -> Result<Vec<Vec<u8>>> {
    let mtu = usize::from(mtu);
    if packet.len() <= mtu {
        return Ok(vec![packet]);
    }
    let ip = IpSlice::from_slice(&packet)?;
    match ip {
        IpSlice::Ipv4(v4) => {
            let base = v4.header().to_header();
            let hlen = base.header_len();
            if mtu < hlen + 8 {
                bail!("MTU too small for IPv4 fragmentation");
            }
            let max_chunk = ((mtu - hlen) / 8) * 8;
            let payload = v4.payload().payload;
            let id = if base.identification != 0 {
                base.identification
            } else {
                (FRAG_ID.fetch_add(1, Ordering::Relaxed) & 0xffff) as u16
            };
            let mut out = Vec::new();
            let mut offset = 0;
            while offset < payload.len() {
                let end = (offset + max_chunk).min(payload.len());
                let more = end < payload.len();
                let mut hdr = base.clone();
                hdr.identification = id;
                hdr.dont_fragment = false;
                hdr.more_fragments = more;
                hdr.fragment_offset = etherparse::IpFragOffset::try_new((offset / 8) as u16)?;
                hdr.set_payload_len(end - offset)?;
                let mut frag = Vec::with_capacity(hlen + (end - offset));
                hdr.write(&mut frag)?;
                frag.extend_from_slice(&payload[offset..end]);
                out.push(frag);
                offset = end;
            }
            Ok(out)
        }
        IpSlice::Ipv6(v6) => {
            let base_slice: Ipv6HeaderSlice<'_> = v6.header();
            let base = base_slice.to_header();
            let hlen = Ipv6Header::LEN + Ipv6FragmentHeader::LEN;
            if mtu < hlen + 8 {
                bail!("MTU too small for IPv6 fragmentation");
            }
            let max_chunk = ((mtu - hlen) / 8) * 8;
            let payload = v6.payload().payload;
            let next = v6.payload().ip_number;
            let id = FRAG_ID.fetch_add(1, Ordering::Relaxed);
            let mut out = Vec::new();
            let mut offset = 0;
            while offset < payload.len() {
                let end = (offset + max_chunk).min(payload.len());
                let more = end < payload.len();
                let mut hdr = base.clone();
                hdr.next_header = IpNumber::IPV6_FRAGMENTATION_HEADER;
                hdr.payload_length = (Ipv6FragmentHeader::LEN + (end - offset)) as u16;
                let frag_hdr = Ipv6FragmentHeader::new(
                    next,
                    etherparse::IpFragOffset::try_new((offset / 8) as u16)?,
                    more,
                    id,
                );
                let mut frag = Vec::with_capacity(hlen + (end - offset));
                hdr.write(&mut frag)?;
                frag_hdr.write(&mut frag)?;
                frag.extend_from_slice(&payload[offset..end]);
                out.push(frag);
                offset = end;
            }
            Ok(out)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use etherparse::{PacketBuilder, UdpSlice};

    #[test]
    fn reassembles_out_of_order_ipv4_and_ipv6_fragments() {
        let payload: Vec<u8> = (0..2000).map(|i| (i % 251) as u8).collect();

        // IPv4
        let mut full_v4 = Vec::new();
        PacketBuilder::ipv4([192, 0, 2, 1], [198, 51, 100, 7], 64)
            .udp(32000, 5353)
            .write(&mut full_v4, &payload)
            .unwrap();
        let frags_v4 = fragment_if_needed(full_v4.clone(), 576).unwrap();
        assert!(frags_v4.len() >= 4);
        assert!(frags_v4.iter().all(|f| f.len() <= 576));

        let mut r = Reassembler::default();
        let now = Instant::now();
        // Feed in reverse order (last fragment first, then middle, then first)
        for f in frags_v4.iter().skip(1).rev() {
            assert!(r.push(f, now).is_none());
        }
        let rebuilt = r.push(&frags_v4[0], now).unwrap();
        let ip = IpSlice::from_slice(&rebuilt).unwrap();
        assert!(!ip.is_fragmenting_payload());
        let udp = UdpSlice::from_slice(ip.payload().payload).unwrap();
        assert_eq!(udp.payload(), payload.as_slice());

        // IPv6
        let src6 = "2001:db8::1".parse::<Ipv6Addr>().unwrap();
        let dst6 = "2001:db8::2".parse::<Ipv6Addr>().unwrap();
        let mut full_v6 = Vec::new();
        PacketBuilder::ipv6(src6.octets(), dst6.octets(), 64)
            .udp(32000, 5353)
            .write(&mut full_v6, &payload)
            .unwrap();
        let frags_v6 = fragment_if_needed(full_v6, 1280).unwrap();
        assert!(frags_v6.len() >= 2);
        assert!(frags_v6.iter().all(|f| f.len() <= 1280));
        // RFC 8200 section 4.5: offset in the high 13 bits, M in bit 0.
        assert_eq!(&frags_v6[0][42..44], &1u16.to_be_bytes());
        assert_eq!(&frags_v6[1][42..44], &1232u16.to_be_bytes());
        for f in frags_v6.iter().skip(1).rev() {
            assert!(r.push(f, now).is_none());
        }
        let rebuilt6 = r.push(&frags_v6[0], now).unwrap();
        let ip6 = IpSlice::from_slice(&rebuilt6).unwrap();
        assert!(!ip6.is_fragmenting_payload());
        let udp6 = UdpSlice::from_slice(ip6.payload().payload).unwrap();
        assert_eq!(udp6.payload(), payload.as_slice());
    }

    #[test]
    fn expires_incomplete_fragments() {
        let payload = vec![0xabu8; 1600];
        let mut full = Vec::new();
        PacketBuilder::ipv4([192, 0, 2, 1], [198, 51, 100, 7], 64)
            .udp(32000, 53)
            .write(&mut full, &payload)
            .unwrap();
        let frags = fragment_if_needed(full, 1280).unwrap();
        let mut r = Reassembler::default();
        let t0 = Instant::now();
        assert!(r.push(&frags[0], t0).is_none());
        assert_eq!(r.buffers.len(), 1);
        r.expire(t0 + FRAG_TIMEOUT);
        assert!(r.buffers.is_empty());
    }
}
