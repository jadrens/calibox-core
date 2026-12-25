//! Corrects TCP segments on their way into and out of smoltcp.
use std::{collections::HashMap, hash::Hash, net::SocketAddr};

use smoltcp::wire::{
    IpAddress, IpProtocol, Ipv4Packet, Ipv6Packet, TcpOption, TcpPacket, TcpSeqNumber,
};

/// What this side has told the other side on one connection.
struct Told {
    /// The end of the data sent so far.
    sent: TcpSeqNumber,
    ack: TcpSeqNumber,
    window_end: TcpSeqNumber,
    /// The furthest window end so far. Rounding the window to its scale can move it back a little.
    furthest: Option<TcpSeqNumber>,
    scale: u8,
    /// The newest confirmation that smoltcp has seen.
    confirmed: TcpSeqNumber,
    /// The other side has no room, so data can only be a probe.
    probing: bool,
}

pub struct Segments<K>(HashMap<K, Told>);

/// The confirmation inside a segment that smoltcp would drop.
pub struct Confirmation {
    pub packet: Vec<u8>,
    /// The segment itself still needs an answer.
    pub keep_segment: bool,
}

impl<K> Default for Segments<K> {
    fn default() -> Self {
        Self(HashMap::new())
    }
}

/// The addresses and the start of the TCP header.
fn parse(packet: &[u8]) -> Option<(IpAddress, IpAddress, usize)> {
    if let Ok(ip) = Ipv4Packet::new_checked(packet) {
        (ip.next_header() == IpProtocol::Tcp).then(|| {
            (
                ip.src_addr().into(),
                ip.dst_addr().into(),
                ip.header_len().into(),
            )
        })
    } else {
        let ip = Ipv6Packet::new_checked(packet).ok()?;
        (ip.next_header() == IpProtocol::Tcp)
            .then(|| (ip.src_addr().into(), ip.dst_addr().into(), ip.header_len()))
    }
}

fn window_scale(tcp: &[u8]) -> Option<u8> {
    let tcp = TcpPacket::new_checked(tcp).ok()?;
    let mut options = tcp.options();
    while !options.is_empty() {
        let (rest, option) = TcpOption::parse(options).ok()?;
        match option {
            TcpOption::WindowScale(scale) => return Some(scale.min(14)),
            TcpOption::EndOfList => return None,
            _ => options = rest,
        }
    }
    None
}

impl<K: Hash + Eq> Segments<K> {
    pub fn remove(&mut self, key: &K) {
        self.0.remove(key);
    }

    /// After a timeout, smoltcp goes back to the oldest unconfirmed byte, and puts that sequence
    /// number in plain ACKs too. The other side may already have that byte, and then ignores the
    /// ACK as old. If it runs smoltcp as well and is also resending, both sides wait forever. So
    /// plain ACKs carry the newest sequence number here, as RFC 9293 (3.10.7.4) says.
    pub fn outgoing(&mut self, packet: &mut [u8], key: impl FnOnce(SocketAddr, SocketAddr) -> K) {
        let Some((src, dst, start)) = parse(packet) else {
            return;
        };
        let scale = window_scale(&packet[start..]).unwrap_or(0);
        let Ok(mut tcp) = TcpPacket::new_checked(&mut packet[start..]) else {
            return;
        };
        let key = key(
            SocketAddr::new(src.into(), tcp.src_port()),
            SocketAddr::new(dst.into(), tcp.dst_port()),
        );
        let end = tcp.seq_number() + tcp.segment_len();
        let window = usize::from(tcp.window_len());
        if tcp.syn() {
            let ack = tcp.ack_number();
            self.0.insert(
                key,
                Told {
                    sent: end,
                    ack,
                    window_end: ack + window,
                    furthest: tcp.ack().then_some(ack + window),
                    scale,
                    confirmed: end - 1,
                    probing: false,
                },
            );
            return;
        }
        let Some(told) = self.0.get_mut(&key) else {
            return;
        };
        if tcp.ack() && !tcp.rst() {
            told.ack = tcp.ack_number();
            told.window_end = told.ack + (window << told.scale);
            told.furthest = Some(
                told.furthest
                    .map_or(told.window_end, |old| old.max(told.window_end)),
            );
        }
        if end > told.sent {
            // smoltcp does not count a probe as sent, and the other side has not accepted it.
            if !told.probing || tcp.fin() {
                told.sent = end;
            }
        } else if tcp.segment_len() == 0 && !tcp.rst() && tcp.seq_number() < told.sent {
            tcp.set_seq_number(told.sent);
            tcp.fill_checksum(&src, &dst);
        }
    }

    /// smoltcp drops a segment outside its window together with the confirmation in it. The other
    /// side may have filled a window that was a few bytes larger before, and then all it sends is
    /// outside. If this side has to send before it can read, both sides wait forever. RFC 9293
    /// (3.10.7.4) accepts valid confirmations even when the window is closed. The other side may also
    /// count one byte that it sent as a probe.
    pub fn incoming(
        &mut self,
        packet: &[u8],
        key: impl FnOnce(SocketAddr, SocketAddr) -> K,
    ) -> Option<Confirmation> {
        let (src, dst, start) = parse(packet)?;
        let tcp = TcpPacket::new_checked(&packet[start..]).ok()?;
        let told = self.0.get_mut(&key(
            SocketAddr::new(dst.into(), tcp.dst_port()),
            SocketAddr::new(src.into(), tcp.src_port()),
        ))?;
        if tcp.syn() {
            if window_scale(&packet[start..]).is_none() {
                told.scale = 0;
            }
            return None;
        }
        if tcp.rst() || !tcp.ack() {
            return None;
        }
        let furthest = told.furthest?;
        let (seq, ack, empty) = (tcp.seq_number(), tcp.ack_number(), tcp.segment_len() == 0);
        if ack >= told.confirmed {
            told.probing = tcp.window_len() == 0;
        }
        let in_window = seq >= told.ack && seq < told.window_end;
        if in_window || (empty && seq == told.ack) {
            told.confirmed = told.confirmed.max(ack);
            return None;
        }
        if seq < told.ack || seq > furthest + 1 || !(empty || ack > told.confirmed) {
            return None;
        }
        told.confirmed = told.confirmed.max(ack);

        let header = start + usize::from(tcp.header_len());
        let mut confirmation = packet[..header].to_vec();
        if let IpAddress::Ipv4(_) = src {
            let mut ip = Ipv4Packet::new_unchecked(&mut confirmation[..]);
            ip.set_total_len(header as u16);
            ip.fill_checksum();
        } else {
            let mut ip = Ipv6Packet::new_unchecked(&mut confirmation[..]);
            ip.set_payload_len((header - ip.header_len()) as u16);
        }
        let mut tcp = TcpPacket::new_unchecked(&mut confirmation[start..]);
        tcp.set_seq_number(told.ack);
        tcp.set_fin(false);
        tcp.set_psh(false);
        tcp.fill_checksum(&src, &dst);
        Some(Confirmation {
            packet: confirmation,
            keep_segment: !empty,
        })
    }
}

#[cfg(test)]
mod tests {
    use etherparse::{PacketBuilder, TcpOptionElement};

    use super::*;

    const HERE: [u8; 4] = [192, 0, 2, 1];
    const THERE: [u8; 4] = [198, 51, 100, 1];

    fn start(scale: Option<u8>) -> Segments<()> {
        let mut segments = Segments::default();
        let options = scale.map(TcpOptionElement::WindowScale);
        let mut packet = Vec::new();
        PacketBuilder::ipv4(HERE, THERE, 64)
            .tcp(1, 2, 99, 16)
            .syn()
            .ack(5000)
            .options(options.as_slice())
            .unwrap()
            .write(&mut packet, &[])
            .unwrap();
        segments.outgoing(&mut packet, |_, _| ());
        segments
    }

    fn send(
        segments: &mut Segments<()>,
        seq: u32,
        ack: u32,
        window: u16,
        payload: usize,
    ) -> (i32, bool) {
        let mut packet = Vec::new();
        PacketBuilder::ipv4(HERE, THERE, 64)
            .tcp(1, 2, seq, window)
            .ack(ack)
            .write(&mut packet, &vec![0; payload])
            .unwrap();
        segments.outgoing(&mut packet, |_, _| ());
        let tcp = TcpPacket::new_checked(&packet[20..]).unwrap();
        let valid = tcp.verify_checksum(&HERE.into_address(), &THERE.into_address());
        (tcp.seq_number().0, valid)
    }

    trait IntoAddress {
        fn into_address(self) -> IpAddress;
    }

    impl IntoAddress for [u8; 4] {
        fn into_address(self) -> IpAddress {
            IpAddress::v4(self[0], self[1], self[2], self[3])
        }
    }

    fn receive(
        segments: &mut Segments<()>,
        seq: u32,
        ack: u32,
        payload: usize,
    ) -> Option<(i32, i32, bool)> {
        let mut packet = Vec::new();
        PacketBuilder::ipv4(THERE, HERE, 64)
            .tcp(2, 1, seq, 1000)
            .ack(ack)
            .write(&mut packet, &vec![0; payload])
            .unwrap();
        let found = segments.incoming(&packet, |_, _| ())?;
        let ip = Ipv4Packet::new_checked(&found.packet[..]).unwrap();
        assert!(ip.verify_checksum());
        let tcp = TcpPacket::new_checked(ip.payload()).unwrap();
        assert!(tcp.verify_checksum(&THERE.into_address(), &HERE.into_address()));
        assert!(tcp.payload().is_empty());
        Some((tcp.seq_number().0, tcp.ack_number().0, found.keep_segment))
    }

    #[test]
    fn plain_acks_carry_the_newest_sequence_number() {
        let mut segments = start(None);
        assert_eq!(send(&mut segments, 100, 5000, 1000, 50).0, 100);
        assert_eq!(send(&mut segments, 150, 5000, 1000, 50).0, 150);
        // Sent again after a timeout.
        assert_eq!(send(&mut segments, 100, 5000, 1000, 50).0, 100);
        assert_eq!(send(&mut segments, 100, 5000, 1000, 0), (200, true));
        assert_eq!(send(&mut segments, 200, 5000, 1000, 0).0, 200);
    }

    #[test]
    fn a_probe_does_not_count_as_sent() {
        let mut segments = start(None);
        send(&mut segments, 100, 5000, 1000, 50);
        let mut packet = Vec::new();
        PacketBuilder::ipv4(THERE, HERE, 64)
            .tcp(2, 1, 5000, 0)
            .ack(150)
            .write(&mut packet, &[])
            .unwrap();
        assert!(segments.incoming(&packet, |_, _| ()).is_none());
        assert_eq!(send(&mut segments, 150, 5000, 1000, 1).0, 150);
        assert_eq!(send(&mut segments, 150, 5000, 1000, 0).0, 150);
        assert_eq!(receive(&mut segments, 5000, 150, 0), None);
        assert_eq!(send(&mut segments, 150, 5000, 1000, 20).0, 150);
        assert_eq!(send(&mut segments, 150, 5000, 1000, 0).0, 170);
    }

    #[test]
    fn a_closed_window_still_lets_confirmations_in() {
        let mut segments = start(Some(3));
        send(&mut segments, 100, 5000, 2, 500);
        assert_eq!(receive(&mut segments, 5000, 100, 12), None);
        // 4 bytes are free, but the window can only say 0 or 8.
        send(&mut segments, 600, 5012, 0, 0);
        assert_eq!(
            receive(&mut segments, 5016, 200, 0),
            Some((5012, 200, false))
        );
        assert_eq!(
            receive(&mut segments, 5012, 300, 1),
            Some((5012, 300, true))
        );
        // Nothing new, so only the segment itself counts.
        assert_eq!(receive(&mut segments, 5012, 300, 1), None);
        assert_eq!(receive(&mut segments, 5012, 400, 0), None);
        // A probe that the other side counts as sent.
        assert_eq!(
            receive(&mut segments, 5017, 450, 0),
            Some((5012, 450, false))
        );
        // Never allowed, and already received.
        assert_eq!(receive(&mut segments, 5018, 500, 0), None);
        assert_eq!(receive(&mut segments, 5011, 500, 0), None);
    }
}
