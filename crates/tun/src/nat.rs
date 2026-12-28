//! Replaces an address or a port of a packet and corrects the checksums. They are changed by the
//! difference (RFC 1624), so a packet that arrived damaged stays damaged.
use std::net::{IpAddr, SocketAddr};

pub const ICMP: u8 = 1;
pub const TCP: u8 = 6;
pub const UDP: u8 = 17;
pub const ICMPV6: u8 = 58;

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Side {
    Source,
    Destination,
}

impl Side {
    fn other(self) -> Self {
        match self {
            Self::Source => Self::Destination,
            Self::Destination => Self::Source,
        }
    }
}

pub fn address(packet: &[u8], side: Side) -> Option<IpAddr> {
    let v6 = match packet.first()? >> 4 {
        4 => false,
        6 => true,
        _ => return None,
    };
    let at = offset(v6, side);
    Some(if v6 {
        IpAddr::from(*packet.get(at..)?.first_chunk::<16>()?)
    } else {
        IpAddr::from(*packet.get(at..)?.first_chunk::<4>()?)
    })
}

const fn offset(v6: bool, side: Side) -> usize {
    match (v6, side) {
        (false, Side::Source) => 12,
        (false, Side::Destination) => 16,
        (true, Side::Source) => 8,
        (true, Side::Destination) => 24,
    }
}

/// The sum of 16-bit words, folded to 16 bits.
fn sum(data: &[u8]) -> u16 {
    let mut sum = 0u32;
    for word in data.chunks(2) {
        sum += u32::from(word[0]) << 8 | word.get(1).map_or(0, |b| u32::from(*b));
        sum = (sum & 0xffff) + (sum >> 16);
    }
    sum as u16
}

/// Corrects the checksum at `at` after data with the sum `old` was changed to have the sum `new`.
fn correct(packet: &mut [u8], at: usize, old: u16, new: u16) {
    let Some(field) = packet.get_mut(at..at + 2) else {
        return;
    };
    let value = u16::from_be_bytes([field[0], field[1]]);
    let sum = u32::from(!value) + u32::from(!old) + u32::from(new);
    let sum = (sum & 0xffff) + (sum >> 16);
    let sum = (sum & 0xffff) + (sum >> 16);
    field.copy_from_slice(&(!(sum as u16)).to_be_bytes());
}

/// The transport protocol and where its header starts. `None` in a later fragment.
pub fn transport(packet: &[u8]) -> Option<(u8, usize)> {
    if packet.first()? >> 4 == 4 {
        let fragment = u16::from_be_bytes([*packet.get(6)?, *packet.get(7)?]);
        let header = usize::from(packet[0] & 0xf) * 4;
        return (fragment & 0x1fff == 0).then_some((*packet.get(9)?, header));
    }
    let mut next = *packet.get(6)?;
    let mut at = 40;
    loop {
        match next {
            // Hop-by-hop options, routing and destination options.
            0 | 43 | 60 => {
                next = *packet.get(at)?;
                at += (usize::from(*packet.get(at + 1)?) + 1) * 8;
            }
            44 => {
                let fragment = u16::from_be_bytes([*packet.get(at + 2)?, *packet.get(at + 3)?]);
                if fragment & 0xfff8 != 0 {
                    return None;
                }
                next = *packet.get(at)?;
                at += 8;
            }
            _ => return Some((next, at)),
        }
    }
}

/// Puts `to` in place of `from`, which has to be the address on that side. Returns whether it was.
pub fn rewrite(packet: &mut [u8], side: Side, from: IpAddr, to: IpAddr) -> bool {
    rewrite_from(packet, side, from, to, true)
}

fn rewrite_from(packet: &mut [u8], side: Side, from: IpAddr, to: IpAddr, may_quote: bool) -> bool {
    if address(packet, side) != Some(from) || from.is_ipv4() != to.is_ipv4() {
        return false;
    }
    let v6 = to.is_ipv6();
    let at = offset(v6, side);
    let (old, new) = match to {
        IpAddr::V4(ip) => {
            let old = sum(&packet[at..at + 4]);
            packet[at..at + 4].copy_from_slice(&ip.octets());
            (old, sum(&ip.octets()))
        }
        IpAddr::V6(ip) => {
            let old = sum(&packet[at..at + 16]);
            packet[at..at + 16].copy_from_slice(&ip.octets());
            (old, sum(&ip.octets()))
        }
    };
    if !v6 {
        correct(packet, 10, old, new);
    }
    let Some((protocol, start)) = transport(packet) else {
        return true;
    };
    match protocol {
        TCP => correct(packet, start + 16, old, new),
        // Over IPv4 a UDP packet may have no checksum.
        UDP if v6 || packet.get(start + 6..start + 8) != Some(&[0, 0]) => {
            correct(packet, start + 6, old, new);
            // Zero would mean that there is none.
            if let Some(field) = packet.get_mut(start + 6..start + 8)
                && field == [0, 0]
            {
                field.fill(0xff);
            }
        }
        ICMPV6 if v6 => correct(packet, start + 2, old, new),
        _ => {}
    }
    let error = match (protocol, packet.get(start)) {
        (ICMP, Some(3 | 4 | 5 | 11 | 12)) => !v6,
        (ICMPV6, Some(1..=4)) => v6,
        _ => false,
    };
    // An error quotes the packet that caused it, which went the other way.
    if error
        && may_quote
        && let Some(quote) = packet.get_mut(start + 8..)
    {
        let old = sum(quote);
        if rewrite_from(quote, side.other(), from, to, false) {
            let new = sum(quote);
            correct(packet, start + 2, old, new);
        }
    }
    true
}

/// Whether this is a part of a larger packet.
pub fn is_fragmented(packet: &[u8]) -> bool {
    match packet.first().map(|byte| byte >> 4) {
        Some(4) => word(packet, 6).is_some_and(|field| field & 0x3fff != 0),
        _ => packet.get(6) == Some(&44),
    }
}

/// Tells the receiver that the way is congested, if both ends know ECN.
pub fn mark_congested(packet: &mut [u8]) {
    let Some(old) = word(packet, 0) else {
        return;
    };
    let v6 = old >> 12 == 6;
    let shift = if v6 { 4 } else { 0 };
    if !matches!(old >> shift & 3, 1 | 2) {
        return;
    }
    let new = old | 3 << shift;
    packet[..2].copy_from_slice(&new.to_be_bytes());
    if !v6 {
        correct(packet, 10, old, new);
    }
}

/// The source and the destination of a TCP packet.
pub fn tcp_ends(packet: &[u8]) -> Option<(SocketAddr, SocketAddr)> {
    let (TCP, start) = transport(packet)? else {
        return None;
    };
    let port = |at| word(packet, start + at);
    Some((
        SocketAddr::new(address(packet, Side::Source)?, port(0)?),
        SocketAddr::new(address(packet, Side::Destination)?, port(2)?),
    ))
}

/// Puts `to` in place of `from` in a TCP packet. Returns whether it was there.
pub fn rewrite_tcp(packet: &mut [u8], side: Side, from: SocketAddr, to: SocketAddr) -> bool {
    let Some((source, destination)) = tcp_ends(packet) else {
        return false;
    };
    let (found, field) = match side {
        Side::Source => (source, 0),
        Side::Destination => (destination, 2),
    };
    let Some((_, start)) = transport(packet) else {
        return false;
    };
    if found != from || !rewrite(packet, side, from.ip(), to.ip()) {
        return false;
    }
    packet[start + field..start + field + 2].copy_from_slice(&to.port().to_be_bytes());
    correct(packet, start + 16, from.port(), to.port());
    true
}

/// Makes both ends of a TCP connection send packets that fit in `mtu`.
pub fn limit_mss(packet: &mut [u8], mtu: u16) {
    const SYN: u8 = 2;
    let headers = if packet.first().is_some_and(|b| b >> 4 == 4) {
        40
    } else {
        60
    };
    let most = mtu.saturating_sub(headers);
    let Some((TCP, start)) = transport(packet) else {
        return;
    };
    let (Some(length), Some(flags)) = (packet.get(start + 12), packet.get(start + 13)) else {
        return;
    };
    let end = (start + usize::from(length >> 4) * 4).min(packet.len());
    if flags & SYN == 0 {
        return;
    }
    let mut at = start + 20;
    while at + 1 < end {
        let len = usize::from(packet[at + 1]);
        match packet[at] {
            0 => return,
            1 => at += 1,
            2 if len == 4 && at + 4 <= end => {
                let Some(old) = word(packet, at + 2).filter(|old| *old > most) else {
                    return;
                };
                packet[at + 2..at + 4].copy_from_slice(&most.to_be_bytes());
                // The sum counts words from the start of the header.
                let place = |value: u16| match (at - start) % 2 {
                    0 => value,
                    _ => value.swap_bytes(),
                };
                correct(packet, start + 16, place(old), place(most));
                return;
            }
            _ if len < 2 => return,
            _ => at += len,
        }
    }
}

fn word(packet: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_be_bytes(*packet.get(at..)?.first_chunk::<2>()?))
}

#[cfg(test)]
mod tests {
    use super::*;

    const V4: [&str; 3] = ["192.0.0.2", "10.213.7.9", "93.184.216.34"];
    const V6: [&str; 3] = ["fd6c:6670::2", "fd00:1::79", "2001:db8::1"];

    fn bytes(ip: IpAddr) -> Vec<u8> {
        match ip {
            IpAddr::V4(ip) => ip.octets().to_vec(),
            IpAddr::V6(ip) => ip.octets().to_vec(),
        }
    }

    /// A packet with correct checksums.
    fn packet(source: IpAddr, destination: IpAddr, protocol: u8, body: &[u8]) -> Vec<u8> {
        let mut packet;
        if source.is_ipv4() {
            packet = vec![0x45, 0, 0, 0, 0, 1, 0x40, 0, 64, protocol, 0, 0];
            packet.extend(bytes(source));
            packet.extend(bytes(destination));
            packet[2..4].copy_from_slice(&(20 + body.len() as u16).to_be_bytes());
            let check = !sum(&packet);
            packet[10..12].copy_from_slice(&check.to_be_bytes());
        } else {
            packet = vec![0x60, 0, 0, 0, 0, body.len() as u8, protocol, 64];
            packet.extend(bytes(source));
            packet.extend(bytes(destination));
        }
        let start = packet.len();
        packet.extend_from_slice(body);
        let field = match protocol {
            TCP => 16,
            UDP => 6,
            _ => 2,
        };
        let check = !check_sum(&packet, start, protocol);
        packet[start + field..start + field + 2].copy_from_slice(&check.to_be_bytes());
        packet
    }

    /// 0xffff if the checksum of the transport header is right.
    fn check_sum(packet: &[u8], start: usize, protocol: u8) -> u16 {
        let mut data = vec![];
        if protocol != ICMP {
            let addresses = if packet[0] >> 4 == 4 { 12..20 } else { 8..40 };
            data.extend_from_slice(&packet[addresses]);
            data.extend([0, protocol]);
            data.extend(((packet.len() - start) as u16).to_be_bytes());
        }
        data.extend_from_slice(&packet[start..]);
        sum(&data)
    }

    fn body(protocol: u8) -> Vec<u8> {
        let mut body: Vec<u8> = (1..=41).collect();
        match protocol {
            TCP => body[16..18].fill(0),
            UDP => body[6..8].fill(0),
            _ => {
                body[0] = 8;
                body[2..4].fill(0);
            }
        }
        body
    }

    #[test]
    fn marks_only_packets_that_know_ecn() {
        for (ecn, marked) in [(0, 0), (1, 3), (2, 3), (3, 3)] {
            let mut packet = [0; 40];
            (packet[0], packet[1]) = (0x6a, 0xb7 & 0xcf | ecn << 4);
            let before = packet;
            mark_congested(&mut packet);
            assert_eq!(packet[1] >> 4 & 3, marked);
            assert_eq!(packet[1] & 0xcf, before[1] & 0xcf);
            assert_eq!((packet[0], &packet[2..]), (before[0], &before[2..]));
        }
    }

    #[test]
    fn gives_the_packet_that_the_new_address_would_have_sent() {
        for (ips, protocols) in [(V4, [TCP, UDP, ICMP]), (V6, [TCP, UDP, ICMPV6])] {
            let [client, pool, remote] = ips.map(|ip| ip.parse::<IpAddr>().unwrap());
            for protocol in protocols {
                let body = body(protocol);
                let mut out = packet(client, remote, protocol, &body);
                assert!(rewrite(&mut out, Side::Source, client, pool));
                assert_eq!(out, packet(pool, remote, protocol, &body));
                let mut back = packet(remote, pool, protocol, &body);
                assert!(rewrite(&mut back, Side::Destination, pool, client));
                assert_eq!(back, packet(remote, client, protocol, &body));
                assert!(!rewrite(&mut back, Side::Destination, pool, client));
            }
        }
    }

    #[test]
    fn changes_the_packet_that_an_icmp_error_quotes() {
        for (ips, icmp, kind) in [(V4, ICMP, 3), (V6, ICMPV6, 2)] {
            let [client, pool, remote] = ips.map(|ip| ip.parse::<IpAddr>().unwrap());
            let error = |inner: IpAddr| {
                let mut body = vec![kind, 4, 0, 0, 0, 0, 5, 120];
                // Only the start of the packet is quoted, without the checksum of TCP.
                let quoted = packet(inner, remote, TCP, &self::body(TCP));
                body.extend_from_slice(&quoted[..quoted.len() - 33]);
                packet(remote, inner, icmp, &body)
            };
            let mut back = error(pool);
            assert!(rewrite(&mut back, Side::Destination, pool, client));
            assert_eq!(back, error(client));
        }
    }

    #[test]
    fn leaves_later_fragments_and_missing_checksums_alone() {
        let [client, pool, remote] = V4.map(|ip| ip.parse::<IpAddr>().unwrap());
        let mut fragment = packet(client, remote, TCP, &body(TCP));
        fragment[7] = 5;
        let before = fragment.clone();
        assert!(rewrite(&mut fragment, Side::Source, client, pool));
        assert_eq!(fragment[20..], before[20..]);

        let mut udp = packet(client, remote, UDP, &body(UDP));
        udp[26..28].fill(0);
        assert!(rewrite(&mut udp, Side::Source, client, pool));
        assert_eq!(udp[26..28], [0, 0]);
    }

    #[test]
    fn survives_short_packets() {
        for ips in [V4, V6] {
            let [client, pool, remote] = ips.map(|ip| ip.parse::<IpAddr>().unwrap());
            for protocol in [ICMP, TCP, UDP, ICMPV6, 0, 43, 44, 60] {
                let full = packet(client, remote, protocol, &[3; 48]);
                for len in 0..full.len() {
                    let _ = rewrite(&mut full[..len].to_vec(), Side::Source, client, pool);
                }
            }
        }
    }

    /// The start of a connection, with `options` after the header.
    fn syn(ends: [&str; 2], options: &[u8]) -> Vec<u8> {
        let [from, to] = ends.map(|end| end.parse::<SocketAddr>().unwrap());
        let mut body = vec![0; 20];
        body[..2].copy_from_slice(&from.port().to_be_bytes());
        body[2..4].copy_from_slice(&to.port().to_be_bytes());
        body[12] = (5 + options.len() as u8 / 4) << 4;
        body[13] = 2;
        body.extend_from_slice(options);
        packet(from.ip(), to.ip(), TCP, &body)
    }

    #[test]
    fn replaces_the_ports_of_tcp() {
        for [client, inside, remote] in [
            ["10.213.0.2:40000", "10.7.0.2:51000", "93.184.216.34:443"],
            [
                "[fd00:1::2]:40000",
                "[fd00:7::2]:51000",
                "[2001:db8::1]:443",
            ],
        ] {
            let [a, b, to] = [client, inside, remote].map(|end| end.parse().unwrap());
            let mut out = syn([client, remote], &[]);
            assert_eq!(tcp_ends(&out), Some((a, to)));
            assert!(rewrite_tcp(&mut out, Side::Source, a, b));
            assert_eq!(out, syn([inside, remote], &[]));
            assert!(!rewrite_tcp(&mut out, Side::Source, a, b));
            let mut back = syn([remote, inside], &[]);
            assert!(rewrite_tcp(&mut back, Side::Destination, b, a));
            assert_eq!(back, syn([remote, client], &[]));
        }
    }

    #[test]
    fn limits_the_segment_size() {
        for (ends, most) in [
            (["10.0.0.1:1", "10.0.0.2:2"], 1380u16),
            (["[fd00::1]:1", "[fd00::2]:2"], 1360),
        ] {
            let [high, low] = most.to_be_bytes();
            for (options, limited) in [
                ([2, 4, 5, 180, 1, 1, 1, 0], [2, 4, high, low, 1, 1, 1, 0]),
                // At an odd place.
                ([1, 2, 4, 5, 180, 1, 1, 0], [1, 2, 4, high, low, 1, 1, 0]),
                ([2, 4, 4, 0, 1, 1, 1, 0], [2, 4, 4, 0, 1, 1, 1, 0]),
                // Broken lengths.
                ([8, 0, 2, 4, 5, 180, 0, 0], [8, 0, 2, 4, 5, 180, 0, 0]),
                ([1, 1, 1, 1, 1, 1, 2, 4], [1, 1, 1, 1, 1, 1, 2, 4]),
            ] {
                let mut packet = syn(ends, &options);
                limit_mss(&mut packet, 1420);
                assert_eq!(packet, syn(ends, &limited), "{options:?}");
            }
        }
    }
}
