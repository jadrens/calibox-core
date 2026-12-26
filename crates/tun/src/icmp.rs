//! Reads and builds ICMPv4 and ICMPv6 Echo packets.
use std::net::IpAddr;

use calibox_transport::icmp::IcmpEchoReply;

use etherparse::{Icmpv4Slice, Icmpv4Type, Icmpv6Slice, Icmpv6Type, IpSlice, PacketBuilder};

/// Parses an incoming ICMPv4/ICMPv6 Echo Request into `(id, seq, payload)`.
pub(crate) fn parse_echo_request(is_v4: bool, payload: &[u8]) -> Option<(u16, u16, &[u8])> {
    if is_v4 {
        let icmp = Icmpv4Slice::from_slice(payload).ok()?;
        let Icmpv4Type::EchoRequest(echo) = icmp.icmp_type() else {
            return None;
        };
        Some((echo.id, echo.seq, icmp.payload()))
    } else {
        let icmp = Icmpv6Slice::from_slice(payload).ok()?;
        let Icmpv6Type::EchoRequest(echo) = icmp.icmp_type() else {
            return None;
        };
        Some((echo.id, echo.seq, icmp.payload()))
    }
}

/// Builds an IPv4/IPv6 ICMP Echo Reply packet with an explicit TTL / Hop Limit.
pub(crate) fn build_echo_reply(
    source: IpAddr,
    target: IpAddr,
    id: u16,
    seq: u16,
    ttl: u8,
    echo_payload: &[u8],
) -> Option<Vec<u8>> {
    let ttl = if ttl == 0 { 64 } else { ttl };
    match (source, target) {
        (IpAddr::V4(src), IpAddr::V4(dst)) => {
            let builder =
                PacketBuilder::ipv4(dst.octets(), src.octets(), ttl).icmpv4_echo_reply(id, seq);
            let mut reply = Vec::with_capacity(builder.size(echo_payload.len()));
            builder.write(&mut reply, echo_payload).ok()?;
            Some(reply)
        }
        (IpAddr::V6(src), IpAddr::V6(dst)) => {
            let builder =
                PacketBuilder::ipv6(dst.octets(), src.octets(), ttl).icmpv6_echo_reply(id, seq);
            let mut reply = Vec::with_capacity(builder.size(echo_payload.len()));
            builder.write(&mut reply, echo_payload).ok()?;
            Some(reply)
        }
        _ => None,
    }
}

/// Builds an ICMPv4/ICMPv6 Echo Reply packet for an Echo Request, or returns `None`
/// for non-echo ICMP messages.
pub(crate) fn echo_reply(source: IpAddr, target: IpAddr, payload: &[u8]) -> Option<Vec<u8>> {
    let (id, seq, echo_payload) = parse_echo_request(source.is_ipv4(), payload)?;
    build_echo_reply(source, target, id, seq, 64, echo_payload)
}

/// Builds an IPv4/IPv6 ICMP Echo Request packet.
pub fn build_echo_request(
    source: IpAddr,
    target: IpAddr,
    id: u16,
    seq: u16,
    echo_payload: &[u8],
) -> Option<Vec<u8>> {
    let mut packet = Vec::with_capacity(48 + echo_payload.len());
    match (source, target) {
        (IpAddr::V4(src), IpAddr::V4(dst)) => PacketBuilder::ipv4(src.octets(), dst.octets(), 64)
            .icmpv4_echo_request(id, seq)
            .write(&mut packet, echo_payload),
        (IpAddr::V6(src), IpAddr::V6(dst)) => PacketBuilder::ipv6(src.octets(), dst.octets(), 64)
            .icmpv6_echo_request(id, seq)
            .write(&mut packet, echo_payload),
        _ => return None,
    }
    .ok()?;
    Some(packet)
}

/// Who answers a ping, and the answer. `None` for all other packets.
pub fn parse_echo_reply(packet: &[u8]) -> Option<(IpAddr, IcmpEchoReply)> {
    // Most packets are not ICMP, and need no closer look.
    let protocol = match packet.first()? >> 4 {
        4 => packet.get(9)?,
        _ => packet.get(6)?,
    };
    if !matches!(protocol, 1 | 58) {
        return None;
    }
    let ip = IpSlice::from_slice(packet).ok()?;
    if ip.is_fragmenting_payload() {
        return None;
    }
    let message = ip.payload().payload;
    let (ttl, echo, payload) = match &ip {
        IpSlice::Ipv4(ip) => {
            let icmp = Icmpv4Slice::from_slice(message).ok()?;
            let Icmpv4Type::EchoReply(echo) = icmp.icmp_type() else {
                return None;
            };
            (ip.header().ttl(), echo, icmp.payload().to_vec())
        }
        IpSlice::Ipv6(ip) => {
            let icmp = Icmpv6Slice::from_slice(message).ok()?;
            let Icmpv6Type::EchoReply(echo) = icmp.icmp_type() else {
                return None;
            };
            (ip.header().hop_limit(), echo, icmp.payload().to_vec())
        }
    };
    let reply = IcmpEchoReply {
        id: echo.id,
        seq: echo.seq,
        ttl,
        payload,
    };
    Some((ip.source_addr(), reply))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, Ipv6Addr};

    #[test]
    fn builds_valid_icmpv4_and_icmpv6_echo_replies() {
        let mut req4 = Vec::new();
        PacketBuilder::ipv4([192, 0, 2, 1], [198, 51, 100, 7], 64)
            .icmpv4_echo_request(0x1234, 7)
            .write(&mut req4, b"ping-v4")
            .unwrap();
        let ip4 = IpSlice::from_slice(&req4).unwrap();
        let rep4 = echo_reply(
            ip4.source_addr(),
            ip4.destination_addr(),
            ip4.payload().payload,
        )
        .unwrap();
        let rep_ip4 = IpSlice::from_slice(&rep4).unwrap();
        assert_eq!(
            rep_ip4.source_addr(),
            IpAddr::V4(Ipv4Addr::new(198, 51, 100, 7))
        );
        assert_eq!(
            rep_ip4.destination_addr(),
            IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1))
        );
        let rep_icmp4 = Icmpv4Slice::from_slice(rep_ip4.payload().payload).unwrap();
        assert!(matches!(
            rep_icmp4.icmp_type(),
            Icmpv4Type::EchoReply(e) if e.id == 0x1234 && e.seq == 7
        ));
        assert_eq!(rep_icmp4.payload(), b"ping-v4");

        let src6: Ipv6Addr = "2001:db8::1".parse().unwrap();
        let dst6: Ipv6Addr = "2001:db8::2".parse().unwrap();
        let mut req6 = Vec::new();
        PacketBuilder::ipv6(src6.octets(), dst6.octets(), 64)
            .icmpv6_echo_request(0x4321, 9)
            .write(&mut req6, b"ping-v6")
            .unwrap();
        let ip6 = IpSlice::from_slice(&req6).unwrap();
        let rep6 = echo_reply(
            ip6.source_addr(),
            ip6.destination_addr(),
            ip6.payload().payload,
        )
        .unwrap();
        let rep_ip6 = IpSlice::from_slice(&rep6).unwrap();
        assert_eq!(rep_ip6.source_addr(), IpAddr::V6(dst6));
        assert_eq!(rep_ip6.destination_addr(), IpAddr::V6(src6));
        let rep_icmp6 = Icmpv6Slice::from_slice(rep_ip6.payload().payload).unwrap();
        assert!(matches!(
            rep_icmp6.icmp_type(),
            Icmpv6Type::EchoReply(e) if e.id == 0x4321 && e.seq == 9
        ));
        assert_eq!(rep_icmp6.payload(), b"ping-v6");
    }

    #[test]
    fn reads_the_answer_to_its_own_request() {
        for (source, target) in [
            ("192.0.2.1", "198.51.100.7"),
            ("2001:db8::1", "2001:db8::2"),
        ] {
            let (source, target): (IpAddr, IpAddr) =
                (source.parse().unwrap(), target.parse().unwrap());
            let request = build_echo_request(source, target, 5, 6, b"data").unwrap();
            assert!(parse_echo_reply(&request).is_none());
            let ip = IpSlice::from_slice(&request).unwrap();
            let (id, seq, data) =
                parse_echo_request(source.is_ipv4(), ip.payload().payload).unwrap();
            let reply = build_echo_reply(source, target, id, seq, 33, data).unwrap();
            let expected = IcmpEchoReply {
                id: 5,
                seq: 6,
                ttl: 33,
                payload: b"data".to_vec(),
            };
            assert_eq!(parse_echo_reply(&reply), Some((target, expected)));
        }
        assert!(parse_echo_reply(&[]).is_none());
        assert!(parse_echo_reply(&[0x45]).is_none());
    }
}
