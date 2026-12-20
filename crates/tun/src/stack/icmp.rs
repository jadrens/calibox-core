//! In-stack ICMPv4 and ICMPv6 Echo Request responder.
use std::net::IpAddr;

use etherparse::{Icmpv4Slice, Icmpv4Type, Icmpv6Slice, Icmpv6Type, PacketBuilder};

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

#[cfg(test)]
mod tests {
    use super::*;
    use etherparse::IpSlice;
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
}
