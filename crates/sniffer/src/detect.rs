//! Recognizes the protocol of a connection from the first bytes that the client sends.
use crate::Protocol;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Detected {
    Yes(Protocol),
    NeedMore,
    No,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Match {
    Yes,
    Maybe,
    No,
}

const METHODS: [&[u8]; 10] = [
    b"GET ",
    b"POST ",
    b"HEAD ",
    b"PUT ",
    b"DELETE ",
    b"OPTIONS ",
    b"PATCH ",
    b"CONNECT ",
    b"TRACE ",
    // The preface of HTTP/2 without TLS.
    b"PRI * HTTP/2.0\r\n",
];

pub(crate) fn tcp(data: &[u8]) -> Detected {
    let http = METHODS
        .iter()
        .map(|method| prefix(data, method))
        .find(|found| *found != Match::No)
        .unwrap_or(Match::No);
    let results = [
        (Protocol::Tls, tls(data)),
        (Protocol::Ssh, prefix(data, b"SSH-")),
        (Protocol::Http, http),
        (Protocol::Stun, stun(data, false)),
        (Protocol::Dns, dns_over_tcp(data)),
    ];
    if let Some((protocol, _)) = results.iter().find(|(_, found)| *found == Match::Yes) {
        return Detected::Yes(*protocol);
    }
    if results.iter().any(|(_, found)| *found == Match::Maybe) {
        Detected::NeedMore
    } else {
        Detected::No
    }
}

/// The first packet settles this.
pub(crate) fn udp(packet: &[u8]) -> Option<Protocol> {
    if quic(packet) {
        Some(Protocol::Quic)
    } else if stun(packet, true) == Match::Yes {
        Some(Protocol::Stun)
    } else if dtls(packet) {
        Some(Protocol::Dtls)
    } else if dns(packet) {
        Some(Protocol::Dns)
    } else {
        None
    }
}

fn prefix(data: &[u8], expected: &[u8]) -> Match {
    if data.starts_with(expected) {
        Match::Yes
    } else if expected.starts_with(data) {
        Match::Maybe
    } else {
        Match::No
    }
}

/// A handshake record that starts with a ClientHello.
fn tls(data: &[u8]) -> Match {
    let expected = [Some(0x16), Some(3), None, None, None, Some(1)];
    let fits = data
        .iter()
        .zip(expected)
        .all(|(byte, expected)| expected.is_none_or(|expected| *byte == expected));
    match (fits, data.len() >= expected.len()) {
        (false, _) => Match::No,
        (true, true) => Match::Yes,
        (true, false) => Match::Maybe,
    }
}

fn dtls(packet: &[u8]) -> bool {
    // Handshake, version 1.0 or 1.2, epoch 0, and a ClientHello that fits.
    packet.len() > 13
        && packet[0] == 0x16
        && packet[1] == 0xfe
        && matches!(packet[2], 0xff | 0xfd)
        && packet[3..5] == [0, 0]
        && usize::from(u16::from_be_bytes([packet[11], packet[12]])) <= packet.len() - 13
        && packet[13] == 1
}

fn stun(data: &[u8], whole: bool) -> Match {
    if data.first().is_some_and(|byte| byte & 0xc0 != 0) {
        return Match::No;
    }
    let cookie = data.get(4..).unwrap_or_default();
    match prefix(&cookie[..cookie.len().min(4)], &[0x21, 0x12, 0xa4, 0x42]) {
        Match::Yes if data.len() >= 20 => {
            let len = usize::from(u16::from_be_bytes([data[2], data[3]]));
            if len % 4 == 0 && (!whole || data.len() == 20 + len) {
                Match::Yes
            } else {
                Match::No
            }
        }
        Match::No => Match::No,
        _ => Match::Maybe,
    }
}

/// A long header Initial packet of a client.
fn quic(packet: &[u8]) -> bool {
    if packet.len() < 1200 || packet[0] & 0xc0 != 0xc0 {
        return false;
    }
    let initial = match u32::from_be_bytes([packet[1], packet[2], packet[3], packet[4]]) {
        // Version 1 and its drafts.
        1 | 0xff00_001d..=0xff00_0022 => 0,
        // Version 2.
        0x6b33_43cf => 1,
        _ => return false,
    };
    (packet[0] >> 4) & 3 == initial && packet[5] <= 20
}

fn dns_over_tcp(data: &[u8]) -> Match {
    let Some(message) = data.get(2..) else {
        return Match::Maybe;
    };
    let len = usize::from(u16::from_be_bytes([data[0], data[1]]));
    // Only the opcode and the counters are fixed, so check them as early as possible.
    let expected = [None, None, Some(0xf8), None, Some(0), Some(1), Some(0), Some(0)];
    let fits = message.iter().zip(expected).enumerate().all(|(i, (byte, expected))| {
        expected.is_none_or(|value| if i == 2 { byte & value == 0 } else { *byte == value })
    });
    if !fits || !(17..=4096).contains(&len) || message.len() > len {
        Match::No
    } else if message.len() < len {
        Match::Maybe
    } else if dns(message) {
        Match::Yes
    } else {
        Match::No
    }
}

/// A standard query with one question.
fn dns(message: &[u8]) -> bool {
    if message.len() < 17
        || message[2] & 0xf8 != 0
        || message[4..6] != [0, 1]
        || message[6..10] != [0, 0, 0, 0]
        || message[10] != 0
        || message[11] > 2
    {
        return false;
    }
    let mut rest = &message[12..];
    while let Some((&len, tail)) = rest.split_first() {
        if len == 0 {
            // Type and class. The class is IN, CH, HS or ANY.
            return tail.len() >= 4 && tail[2] & 0x7f == 0 && matches!(tail[3], 1 | 3 | 4 | 255);
        }
        let Some(tail) = tail.get(usize::from(len)..).filter(|_| len < 64) else {
            return false;
        };
        rest = tail;
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    const DNS: &[u8] = b"\x12\x34\x01\0\0\x01\0\0\0\0\0\0\x07example\x03org\0\0\x01\0\x01";

    fn stun_request() -> Vec<u8> {
        let mut packet = vec![0, 1, 0, 0, 0x21, 0x12, 0xa4, 0x42];
        packet.extend([7; 12]);
        packet
    }

    #[test]
    fn recognizes_tcp_protocols_from_the_first_bytes() {
        let mut dns = (DNS.len() as u16).to_be_bytes().to_vec();
        dns.extend(DNS);
        for (data, protocol, enough) in [
            (&b"\x16\x03\x01\x02\x00\x01\x00"[..], Protocol::Tls, 6),
            (b"SSH-2.0-OpenSSH_9.9\r\n", Protocol::Ssh, 4),
            (b"PUT /x HTTP/1.1\r\n", Protocol::Http, 4),
            (b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n", Protocol::Http, 16),
            (&stun_request(), Protocol::Stun, 20),
            (&dns, Protocol::Dns, dns.len()),
        ] {
            for len in 0..enough {
                assert_eq!(tcp(&data[..len]), Detected::NeedMore, "{protocol:?} {len}");
            }
            assert_eq!(tcp(&data[..enough]), Detected::Yes(protocol));
            assert_eq!(tcp(data), Detected::Yes(protocol));
        }
        for other in [&b"EHLO example.org\r\n"[..], b"\x13BitTorrent protocol", b"PUSH", &[255; 9]] {
            assert_eq!(tcp(other), Detected::No, "{other:?}");
        }
        // The server's half of a TLS handshake.
        assert_eq!(tcp(b"\x16\x03\x03\0\x50\x02"), Detected::No);
    }

    #[test]
    fn recognizes_udp_protocols_from_the_first_packet() {
        let mut dtls = vec![0x16, 0xfe, 0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 20, 1];
        dtls.extend([0; 19]);
        let mut quic = vec![0xc3, 0, 0, 0, 1, 8];
        quic.resize(1200, 0);
        assert_eq!(udp(DNS), Some(Protocol::Dns));
        assert_eq!(udp(&stun_request()), Some(Protocol::Stun));
        assert_eq!(udp(&dtls), Some(Protocol::Dtls));
        assert_eq!(udp(&quic), Some(Protocol::Quic));
        quic[0] = 0xe3; // Handshake
        for other in [&quic[..], &quic[..100], &DNS[..20], &dtls[..20], &[], &[0; 40]] {
            assert_eq!(udp(other), None);
        }
        // A reply is not a query.
        let mut reply = DNS.to_vec();
        reply[2] = 0x81;
        assert_eq!(udp(&reply), None);
    }
}
