//! Recognizes the protocol of a connection from the first bytes that the client sends.
use crate::{Protocol, ProtocolSet};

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

const HTTP_STARTS: [&[u8]; 10] = [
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

/// How one protocol is recognized. `None` if it does not use that transport.
struct Method {
    protocol: Protocol,
    /// The data can still be incomplete.
    tcp: Option<fn(&[u8]) -> Match>,
    /// The first packet settles it.
    udp: Option<fn(&[u8]) -> bool>,
}

const METHODS: [Method; Protocol::COUNT] = [
    Method {
        protocol: Protocol::Tls,
        tcp: Some(tls),
        udp: None,
    },
    Method {
        protocol: Protocol::Ssh,
        tcp: Some(|data| prefix(data, b"SSH-")),
        udp: None,
    },
    Method {
        protocol: Protocol::Http,
        tcp: Some(http),
        udp: None,
    },
    Method {
        protocol: Protocol::BitTorrent,
        tcp: Some(|data| prefix(data, b"\x13BitTorrent protocol")),
        udp: Some(bittorrent),
    },
    Method {
        protocol: Protocol::Rdp,
        tcp: Some(rdp),
        udp: None,
    },
    Method {
        protocol: Protocol::Smb,
        tcp: Some(smb),
        udp: None,
    },
    Method {
        protocol: Protocol::Mqtt,
        tcp: Some(mqtt),
        udp: None,
    },
    Method {
        protocol: Protocol::Postgres,
        tcp: Some(postgres),
        udp: None,
    },
    Method {
        protocol: Protocol::Quic,
        tcp: None,
        udp: Some(quic),
    },
    Method {
        protocol: Protocol::Stun,
        tcp: Some(|data| stun(data, false)),
        udp: Some(|packet| stun(packet, true) == Match::Yes),
    },
    Method {
        protocol: Protocol::Dtls,
        tcp: None,
        udp: Some(dtls),
    },
    Method {
        protocol: Protocol::WireGuard,
        tcp: None,
        udp: Some(wireguard),
    },
    Method {
        protocol: Protocol::Dns,
        tcp: Some(dns_over_tcp),
        udp: Some(dns),
    },
    Method {
        protocol: Protocol::Ntp,
        tcp: None,
        udp: Some(ntp),
    },
];

fn methods(wanted: ProtocolSet) -> impl Iterator<Item = &'static Method> {
    METHODS
        .iter()
        .filter(move |method| wanted.contains(method.protocol))
}

/// Only checks the `wanted` protocols.
pub(crate) fn tcp(data: &[u8], wanted: ProtocolSet) -> Detected {
    let mut result = Detected::No;
    for method in methods(wanted) {
        match method.tcp.map_or(Match::No, |check| check(data)) {
            Match::Yes => return Detected::Yes(method.protocol),
            Match::Maybe => result = Detected::NeedMore,
            Match::No => {}
        }
    }
    result
}

/// Only checks the `wanted` protocols.
pub(crate) fn udp(packet: &[u8], wanted: ProtocolSet) -> Option<Protocol> {
    methods(wanted)
        .find(|method| method.udp.is_some_and(|check| check(packet)))
        .map(|method| method.protocol)
}

fn http(data: &[u8]) -> Match {
    HTTP_STARTS
        .iter()
        .map(|start| prefix(data, start))
        .find(|found| *found != Match::No)
        .unwrap_or(Match::No)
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

/// `None` stands for any byte.
fn pattern(data: &[u8], expected: &[Option<u8>]) -> Match {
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

/// The first match, or whether one is still possible.
fn any(results: impl IntoIterator<Item = Match>) -> Match {
    let mut best = Match::No;
    for result in results {
        match result {
            Match::Yes => return Match::Yes,
            Match::Maybe => best = Match::Maybe,
            Match::No => {}
        }
    }
    best
}

/// A handshake record that starts with a ClientHello.
fn tls(data: &[u8]) -> Match {
    pattern(data, &[Some(0x16), Some(3), None, None, None, Some(1)])
}

/// A connection request of X.224 in a TPKT header.
fn rdp(data: &[u8]) -> Match {
    let header = [
        Some(3),
        Some(0),
        None,
        None,
        None,
        Some(0xe0),
        Some(0),
        Some(0),
    ];
    match pattern(data, &header) {
        // Both lengths count the same request.
        Match::Yes if u16::from_be_bytes([data[2], data[3]]) != u16::from(data[4]) + 5 => Match::No,
        result => result,
    }
}

/// The first message of version 1, or of version 2 and later.
fn smb(data: &[u8]) -> Match {
    any([0xff, 0xfe].map(|version| {
        let name = [Some(version), Some(b'S'), Some(b'M'), Some(b'B')];
        pattern(data, &[&[Some(0), None, None, None], &name[..]].concat())
    }))
}

/// A CONNECT packet: its length in 1 to 4 bytes, then the name of the protocol.
fn mqtt(data: &[u8]) -> Match {
    match data.split_first() {
        None => return Match::Maybe,
        Some((0x10, _)) => {}
        Some(_) => return Match::No,
    }
    let len = data[1..].iter().take(4).position(|byte| byte & 0x80 == 0);
    match len {
        Some(last) => {
            let name = &data[last + 2..];
            any([prefix(name, b"\0\x04MQTT"), prefix(name, b"\0\x06MQIsdp")])
        }
        None if data.len() < 5 => Match::Maybe,
        None => Match::No,
    }
}

/// A request for encryption, or the start of a session with version 3 of the protocol.
fn postgres(data: &[u8]) -> Match {
    let start = [
        Some(0),
        Some(0),
        None,
        None,
        Some(0),
        Some(3),
        Some(0),
        None,
    ];
    any([
        prefix(data, &[0, 0, 0, 8, 4, 210, 22, 47]),
        prefix(data, &[0, 0, 0, 8, 4, 210, 22, 48]),
        pattern(data, &start),
    ])
}

/// A DHT query, a request to a tracker, or the start of a uTP connection.
fn bittorrent(packet: &[u8]) -> bool {
    if packet.starts_with(b"d1:ad") {
        return packet.ends_with(b"1:y1:qe");
    }
    if packet.starts_with(&[0, 0, 4, 0x17, 0x27, 0x10, 0x19, 0x80, 0, 0, 0, 0]) {
        return packet.len() >= 16;
    }
    // Type SYN, version 1. Nothing was received yet, so there is no delay and nothing to confirm.
    packet.len() >= 20
        && packet[0] == 0x41
        && packet[8..12] == [0; 4]
        && packet[18..20] == [0; 2]
        && match packet[1] {
            0 => packet.len() == 20,
            // The list of extensions, with one entry of 8 bytes.
            2 => packet.len() == 30 && packet[20..22] == [0, 8],
            _ => false,
        }
}

/// The first message of a handshake has a fixed size.
fn wireguard(packet: &[u8]) -> bool {
    packet.len() == 148 && packet[..4] == [1, 0, 0, 0]
}

/// A request of a client with version 3 or 4, also with an MD5 or SHA-1 signature.
fn ntp(packet: &[u8]) -> bool {
    matches!(packet.len(), 48 | 68 | 72) && matches!(packet[0] & 0x3f, 0x1b | 0x23)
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
    let expected = [
        None,
        None,
        Some(0xf8),
        None,
        Some(0),
        Some(1),
        Some(0),
        Some(0),
    ];
    let fits = message
        .iter()
        .zip(expected)
        .enumerate()
        .all(|(i, (byte, expected))| {
            expected.is_none_or(|value| {
                if i == 2 {
                    byte & value == 0
                } else {
                    *byte == value
                }
            })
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

    fn tcp(data: &[u8]) -> Detected {
        super::tcp(data, ProtocolSet::ALL)
    }

    fn udp(packet: &[u8]) -> Option<Protocol> {
        super::udp(packet, ProtocolSet::ALL)
    }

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
            (b"\x13BitTorrent protocol\0\0", Protocol::BitTorrent, 20),
            (
                b"\x03\0\0\x13\x0e\xe0\0\0\0\0\0\x01\0\x08\0\x03\0\0\0",
                Protocol::Rdp,
                8,
            ),
            (b"\0\0\0\x45\xffSMBr", Protocol::Smb, 8),
            (b"\0\0\x01\x08\xfeSMB@", Protocol::Smb, 8),
            (b"\x10\x10\0\x04MQTT\x04\x02", Protocol::Mqtt, 8),
            (b"\x10\x90\x01\0\x06MQIsdp\x03", Protocol::Mqtt, 11),
            (b"\0\0\0\x08\x04\xd2\x16\x2f", Protocol::Postgres, 8),
            (b"\0\0\0\x29\0\x03\0\0user\0", Protocol::Postgres, 8),
            (&stun_request(), Protocol::Stun, 20),
            (&dns, Protocol::Dns, dns.len()),
        ] {
            for len in 0..enough {
                assert_eq!(tcp(&data[..len]), Detected::NeedMore, "{protocol:?} {len}");
            }
            assert_eq!(tcp(&data[..enough]), Detected::Yes(protocol));
            assert_eq!(tcp(data), Detected::Yes(protocol));
        }
        for other in [
            &b"EHLO example.org\r\n"[..],
            b"\x13BitTorrent?",
            b"PUSH",
            b"\x03\0\0\x13\x0f\xe0\0\0",
            b"\x10\xff\xff\xff\xff",
            &[255; 9],
        ] {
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
        let mut handshake = vec![1, 0, 0, 0];
        handshake.resize(148, 9);
        let mut time = vec![0x23, 0, 6, 0xec];
        time.resize(48, 0);
        let mut utp = vec![
            0x41, 0, 0x12, 0x34, 9, 9, 9, 9, 0, 0, 0, 0, 0, 16, 0, 0, 0x56, 0x78, 0, 0,
        ];
        let tracker = [
            0, 0, 4, 0x17, 0x27, 0x10, 0x19, 0x80, 0, 0, 0, 0, 1, 2, 3, 4,
        ];
        let ping = b"d1:ad2:id20:abcdefghij0123456789e1:q4:ping1:t2:aa1:y1:qe";
        assert_eq!(udp(&handshake), Some(Protocol::WireGuard));
        assert_eq!(udp(&handshake[..147]), None);
        assert_eq!(udp(&time), Some(Protocol::Ntp));
        time[0] = 0x24; // Server
        assert_eq!(udp(&time), None);
        assert_eq!(udp(&utp), Some(Protocol::BitTorrent));
        utp[1] = 2;
        utp.extend([0, 8, 0, 0, 0, 0, 0, 0, 0, 0]);
        assert_eq!(udp(&utp), Some(Protocol::BitTorrent));
        utp[19] = 1; // Confirms something
        assert_eq!(udp(&utp), None);
        assert_eq!(udp(&tracker), Some(Protocol::BitTorrent));
        assert_eq!(udp(ping), Some(Protocol::BitTorrent));
        assert_eq!(udp(b"d1:ad2:id20:"), None);
        assert_eq!(udp(DNS), Some(Protocol::Dns));
        assert_eq!(udp(&stun_request()), Some(Protocol::Stun));
        assert_eq!(udp(&dtls), Some(Protocol::Dtls));
        assert_eq!(udp(&quic), Some(Protocol::Quic));
        quic[0] = 0xe3; // Handshake
        for other in [
            &quic[..],
            &quic[..100],
            &DNS[..20],
            &dtls[..20],
            &[],
            &[0; 40],
        ] {
            assert_eq!(udp(other), None);
        }
        // A reply is not a query.
        let mut reply = DNS.to_vec();
        reply[2] = 0x81;
        assert_eq!(udp(&reply), None);
    }

    #[test]
    fn checks_only_the_wanted_protocols() {
        for (index, method) in METHODS.iter().enumerate() {
            assert_eq!(method.protocol as usize, index);
            assert_eq!(
                method.tcp.is_some(),
                ProtocolSet::TCP.contains(method.protocol)
            );
            assert_eq!(
                method.udp.is_some(),
                ProtocolSet::UDP.contains(method.protocol)
            );
        }
        let wanted = [Protocol::Tls, Protocol::Ssh, Protocol::Dtls]
            .into_iter()
            .collect();
        assert_eq!(
            super::tcp(b"SSH-2.0-x", wanted),
            Detected::Yes(Protocol::Ssh)
        );
        assert_eq!(super::tcp(b"GET / HTTP/1.1\r\n", wanted), Detected::No);
        // Could become a DNS query or a STUN message, but nobody asks for those.
        assert_eq!(super::tcp(&[0], ProtocolSet::ALL), Detected::NeedMore);
        assert_eq!(super::tcp(&[0], wanted), Detected::No);
        assert_eq!(super::tcp(b"", ProtocolSet::NONE), Detected::No);
        assert_eq!(super::udp(DNS, wanted), None);
        assert_eq!(super::udp(DNS, Protocol::Dns.into()), Some(Protocol::Dns));
    }
}
