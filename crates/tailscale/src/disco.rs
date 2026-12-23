//! Messages between nodes that find a direct path, and the STUN requests for our own address.
use crate::key::{Public, Sealer};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

const MAGIC: &[u8] = "TS💬".as_bytes();
const PING: u8 = 1;
const PONG: u8 = 2;
const CALL_ME_MAYBE: u8 = 3;

pub(crate) type Transaction = [u8; 12];

#[derive(Debug, PartialEq)]
pub(crate) enum Message {
    Ping {
        id: Transaction,
        node: Public,
    },
    /// With the address from which the ping seemed to come.
    Pong {
        id: Transaction,
        seen: SocketAddr,
    },
    /// Asks the other node to send pings to these addresses.
    CallMeMaybe(Vec<SocketAddr>),
}

fn put_address(out: &mut Vec<u8>, address: &SocketAddr) {
    let ip = match address.ip() {
        IpAddr::V4(ip) => ip.to_ipv6_mapped(),
        IpAddr::V6(ip) => ip,
    };
    out.extend(ip.octets());
    out.extend(address.port().to_be_bytes());
}

fn get_address(data: &[u8]) -> SocketAddr {
    let ip: [u8; 16] = data[..16].try_into().unwrap();
    let port = u16::from_be_bytes([data[16], data[17]]);
    SocketAddr::new(Ipv6Addr::from(ip).to_canonical(), port)
}

impl Message {
    fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        match self {
            Self::Ping { id, node } => {
                out.extend([PING, 0]);
                out.extend(id);
                out.extend(node);
            }
            Self::Pong { id, seen } => {
                out.extend([PONG, 0]);
                out.extend(id);
                put_address(&mut out, seen);
            }
            Self::CallMeMaybe(addresses) => {
                out.extend([CALL_ME_MAYBE, 0]);
                for address in addresses {
                    put_address(&mut out, address);
                }
            }
        }
        out
    }

    fn decode(data: &[u8]) -> Option<Self> {
        let (header, data) = data.split_at_checked(2)?;
        Some(match header[0] {
            PING => Self::Ping {
                id: data.get(..12)?.try_into().unwrap(),
                node: data.get(12..44)?.try_into().unwrap(),
            },
            PONG => Self::Pong {
                id: data.get(..12)?.try_into().unwrap(),
                seen: get_address(data.get(12..30)?),
            },
            CALL_ME_MAYBE => Self::CallMeMaybe(data.chunks_exact(18).map(get_address).collect()),
            _ => return None,
        })
    }

    pub(crate) fn seal(&self, own: &Public, sealer: &Sealer) -> Vec<u8> {
        let mut out = MAGIC.to_vec();
        out.extend(own);
        out.extend(sealer.seal(&self.encode()));
        out
    }

    pub(crate) fn open(packet: &[u8], sealer: &Sealer) -> Option<Self> {
        Self::decode(&sealer.open(packet.get(MAGIC.len() + 32..)?)?)
    }
}

/// The key of the sender, if this is one of these messages.
pub(crate) fn sender(packet: &[u8]) -> Option<Public> {
    packet.strip_prefix(MAGIC)?.get(..32)?.try_into().ok()
}

const COOKIE: [u8; 4] = [0x21, 0x12, 0xa4, 0x42];

pub(crate) fn stun_request(id: Transaction) -> Vec<u8> {
    let mut out = vec![0, 1, 0, 20];
    out.extend(COOKIE);
    out.extend(id);
    // Tailscale's servers only answer requests with this name and a checksum.
    out.extend([0x80, 0x22, 0, 8]);
    out.extend(b"tailnode");
    let checksum = crc32(&out) ^ 0x5354_554e;
    out.extend([0x80, 0x28, 0, 4]);
    out.extend(checksum.to_be_bytes());
    out
}

fn crc32(data: &[u8]) -> u32 {
    !data.iter().fold(!0, |crc, byte| {
        (0..8).fold(crc ^ u32::from(*byte), |crc, _| {
            (crc >> 1) ^ (0xedb8_8320 & (crc & 1).wrapping_neg())
        })
    })
}

/// Returns the request it answers and our address as the server sees it.
pub(crate) fn stun_response(packet: &[u8]) -> Option<(Transaction, SocketAddr)> {
    if packet.len() < 20 || packet[..2] != [1, 1] || packet[4..8] != COOKIE {
        return None;
    }
    let id: Transaction = packet[8..20].try_into().unwrap();
    let mut rest = &packet[20..];
    let mut plain = None;
    while rest.len() >= 4 {
        let kind = u16::from_be_bytes([rest[0], rest[1]]);
        let len = usize::from(u16::from_be_bytes([rest[2], rest[3]]));
        let value = rest.get(4..4 + len)?;
        // The port and address are combined with the cookie and the request ID.
        let xor = matches!(kind, 0x0020 | 0x8020);
        if (xor || kind == 0x0001) && len >= 8 {
            let mask: Vec<u8> = COOKIE
                .iter()
                .chain(&id)
                .map(|b| if xor { *b } else { 0 })
                .collect();
            let port = u16::from_be_bytes([value[2] ^ mask[0], value[3] ^ mask[1]]);
            let bytes: Vec<u8> = value[4..].iter().zip(&mask).map(|(a, b)| a ^ b).collect();
            let ip = match value[1] {
                1 => IpAddr::V4(Ipv4Addr::from(<[u8; 4]>::try_from(&bytes[..4]).ok()?)),
                _ => IpAddr::V6(Ipv6Addr::from(<[u8; 16]>::try_from(bytes).ok()?)),
            };
            let address = SocketAddr::new(ip, port);
            if xor {
                return Some((id, address));
            }
            plain = Some((id, address));
        }
        rest = rest.get(4 + len.next_multiple_of(4)..).unwrap_or_default();
    }
    plain
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::key::Private;

    #[test]
    fn messages_survive_the_trip() {
        let (a, b) = (Private::random(), Private::random());
        let addresses = vec![
            "1.2.3.4:5".parse().unwrap(),
            "[2001:db8::1]:6".parse().unwrap(),
        ];
        for message in [
            Message::Ping {
                id: [1; 12],
                node: [2; 32],
            },
            Message::Pong {
                id: [3; 12],
                seen: addresses[0],
            },
            Message::CallMeMaybe(addresses),
        ] {
            let packet = message.seal(&a.public(), &a.sealer(&b.public()));
            assert_eq!(sender(&packet), Some(a.public()));
            assert_eq!(
                Message::open(&packet, &b.sealer(&a.public())),
                Some(message)
            );
            let mut damaged = packet.clone();
            *damaged.last_mut().unwrap() ^= 1;
            assert_eq!(Message::open(&damaged, &b.sealer(&a.public())), None);
        }
        for len in 0..80 {
            assert_eq!(Message::open(&vec![0; len], &b.sealer(&a.public())), None);
        }
    }

    #[test]
    fn reads_stun_answers() {
        assert_eq!(crc32(b"123456789"), 0xcbf4_3926);
        let request = stun_request([7; 12]);
        assert_eq!(request.len(), 20 + usize::from(request[3]));
        let mut answer = vec![1, 1, 0, 12];
        answer.extend(COOKIE);
        answer.extend([7; 12]);
        answer.extend([0, 0x20, 0, 8, 0, 1, 0x12 ^ 0x21, 0x34 ^ 0x12]);
        answer.extend([192 ^ 0x21, 0x12, 2 ^ 0xa4, 1 ^ 0x42]);
        let expected = "192.0.2.1:4660".parse().unwrap();
        assert_eq!(stun_response(&answer), Some(([7; 12], expected)));
        for len in 0..answer.len() {
            assert_eq!(stun_response(&answer[..len]), None);
        }
    }
}
