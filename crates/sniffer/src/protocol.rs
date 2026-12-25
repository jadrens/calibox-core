use std::ops::{BitAnd, BitOr};

/// Application protocols, in the order in which they are checked.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Protocol {
    Tls,
    Ssh,
    Http,
    BitTorrent,
    Rdp,
    Smb,
    Mqtt,
    Postgres,
    Quic,
    Stun,
    Dtls,
    WireGuard,
    Dns,
    Ntp,
}

impl Protocol {
    pub const COUNT: usize = 14;
    pub const ALL: [Self; Self::COUNT] = [
        Self::Tls,
        Self::Ssh,
        Self::Http,
        Self::BitTorrent,
        Self::Rdp,
        Self::Smb,
        Self::Mqtt,
        Self::Postgres,
        Self::Quic,
        Self::Stun,
        Self::Dtls,
        Self::WireGuard,
        Self::Dns,
        Self::Ntp,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Tls => "tls",
            Self::Ssh => "ssh",
            Self::Http => "http",
            Self::BitTorrent => "bittorrent",
            Self::Rdp => "rdp",
            Self::Smb => "smb",
            Self::Mqtt => "mqtt",
            Self::Postgres => "postgres",
            Self::Quic => "quic",
            Self::Stun => "stun",
            Self::Dtls => "dtls",
            Self::WireGuard => "wireguard",
            Self::Dns => "dns",
            Self::Ntp => "ntp",
        }
    }

    pub fn parse(name: &str) -> Option<Self> {
        Self::ALL
            .into_iter()
            .find(|protocol| protocol.as_str() == name)
    }
}

/// One bit for each protocol.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct ProtocolSet(u16);

impl ProtocolSet {
    pub const NONE: Self = Self(0);
    pub const ALL: Self = Self((1 << Protocol::COUNT) - 1);
    /// Those that can be recognized in a TCP connection.
    pub const TCP: Self = Self::of(&[
        Protocol::Tls,
        Protocol::Ssh,
        Protocol::Http,
        Protocol::BitTorrent,
        Protocol::Rdp,
        Protocol::Smb,
        Protocol::Mqtt,
        Protocol::Postgres,
        Protocol::Stun,
        Protocol::Dns,
    ]);
    /// Those that can be recognized in a UDP session.
    pub const UDP: Self = Self::of(&[
        Protocol::BitTorrent,
        Protocol::Quic,
        Protocol::Stun,
        Protocol::Dtls,
        Protocol::WireGuard,
        Protocol::Dns,
        Protocol::Ntp,
    ]);

    const fn of(protocols: &[Protocol]) -> Self {
        let (mut set, mut index) = (0, 0);
        while index < protocols.len() {
            set |= 1 << protocols[index] as u8;
            index += 1;
        }
        Self(set)
    }

    pub fn is_empty(self) -> bool {
        self.0 == 0
    }

    pub fn contains(self, protocol: Protocol) -> bool {
        !(self & protocol.into()).is_empty()
    }

    pub fn first(self) -> Option<Protocol> {
        Protocol::ALL
            .into_iter()
            .find(|protocol| self.contains(*protocol))
    }

    pub fn without(self, other: Self) -> Self {
        Self(self.0 & !other.0)
    }
}

impl From<Protocol> for ProtocolSet {
    fn from(protocol: Protocol) -> Self {
        Self(1 << protocol as u8)
    }
}

impl FromIterator<Protocol> for ProtocolSet {
    fn from_iter<T: IntoIterator<Item = Protocol>>(protocols: T) -> Self {
        protocols
            .into_iter()
            .fold(Self::NONE, |set, protocol| set | protocol.into())
    }
}

impl BitOr for ProtocolSet {
    type Output = Self;
    fn bitor(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }
}

impl BitAnd for ProtocolSet {
    type Output = Self;
    fn bitand(self, other: Self) -> Self {
        Self(self.0 & other.0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn each_protocol_has_a_name_and_a_bit() {
        let mut set = ProtocolSet::NONE;
        for (index, protocol) in Protocol::ALL.into_iter().enumerate() {
            assert_eq!(protocol as usize, index);
            assert_eq!(Protocol::parse(protocol.as_str()), Some(protocol));
            assert!(!set.contains(protocol));
            set = set | protocol.into();
            assert!(set.contains(protocol));
        }
        assert_eq!(set, ProtocolSet::ALL);
        assert_eq!(set, Protocol::ALL.into_iter().collect());
        assert_eq!(
            set.without(Protocol::Tls.into()) & Protocol::Tls.into(),
            ProtocolSet::NONE
        );
        assert_eq!(Protocol::parse("ftp"), None);
    }
}
