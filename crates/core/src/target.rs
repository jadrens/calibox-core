//! Where a connection goes to, and how protocols write it down.
use anyhow::{Result, bail, ensure};
use std::{
    borrow::Cow,
    fmt,
    net::{IpAddr, Ipv6Addr, SocketAddr},
};
use tokio::io::{AsyncRead, AsyncReadExt};

/// Made from text, an IP literal always becomes [`Host::Ip`].
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum Host {
    Ip(IpAddr),
    Domain(String),
}

impl Host {
    pub fn ip(&self) -> Option<IpAddr> {
        match self {
            Self::Ip(ip) => Some(*ip),
            Self::Domain(_) => None,
        }
    }

    pub fn domain(&self) -> Option<&str> {
        match self {
            Self::Ip(_) => None,
            Self::Domain(name) => Some(name),
        }
    }

    /// Without brackets around IPv6.
    pub fn text(&self) -> Cow<'_, str> {
        match self {
            Self::Ip(ip) => Cow::Owned(ip.to_string()),
            Self::Domain(name) => Cow::Borrowed(name),
        }
    }

    pub fn is_empty(&self) -> bool {
        self.domain().is_some_and(str::is_empty)
    }
}

impl fmt::Display for Host {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Ip(ip) => ip.fmt(f),
            Self::Domain(name) => f.write_str(name),
        }
    }
}

impl From<IpAddr> for Host {
    fn from(ip: IpAddr) -> Self {
        Self::Ip(ip)
    }
}

impl From<String> for Host {
    fn from(text: String) -> Self {
        text.parse().map_or(Self::Domain(text), Self::Ip)
    }
}

impl From<&str> for Host {
    fn from(text: &str) -> Self {
        text.parse()
            .map_or_else(|_| Self::Domain(text.to_owned()), Self::Ip)
    }
}

impl PartialEq<str> for Host {
    fn eq(&self, text: &str) -> bool {
        *self.text() == *text
    }
}

impl PartialEq<&str> for Host {
    fn eq(&self, text: &&str) -> bool {
        self == *text
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Target {
    pub host: Host,
    pub port: u16,
}

impl Target {
    pub fn new(host: impl Into<Host>, port: u16) -> Self {
        Self {
            host: host.into(),
            port,
        }
    }

    /// `None` for a domain.
    pub fn addr(&self) -> Option<SocketAddr> {
        self.host.ip().map(|ip| SocketAddr::new(ip, self.port))
    }
}

/// `host:port`, with brackets around IPv6.
impl fmt::Display for Target {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.host {
            Host::Ip(IpAddr::V6(ip)) => write!(f, "[{ip}]:{}", self.port),
            _ => write!(f, "{}:{}", self.host, self.port),
        }
    }
}

impl From<SocketAddr> for Target {
    fn from(address: SocketAddr) -> Self {
        Self::new(address.ip(), address.port())
    }
}

/// The binary form of a target. Protocols only differ in the type numbers and the place of the port.
#[derive(Clone, Copy, Debug)]
pub struct AddressFormat {
    pub ipv4: u8,
    pub domain: u8,
    pub ipv6: u8,
    pub port_first: bool,
}

impl AddressFormat {
    /// SOCKS5 and Shadowsocks.
    pub const SOCKS: Self = Self {
        ipv4: 1,
        domain: 3,
        ipv6: 4,
        port_first: false,
    };
    pub const VLESS: Self = Self {
        ipv4: 1,
        domain: 2,
        ipv6: 3,
        port_first: true,
    };

    pub fn put(&self, buf: &mut Vec<u8>, target: &Target) -> Result<()> {
        let port = target.port.to_be_bytes();
        if self.port_first {
            buf.extend(port);
        }
        match &target.host {
            Host::Ip(IpAddr::V4(ip)) => {
                buf.push(self.ipv4);
                buf.extend(ip.octets());
            }
            Host::Ip(IpAddr::V6(ip)) => {
                buf.push(self.ipv6);
                buf.extend(ip.octets());
            }
            Host::Domain(name) => {
                ensure!(
                    (1..=255).contains(&name.len()),
                    "invalid length of the host name"
                );
                buf.extend([self.domain, name.len() as u8]);
                buf.extend(name.as_bytes());
            }
        }
        if !self.port_first {
            buf.extend(port);
        }
        Ok(())
    }

    /// Reads nothing beyond the target.
    pub async fn read(&self, input: &mut (impl AsyncRead + Unpin)) -> Result<Target> {
        let mut port = 0;
        if self.port_first {
            port = input.read_u16().await?;
        }
        let kind = input.read_u8().await?;
        let host = if kind == self.ipv4 {
            let mut ip = [0; 4];
            input.read_exact(&mut ip).await?;
            Host::Ip(ip.into())
        } else if kind == self.ipv6 {
            let mut ip = [0; 16];
            input.read_exact(&mut ip).await?;
            Host::Ip(ip.into())
        } else if kind == self.domain {
            let mut name = vec![0; input.read_u8().await?.into()];
            input.read_exact(&mut name).await?;
            String::from_utf8(name)?.into()
        } else {
            bail!("invalid address type {kind}")
        };
        if !self.port_first {
            port = input.read_u16().await?;
        }
        Ok(Target { host, port })
    }

    /// Takes a target off the front. `None` if the data ends too early.
    pub fn split<'a>(&self, data: &'a [u8]) -> Result<Option<(Target, &'a [u8])>> {
        let mut rest = data;
        let mut port = None;
        if self.port_first {
            port = take(&mut rest);
            if port.is_none() {
                return Ok(None);
            }
        }
        let Some([kind]) = take(&mut rest) else {
            return Ok(None);
        };
        let host = if kind == self.ipv4 {
            take::<4>(&mut rest).map(|ip| Host::Ip(ip.into()))
        } else if kind == self.ipv6 {
            take::<16>(&mut rest).map(|ip| Host::Ip(Ipv6Addr::from(ip).into()))
        } else if kind == self.domain {
            match rest.split_first() {
                Some((&len, name)) if name.len() >= len.into() => {
                    let (name, after) = name.split_at(len.into());
                    rest = after;
                    Some(std::str::from_utf8(name)?.into())
                }
                _ => None,
            }
        } else {
            bail!("invalid address type {kind}")
        };
        let Some(host) = host else {
            return Ok(None);
        };
        let Some(port) = port.or_else(|| take(&mut rest)) else {
            return Ok(None);
        };
        let port = u16::from_be_bytes(port);
        Ok(Some((Target { host, port }, rest)))
    }
}

fn take<const N: usize>(data: &mut &[u8]) -> Option<[u8; N]> {
    let (head, rest) = data.split_first_chunk()?;
    *data = rest;
    Some(*head)
}

#[cfg(test)]
mod tests {
    use super::*;

    const FORMATS: [AddressFormat; 2] = [AddressFormat::SOCKS, AddressFormat::VLESS];

    #[test]
    fn ip_literals_are_never_domains() {
        assert_eq!(Host::from("192.0.2.1").ip(), "192.0.2.1".parse().ok());
        assert_eq!(Host::from("::1".to_owned()).ip(), "::1".parse().ok());
        assert_eq!(Host::from("example.com").domain(), Some("example.com"));
        assert_eq!(Host::from("1.2.3").domain(), Some("1.2.3"));
        assert_eq!(Target::new("::1", 53).to_string(), "[::1]:53");
        assert_eq!(Target::new("a.test", 53).to_string(), "a.test:53");
    }

    #[tokio::test]
    async fn every_format_reads_what_it_writes() {
        for format in FORMATS {
            for host in ["192.0.2.1", "2001:db8::1", "example.com"] {
                let target = Target::new(host, 0x1234);
                let mut data = Vec::new();
                format.put(&mut data, &target).unwrap();
                for end in 0..data.len() {
                    assert!(format.split(&data[..end]).unwrap().is_none());
                    assert!(format.read(&mut &data[..end]).await.is_err());
                }
                data.extend(b"rest");
                let (found, rest) = format.split(&data).unwrap().unwrap();
                assert_eq!((found, rest), (target.clone(), &b"rest"[..]));
                let mut input = &data[..];
                assert_eq!(format.read(&mut input).await.unwrap(), target);
                assert_eq!(input, b"rest");
            }
        }
    }

    #[test]
    fn matches_the_wire_format_of_each_protocol() {
        let target = Target::new("a.b", 443);
        let mut socks = Vec::new();
        AddressFormat::SOCKS.put(&mut socks, &target).unwrap();
        assert_eq!(socks, b"\x03\x03a.b\x01\xbb");
        let mut vless = Vec::new();
        AddressFormat::VLESS.put(&mut vless, &target).unwrap();
        assert_eq!(vless, b"\x01\xbb\x02\x03a.b");
        let ip = Target::new("::1", 1);
        socks.clear();
        AddressFormat::SOCKS.put(&mut socks, &ip).unwrap();
        assert_eq!(socks[0], 4);
        vless.clear();
        AddressFormat::VLESS.put(&mut vless, &ip).unwrap();
        assert_eq!(vless[2], 3);
    }

    #[test]
    fn rejects_bad_names_and_types() {
        for format in FORMATS {
            for name in [String::new(), "a".repeat(256)] {
                assert!(format.put(&mut Vec::new(), &Target::new(name, 1)).is_err());
            }
        }
        assert!(AddressFormat::SOCKS.split(&[9, 0, 0]).is_err());
        assert!(AddressFormat::SOCKS.split(&[3, 1, 0xff, 0, 1]).is_err());
    }
}
