use anyhow::{Context, Result, bail, ensure};
use ipnet::IpNet;
use serde::{Deserialize, Deserializer, Serialize, Serializer, de};
use std::fmt;
use std::net::IpAddr;
use std::ops::RangeInclusive;

pub const DEFAULT_TIMEOUT_MS: u64 = 100;
pub const MAX_TIMEOUT_MS: u64 = 10_000;

fn default_true() -> bool {
    true
}

fn default_timeout() -> u64 {
    DEFAULT_TIMEOUT_MS
}

#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields, rename_all = "kebab-case")]
pub struct Config {
    pub enable: bool,
    #[serde(default = "default_true", rename = "enable-parse-pure-ip")]
    pub parse_pure_ip: bool,
    #[serde(default = "default_true", rename = "enable-force-dns-mapping")]
    pub force_dns_mapping: bool,
    #[serde(default = "default_true", rename = "enable-override-destination")]
    pub override_destination: bool,
    #[serde(default = "default_timeout")]
    pub timeout: u64,
    pub sniff: Option<SniffProtocols>,
    pub force_domain: Vec<String>,
    pub skip_domain: Vec<String>,
    pub skip_src_address: Vec<String>,
    pub skip_dst_address: Vec<String>,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            enable: false,
            parse_pure_ip: true,
            force_dns_mapping: true,
            override_destination: true,
            timeout: DEFAULT_TIMEOUT_MS,
            sniff: None,
            force_domain: Vec::new(),
            skip_domain: Vec::new(),
            skip_src_address: Vec::new(),
            skip_dst_address: Vec::new(),
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields, rename_all = "kebab-case")]
pub struct SniffProtocols {
    pub http: Option<ProtocolConfig>,
    pub tls: Option<ProtocolConfig>,
    pub quic: Option<ProtocolConfig>,
}

impl SniffProtocols {
    pub fn default_enabled() -> Self {
        Self {
            http: Some(ProtocolConfig {
                ports: vec![PortRange::single(80), PortRange::range(8080, 8880)],
                override_destination: None,
            }),
            tls: Some(ProtocolConfig {
                ports: vec![PortRange::single(443), PortRange::single(8443)],
                override_destination: None,
            }),
            quic: Some(ProtocolConfig {
                ports: vec![PortRange::single(443), PortRange::single(8443)],
                override_destination: None,
            }),
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields, rename_all = "kebab-case")]
pub struct ProtocolConfig {
    pub ports: Vec<PortRange>,
    #[serde(rename = "enable-override-destination")]
    pub override_destination: Option<bool>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PortRange {
    pub start: u16,
    pub end: u16,
}

impl PortRange {
    pub const fn single(port: u16) -> Self {
        Self {
            start: port,
            end: port,
        }
    }

    pub const fn range(start: u16, end: u16) -> Self {
        Self { start, end }
    }

    pub fn contains(self, port: u16) -> bool {
        (self.start..=self.end).contains(&port)
    }

    pub fn as_range(self) -> RangeInclusive<u16> {
        self.start..=self.end
    }

    fn parse_str(raw: &str) -> Result<Self> {
        let s = raw.trim();
        ensure!(!s.is_empty(), "empty port range");
        if let Some((a, b)) = s.split_once('-') {
            let start: u16 = a.trim().parse().context("invalid port range start")?;
            let end: u16 = b.trim().parse().context("invalid port range end")?;
            ensure!(
                start != 0 && end != 0 && start <= end,
                "invalid port range {s}"
            );
            Ok(Self { start, end })
        } else {
            let port: u16 = s.parse().context("invalid port number")?;
            ensure!(port != 0, "port must be nonzero");
            Ok(Self::single(port))
        }
    }
}

impl fmt::Display for PortRange {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.start == self.end {
            write!(f, "{}", self.start)
        } else {
            write!(f, "{}-{}", self.start, self.end)
        }
    }
}

impl Serialize for PortRange {
    fn serialize<S: Serializer>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error> {
        if self.start == self.end {
            serializer.serialize_u16(self.start)
        } else {
            serializer.serialize_str(&self.to_string())
        }
    }
}

impl<'de> Deserialize<'de> for PortRange {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> std::result::Result<Self, D::Error> {
        struct Visitor;

        impl de::Visitor<'_> for Visitor {
            type Value = PortRange;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a port number or port range string like \"8080-8880\"")
            }

            fn visit_u64<E: de::Error>(self, v: u64) -> std::result::Result<Self::Value, E> {
                let port = u16::try_from(v).map_err(|_| E::custom("port out of range"))?;
                if port == 0 {
                    return Err(E::custom("port must be nonzero"));
                }
                Ok(PortRange::single(port))
            }

            fn visit_i64<E: de::Error>(self, v: i64) -> std::result::Result<Self::Value, E> {
                if v <= 0 || v > u16::MAX as i64 {
                    return Err(E::custom("port out of range"));
                }
                Ok(PortRange::single(v as u16))
            }

            fn visit_str<E: de::Error>(self, v: &str) -> std::result::Result<Self::Value, E> {
                PortRange::parse_str(v).map_err(E::custom)
            }
        }

        deserializer.deserialize_any(Visitor)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DomainPattern {
    Exact(String),
    SingleLabel(String),
    Suffix(String),
}

impl DomainPattern {
    pub fn parse(raw: &str) -> Result<Self> {
        let s = raw.trim().trim_end_matches('.').to_ascii_lowercase();
        ensure!(!s.is_empty(), "empty domain pattern");
        if let Some(rest) = s.strip_prefix("+.") {
            ensure!(!rest.is_empty(), "invalid suffix pattern {raw}");
            Ok(Self::Suffix(rest.to_owned()))
        } else if let Some(rest) = s.strip_prefix("*.") {
            ensure!(!rest.is_empty(), "invalid wildcard pattern {raw}");
            Ok(Self::SingleLabel(rest.to_owned()))
        } else {
            Ok(Self::Exact(s))
        }
    }

    pub fn matches(&self, domain: &str) -> bool {
        let d = domain.trim().trim_end_matches('.').to_ascii_lowercase();
        if d.is_empty() {
            return false;
        }
        match self {
            Self::Exact(target) => d == *target,
            Self::SingleLabel(suffix) => d
                .strip_suffix(suffix.as_str())
                .and_then(|prefix| prefix.strip_suffix('.'))
                .is_some_and(|label| !label.is_empty() && !label.contains('.')),
            Self::Suffix(suffix) => {
                d == *suffix
                    || d.strip_suffix(suffix.as_str())
                        .is_some_and(|prefix| prefix.ends_with('.'))
            }
        }
    }
}

pub fn parse_cidr_or_ip(raw: &str) -> Result<IpNet> {
    let s = raw.trim();
    ensure!(!s.is_empty(), "empty IP/CIDR filter");
    if let Ok(net) = s.parse::<IpNet>() {
        return Ok(net);
    }
    if let Ok(ip) = s.parse::<IpAddr>() {
        return Ok(IpNet::from(ip));
    }
    bail!("invalid IP or CIDR: {raw}")
}

impl Config {
    pub fn validate(&self) -> Result<()> {
        ensure!(
            (1..=MAX_TIMEOUT_MS).contains(&self.timeout),
            "sniffer timeout must be within 1..={MAX_TIMEOUT_MS} ms"
        );
        if let Some(sniff) = &self.sniff {
            for (name, proto) in [
                ("http", &sniff.http),
                ("tls", &sniff.tls),
                ("quic", &sniff.quic),
            ] {
                if let Some(cfg) = proto {
                    for range in &cfg.ports {
                        ensure!(
                            range.start != 0 && range.start <= range.end,
                            "invalid {name} sniffer port range {range}"
                        );
                    }
                }
            }
        }
        for pattern in &self.force_domain {
            DomainPattern::parse(pattern).with_context(|| format!("force-domain {pattern}"))?;
        }
        for pattern in &self.skip_domain {
            DomainPattern::parse(pattern).with_context(|| format!("skip-domain {pattern}"))?;
        }
        for addr in &self.skip_src_address {
            parse_cidr_or_ip(addr).with_context(|| format!("skip-src-address {addr}"))?;
        }
        for addr in &self.skip_dst_address {
            parse_cidr_or_ip(addr).with_context(|| format!("skip-dst-address {addr}"))?;
        }
        Ok(())
    }
}
