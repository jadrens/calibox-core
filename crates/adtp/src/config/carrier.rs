use std::path::PathBuf;

use calibox_transport::ftcp::{FtcpMode, FtcpModes};
use rand::Rng;
use serde::{Deserialize, Deserializer, Serialize, de::Error as _};

use super::protocol::CipherSuite;
use crate::error::{AdtpError, Result};

/// Outer transport carrier variant determined directly by `transport.type`
/// (`adtp-udp`, `adtp-udp-obfs`, `adtp-udp-quic`, `adtp-ftcp`, or `adtp-ftcp-tls`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum CarrierKind {
    #[default]
    Udp,
    UdpQuic,
    UdpObfs,
    Ftcp,
    FtcpTls,
}

impl CarrierKind {
    pub const fn is_fake_tcp(self) -> bool {
        matches!(self, Self::Ftcp | Self::FtcpTls)
    }
}

/// Who writes the first packets of an `adtp-udp-quic` client.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Fingerprint {
    /// Our own imitation of Chrome.
    #[default]
    Basic,
    /// libcronet, the network stack of Chromium.
    Cronet,
}

/// Kernel driver of `ftcp-mode: driver`. `Default` picks the best one available, eBPF today.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum DriverType {
    #[default]
    Default,
    Ebpf,
}

/// eBPF object source for `ftcp-mode: driver`: `"built-in"` (default) or a custom `.o` file path.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub enum EbpfObject {
    #[default]
    BuiltIn,
    Path(PathBuf),
}

impl EbpfObject {
    pub fn is_built_in(&self) -> bool {
        matches!(self, Self::BuiltIn)
    }

    pub fn as_path(&self) -> Option<&std::path::Path> {
        match self {
            Self::BuiltIn => None,
            Self::Path(p) => Some(p.as_path()),
        }
    }
}

impl Serialize for EbpfObject {
    fn serialize<S: serde::Serializer>(
        &self,
        serializer: S,
    ) -> std::result::Result<S::Ok, S::Error> {
        match self {
            Self::BuiltIn => serializer.serialize_str("built-in"),
            Self::Path(p) => serializer.serialize_str(&p.to_string_lossy()),
        }
    }
}

impl<'de> Deserialize<'de> for EbpfObject {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> std::result::Result<Self, D::Error> {
        let raw = String::deserialize(deserializer)?;
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Err(D::Error::custom(
                "ebpf-object cannot be empty; use 'built-in' or a file path",
            ));
        }
        if trimmed == "built-in" {
            Ok(Self::BuiltIn)
        } else {
            Ok(Self::Path(PathBuf::from(trimmed)))
        }
    }
}

/// Dedicated TUN interface IP + prefix length in CIDR notation (`IP/prefix`, e.g. `100.127.250.1/30`).
///
/// With `ftcp-mode: tun`, `addr` is assigned to the kernel-side TUN device (e.g. `.1`), while
/// the adjacent host IP in the subnet (e.g. `.2`) is used by the user-space ADTP Fake-TCP stack.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TunIpCidr {
    pub addr: std::net::IpAddr,
    pub prefix_len: u8,
}

impl TunIpCidr {
    pub fn parse_str(raw: &str) -> std::result::Result<Self, String> {
        let s = raw.trim();
        let Some((ip_part, prefix_part)) = s.split_once('/') else {
            return Err(format!(
                "tun-ip '{raw}' must be in CIDR format 'IP/prefix' (e.g. '100.127.250.1/30')"
            ));
        };
        let addr: std::net::IpAddr = ip_part
            .trim()
            .parse()
            .map_err(|_| format!("invalid IP address in tun-ip '{raw}'"))?;
        let prefix_len: u8 = prefix_part
            .trim()
            .parse()
            .map_err(|_| format!("invalid prefix length in tun-ip '{raw}'"))?;
        match addr {
            std::net::IpAddr::V4(v4) => {
                if v4.is_unspecified() {
                    return Err(format!(
                        "tun-ip '{raw}' cannot use unspecified 0.0.0.0; specify a concrete TUN host CIDR like '100.127.250.1/30' or omit tun-ip for auto-allocation"
                    ));
                }
                if !(1..=30).contains(&prefix_len) {
                    return Err(format!(
                        "IPv4 tun-ip '{raw}' prefix length must be in 1..=30 (needs both kernel TUN IP and virtual Fake-TCP peer IP)"
                    ));
                }
                let u = u32::from(v4);
                let host_mask = (1u32 << (32 - prefix_len)) - 1;
                let host_part = u & host_mask;
                if host_part == 0 || host_part == host_mask {
                    return Err(format!(
                        "IPv4 tun-ip '{raw}' must be a usable host address inside the subnet, not network/broadcast"
                    ));
                }
            }
            std::net::IpAddr::V6(v6) => {
                if v6.is_unspecified() {
                    return Err(format!("tun-ip '{raw}' cannot use unspecified ::"));
                }
                if !(1..=126).contains(&prefix_len) {
                    return Err(format!(
                        "IPv6 tun-ip '{raw}' prefix length must be in 1..=126"
                    ));
                }
                if v6.to_ipv4_mapped().is_some() {
                    return Err(format!("tun-ip '{raw}' must be written as an IPv4 address"));
                }
                if u128::from(v6) & ((1 << (128 - prefix_len)) - 1) == 0 {
                    return Err(format!(
                        "IPv6 tun-ip '{raw}' must not be the first address of the subnet, which means any router in it"
                    ));
                }
            }
        }
        Ok(Self { addr, prefix_len })
    }

    /// The address of the Fake-TCP stack: the next one in the subnet, or the one before the last.
    pub fn peer(self) -> std::net::IpAddr {
        match self.addr {
            std::net::IpAddr::V4(host) => {
                let mask = (1u32 << (32 - self.prefix_len)) - 1;
                let host = u32::from(host);
                // The last address is the broadcast address.
                let last = host & mask == mask - 1;
                std::net::Ipv4Addr::from(if last { host - 1 } else { host + 1 }).into()
            }
            std::net::IpAddr::V6(host) => {
                let mask = (1u128 << (128 - self.prefix_len)) - 1;
                let host = u128::from(host);
                let last = host & mask == mask;
                std::net::Ipv6Addr::from(if last { host - 1 } else { host + 1 }).into()
            }
        }
    }
}

impl std::fmt::Display for TunIpCidr {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}/{}", self.addr, self.prefix_len)
    }
}

impl Serialize for TunIpCidr {
    fn serialize<S: serde::Serializer>(
        &self,
        serializer: S,
    ) -> std::result::Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.to_string())
    }
}

impl<'de> Deserialize<'de> for TunIpCidr {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> std::result::Result<Self, D::Error> {
        let raw = String::deserialize(deserializer)?;
        Self::parse_str(&raw).map_err(D::Error::custom)
    }
}

/// Carrier-specific options for `adtp-udp-obfs`, `adtp-udp-quic`, `adtp-ftcp`, and `adtp-ftcp-tls`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "kebab-case", deny_unknown_fields)]
pub struct CarrierOptions {
    /// Server name in the ClientHello of `adtp-udp-quic` or `adtp-ftcp-tls`. Clients only.
    pub sni: Option<String>,
    /// Site that `adtp-udp-quic` or `adtp-ftcp-tls` shows to strangers. Servers only.
    pub target: Option<String>,
    /// Whether `target` is an in-process loopback `CoverListener` answering any SNI with our certificate.
    #[serde(skip)]
    pub own_cover: bool,
    /// Whether `adtp-udp-quic` or `adtp-ftcp-tls` clients send 0-RTT early data.
    #[serde(skip)]
    pub zero_rtt: bool,
    /// Who writes the first packets of an `adtp-udp-quic` client.
    #[serde(skip)]
    pub fingerprint: Fingerprint,
    /// Whether an `adtp-ftcp-tls` client asks to send lost segments again.
    #[serde(skip)]
    pub fill_holes: bool,
    /// Keys of `adtp-udp-quic` or `adtp-ftcp-tls`: one for a client, all of them for a server.
    #[serde(skip)]
    pub psks: Vec<[u8; 32]>,
    /// Anti-replay clock-skew window in milliseconds for `adtp-ftcp-tls` server handshakes.
    #[serde(skip)]
    pub replay_window_ms: u64,
    /// Anti-replay cache capacity per bucket for `adtp-ftcp-tls` server handshakes.
    #[serde(skip)]
    pub replay_cache_capacity: usize,
    /// Handshake timeout in milliseconds for `adtp-ftcp-tls`, and for the helper of
    /// `fingerprint: cronet`.
    #[serde(skip)]
    pub handshake_timeout_ms: u64,
    /// Password that scrambles the datagrams of `adtp-udp-obfs`, the same on both ends.
    pub obfs_password: Option<String>,
    /// The ways to make Fake-TCP that `adtp-ftcp` or `adtp-ftcp-tls` may use, tried in this order.
    pub ftcp_mode: FtcpModes,
    /// Kernel driver of `ftcp-mode: driver`.
    pub driver_type: DriverType,
    /// Physical NIC name for the eBPF TC/XDP attachment of `ftcp-mode: driver` (auto-detected if `None`).
    pub driver_iface: Option<String>,
    /// eBPF object for `ftcp-mode: driver`: `"built-in"` (default) or a custom `.o` file path.
    pub ebpf_object: EbpfObject,
    /// Dedicated TUN device name for `ftcp-mode: tun` (optional, auto-assigned if `None`).
    pub tun_name: Option<String>,
    /// Dedicated TUN CIDR (`IP/prefix`, e.g. `100.127.250.1/30`) for `ftcp-mode: tun` (auto-allocated if `None`).
    pub tun_ip: Option<TunIpCidr>,
    /// Allow a server-side `ftcp-mode: driver` listener to also accept plain `adtp-udp` packets on the same port.
    pub allow_udp_fallback: bool,
    /// TCP Fast Open for `adtp-ftcp`: the first packets travel in the SYN.
    pub tfo: bool,
    /// Optional socket/egress binding (interface, source IP, routing mark).
    #[serde(skip)]
    pub bind: calibox_transport::net::BindOptions,
}

impl Default for CarrierOptions {
    fn default() -> Self {
        Self {
            sni: None,
            target: None,
            own_cover: false,
            zero_rtt: false,
            fingerprint: Fingerprint::Basic,
            fill_holes: false,
            psks: Vec::new(),
            replay_window_ms: 30_000,
            replay_cache_capacity: 65_536,
            handshake_timeout_ms: 5_000,
            obfs_password: None,
            ftcp_mode: FtcpModes::Auto,
            driver_type: DriverType::Default,
            driver_iface: None,
            ebpf_object: EbpfObject::BuiltIn,
            tun_name: None,
            tun_ip: None,
            allow_udp_fallback: false,
            tfo: false,
            bind: calibox_transport::net::BindOptions::default(),
        }
    }
}

impl CarrierOptions {
    pub fn validate_for_carrier(&self, carrier: CarrierKind) -> Result<()> {
        if let Some(sni) = &self.sni {
            if !matches!(carrier, CarrierKind::UdpQuic | CarrierKind::FtcpTls) {
                return Err(AdtpError::InvalidConfig(
                    "sni is only valid on adtp-udp-quic or adtp-ftcp-tls transport".into(),
                ));
            }
            if !is_host_name(sni) {
                return Err(AdtpError::InvalidConfig(
                    "sni must be a host name such as 'www.example.com'".into(),
                ));
            }
        }
        if let Some(target) = &self.target {
            if !matches!(carrier, CarrierKind::UdpQuic | CarrierKind::FtcpTls) {
                return Err(AdtpError::InvalidConfig(
                    "target is only valid on adtp-udp-quic or adtp-ftcp-tls transport".into(),
                ));
            }
            if crate::carrier::quic::Target::parse(target).is_none() {
                return Err(AdtpError::InvalidConfig(
                    "target must be host:port or a local port".into(),
                ));
            }
        }
        if self.fingerprint == Fingerprint::Cronet {
            let problem = if carrier != CarrierKind::UdpQuic {
                Some("is only valid on adtp-udp-quic transport")
            } else if self.zero_rtt {
                // libcronet has no session ticket of the disguise's website.
                Some("does not work with send-earlydata")
            } else if !cfg!(any(target_os = "linux", windows)) {
                Some("is only supported on Linux and Windows")
            } else {
                None
            };
            if let Some(problem) = problem {
                return Err(AdtpError::InvalidConfig(format!(
                    "fingerprint: cronet {problem}"
                )));
            }
        }
        if self.fill_holes && carrier != CarrierKind::FtcpTls {
            return Err(AdtpError::InvalidConfig(
                "fill-holes is only valid on adtp-ftcp-tls transport".into(),
            ));
        }
        if carrier == CarrierKind::UdpQuic && self.psks.is_empty() {
            return Err(AdtpError::InvalidConfig(
                "adtp-udp-quic transport requires a psk".into(),
            ));
        }
        if carrier == CarrierKind::FtcpTls && self.psks.is_empty() {
            return Err(AdtpError::InvalidConfig(
                "adtp-ftcp-tls transport requires a psk".into(),
            ));
        }
        match &self.obfs_password {
            Some(_) if carrier != CarrierKind::UdpObfs => {
                return Err(AdtpError::InvalidConfig(
                    "obfs-password is only valid on adtp-udp-obfs transport".into(),
                ));
            }
            None if carrier == CarrierKind::UdpObfs => {
                return Err(AdtpError::InvalidConfig(
                    "adtp-udp-obfs transport requires obfs-password".into(),
                ));
            }
            Some(password) if !(4..=4096).contains(&password.len()) => {
                return Err(AdtpError::InvalidConfig(
                    "obfs-password must be 4 to 4096 bytes".into(),
                ));
            }
            _ => {}
        }

        if !carrier.is_fake_tcp() && self.ftcp_mode != FtcpModes::Auto {
            return Err(AdtpError::InvalidConfig(
                "ftcp-mode is only valid on adtp-ftcp or adtp-ftcp-tls transport".into(),
            ));
        }
        if !carrier.is_fake_tcp() && self.tfo {
            return Err(AdtpError::InvalidConfig(
                "tfo is only valid on adtp-ftcp or adtp-ftcp-tls transport".into(),
            ));
        }
        for (name, set, mode) in [
            (
                "driver-type",
                self.driver_type != DriverType::Default,
                FtcpMode::Driver,
            ),
            (
                "driver-iface",
                self.driver_iface.is_some(),
                FtcpMode::Driver,
            ),
            (
                "ebpf-object",
                !self.ebpf_object.is_built_in(),
                FtcpMode::Driver,
            ),
            ("tun-name", self.tun_name.is_some(), FtcpMode::Tun),
            ("tun-ip", self.tun_ip.is_some(), FtcpMode::Tun),
        ] {
            if set && !(carrier.is_fake_tcp() && self.ftcp_mode.contains(mode)) {
                return Err(AdtpError::InvalidConfig(format!(
                    "{name} is only valid on adtp-ftcp or adtp-ftcp-tls transport whose ftcp-mode can be {mode}"
                )));
            }
        }
        if self.allow_udp_fallback
            && !(carrier == CarrierKind::Ftcp && self.ftcp_mode.is_only(FtcpMode::Driver))
        {
            return Err(AdtpError::InvalidConfig(
                "allow-udp-fallback is only valid on adtp-ftcp transport with ftcp-mode: driver"
                    .into(),
            ));
        }
        for (name, value) in [
            ("driver-iface", &self.driver_iface),
            ("tun-name", &self.tun_name),
        ] {
            if value.as_ref().is_some_and(|v| v.trim().is_empty()) {
                return Err(AdtpError::InvalidConfig(format!("{name} cannot be empty")));
            }
        }
        Ok(())
    }
}

/// `adtp-udp-quic` and `adtp-ftcp-tls` hide packets that ADTP has encrypted;
/// they do not encrypt steady-state payloads a second time.
pub(super) fn validate_disguise_cipher(carrier: CarrierKind, cipher: CipherSuite) -> Result<()> {
    if carrier == CarrierKind::UdpQuic && cipher.is_none() {
        return Err(AdtpError::InvalidConfig(
            "adtp-udp-quic transport requires an encrypted cipher (for example 'cipher: auto')"
                .into(),
        ));
    }
    if carrier == CarrierKind::FtcpTls && cipher.is_none() {
        return Err(AdtpError::InvalidConfig(
            "adtp-ftcp-tls transport requires an encrypted cipher (for example 'cipher: auto')"
                .into(),
        ));
    }
    Ok(())
}

fn is_host_name(name: &str) -> bool {
    name.len() <= 253
        && name.parse::<std::net::IpAddr>().is_err()
        && name.split('.').all(|label| {
            (1..=63).contains(&label.len())
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
}

/// Destination port set for ADTP port-hopping (comma-separated ports or `start-end` ranges,
/// e.g. `"8443,20000-20100"`). Works with both `adtp-udp` and `adtp-ftcp` carriers.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HopPorts {
    ranges: Vec<(u16, u16)>,
    count: u32,
}

impl HopPorts {
    pub fn parse(spec: &str) -> Result<Self> {
        let trimmed = spec.trim();
        if trimmed.is_empty() {
            return Err(AdtpError::InvalidConfig(
                "hop-ports must not be empty".into(),
            ));
        }
        let mut ranges = Vec::new();
        for item in trimmed.split(',') {
            let item = item.trim();
            if item.is_empty() {
                return Err(AdtpError::InvalidConfig(format!(
                    "invalid empty entry in hop-ports '{spec}'"
                )));
            }
            let (first_s, last_s) = item.split_once('-').unwrap_or((item, item));
            let first: u16 = first_s.trim().parse().map_err(|_| {
                AdtpError::InvalidConfig(format!("invalid port '{first_s}' in hop-ports '{spec}'"))
            })?;
            let last: u16 = last_s.trim().parse().map_err(|_| {
                AdtpError::InvalidConfig(format!("invalid port '{last_s}' in hop-ports '{spec}'"))
            })?;
            if first == 0 || first > last {
                return Err(AdtpError::InvalidConfig(format!(
                    "invalid port range '{item}' in hop-ports '{spec}'"
                )));
            }
            ranges.push((first, last));
        }
        ranges.sort_unstable();
        for pair in ranges.windows(2) {
            if pair[0].1 >= pair[1].0 {
                return Err(AdtpError::InvalidConfig(format!(
                    "overlapping port ranges in hop-ports '{spec}'"
                )));
            }
        }
        let count = ranges.iter().map(|(a, b)| u32::from(b - a) + 1).sum();
        Ok(Self { ranges, count })
    }

    #[inline]
    pub fn len(&self) -> usize {
        self.count as usize
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.count == 0
    }

    pub fn contains(&self, port: u16) -> bool {
        self.ranges.iter().any(|(a, b)| (*a..=*b).contains(&port))
    }

    fn pick(&self) -> u16 {
        let mut index = rand::thread_rng().gen_range(0..self.count);
        for &(first, last) in &self.ranges {
            let size = u32::from(last - first) + 1;
            if index < size {
                return first + index as u16;
            }
            index -= size;
        }
        self.ranges[0].0
    }

    pub fn pick_different(&self, current: u16) -> u16 {
        let mut next = self.pick();
        if self.count > 1 && next == current {
            for _ in 0..8 {
                next = self.pick();
                if next != current {
                    break;
                }
            }
            if next == current {
                next = self
                    .ranges
                    .iter()
                    .flat_map(|&(a, b)| a..=b)
                    .find(|&p| p != current)
                    .unwrap_or(current);
            }
        }
        next
    }
}
