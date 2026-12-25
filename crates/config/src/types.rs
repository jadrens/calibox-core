use std::{net::SocketAddr, path::PathBuf};

use serde::Deserialize;

use crate::{FindMode, Node, OnUnprivilegedConfig, PerfConfig, RoutePerfConfig, User};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UpdateInterval(u64);

impl UpdateInterval {
    pub const DEFAULT: Self = Self(86_400);
    pub const MAX_SECS: u64 = 365 * 86_400;

    pub const fn as_secs(self) -> u64 {
        self.0
    }

    pub const fn as_duration(self) -> std::time::Duration {
        std::time::Duration::from_secs(self.0)
    }

    pub fn from_secs(secs: u64) -> std::result::Result<Self, String> {
        if secs == 0 {
            return Err("update interval must be at least 1 second".into());
        }
        if secs > Self::MAX_SECS {
            return Err(format!(
                "update interval {secs}s exceeds maximum {}s (365d)",
                Self::MAX_SECS
            ));
        }
        Ok(Self(secs))
    }

    pub fn parse_str(raw: &str) -> std::result::Result<Self, String> {
        let s = raw.trim();
        if s.is_empty() {
            return Err("update interval must not be empty".into());
        }
        if s.bytes().all(|b| b.is_ascii_digit()) {
            let secs: u64 = s
                .parse()
                .map_err(|_| format!("invalid update interval '{raw}'"))?;
            return Self::from_secs(secs);
        }
        let mut rest = s;
        let mut total: u64 = 0;
        let mut parsed_any = false;
        while !rest.is_empty() {
            rest = rest.trim_start();
            if rest.is_empty() {
                break;
            }
            let num_len = rest.bytes().take_while(u8::is_ascii_digit).count();
            if num_len == 0 {
                return Err(format!(
                    "invalid update interval '{raw}': expected positive integer seconds or duration like '30m', '6h', '24h', '7d'"
                ));
            }
            let val: u64 = rest[..num_len]
                .parse()
                .map_err(|_| format!("invalid update interval number in '{raw}'"))?;
            rest = rest[num_len..].trim_start();
            let unit_len = rest.bytes().take_while(u8::is_ascii_alphabetic).count();
            if unit_len == 0 {
                return Err(format!(
                    "invalid update interval '{raw}': missing time unit (s, m, h, d, w)"
                ));
            }
            let unit = &rest[..unit_len];
            rest = &rest[unit_len..];
            let factor: u64 = if unit.eq_ignore_ascii_case("s")
                || unit.eq_ignore_ascii_case("sec")
                || unit.eq_ignore_ascii_case("secs")
                || unit.eq_ignore_ascii_case("second")
                || unit.eq_ignore_ascii_case("seconds")
            {
                1
            } else if unit.eq_ignore_ascii_case("m")
                || unit.eq_ignore_ascii_case("min")
                || unit.eq_ignore_ascii_case("mins")
                || unit.eq_ignore_ascii_case("minute")
                || unit.eq_ignore_ascii_case("minutes")
            {
                60
            } else if unit.eq_ignore_ascii_case("h")
                || unit.eq_ignore_ascii_case("hr")
                || unit.eq_ignore_ascii_case("hrs")
                || unit.eq_ignore_ascii_case("hour")
                || unit.eq_ignore_ascii_case("hours")
            {
                3_600
            } else if unit.eq_ignore_ascii_case("d")
                || unit.eq_ignore_ascii_case("day")
                || unit.eq_ignore_ascii_case("days")
            {
                86_400
            } else if unit.eq_ignore_ascii_case("w")
                || unit.eq_ignore_ascii_case("week")
                || unit.eq_ignore_ascii_case("weeks")
            {
                604_800
            } else {
                return Err(format!(
                    "invalid update interval unit '{unit}' in '{raw}': expected s, m, h, d, or w"
                ));
            };
            let add = val
                .checked_mul(factor)
                .ok_or_else(|| format!("update interval '{raw}' overflows"))?;
            total = total
                .checked_add(add)
                .ok_or_else(|| format!("update interval '{raw}' overflows"))?;
            parsed_any = true;
        }
        if !parsed_any {
            return Err(format!("invalid update interval '{raw}'"));
        }
        Self::from_secs(total)
    }
}

impl Default for UpdateInterval {
    fn default() -> Self {
        Self::DEFAULT
    }
}

impl<'de> Deserialize<'de> for UpdateInterval {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> std::result::Result<Self, D::Error> {
        struct Visitor;
        impl<'de> serde::de::Visitor<'de> for Visitor {
            type Value = UpdateInterval;

            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("a positive integer number of seconds or a duration string (e.g. '30m', '6h', '24h', '7d')")
            }

            fn visit_u64<E: serde::de::Error>(self, v: u64) -> std::result::Result<Self::Value, E> {
                UpdateInterval::from_secs(v).map_err(E::custom)
            }

            fn visit_i64<E: serde::de::Error>(self, v: i64) -> std::result::Result<Self::Value, E> {
                if v <= 0 {
                    return Err(E::custom("update interval must be at least 1 second"));
                }
                UpdateInterval::from_secs(v as u64).map_err(E::custom)
            }

            fn visit_str<E: serde::de::Error>(
                self,
                v: &str,
            ) -> std::result::Result<Self::Value, E> {
                UpdateInterval::parse_str(v).map_err(E::custom)
            }
        }
        d.deserialize_any(Visitor)
    }
}

#[derive(Default, Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
pub struct Artifact {
    pub url: String,
    #[serde(default)]
    pub enable_auto: Option<bool>,
    #[serde(default)]
    pub interval: UpdateInterval,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "kebab-case")]
pub struct Updates {
    pub enable_auto: bool,
    pub core: Option<Artifact>,
    pub geoip: Option<Artifact>,
    pub geosite: Option<Artifact>,
    pub asn: Option<Artifact>,
    pub ui: Option<Artifact>,
}

impl Updates {
    /// Every configured source with its name.
    pub fn sources(&self) -> impl Iterator<Item = (&'static str, &Artifact)> {
        [
            ("core", &self.core),
            ("geoip", &self.geoip),
            ("geosite", &self.geosite),
            ("asn", &self.asn),
            ("ui", &self.ui),
        ]
        .into_iter()
        .filter_map(|(kind, artifact)| Some((kind, artifact.as_ref()?)))
    }

    pub fn same_sources(&self, other: &Self) -> bool {
        let urls = |updates: &Self| -> Vec<_> {
            updates
                .sources()
                .map(|(kind, artifact)| (kind, artifact.url.clone()))
                .collect()
        };
        urls(self) == urls(other)
    }

    /// The sources that update themselves, each with its own interval.
    pub fn schedules(&self) -> impl Iterator<Item = (&'static str, std::time::Duration)> {
        self.sources()
            .filter(|(_, artifact)| artifact.enable_auto.unwrap_or(self.enable_auto))
            .map(|(kind, artifact)| (kind, artifact.interval.as_duration()))
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct BindAddresses {
    pub ipv4: Option<std::net::Ipv4Addr>,
    pub ipv6: Option<std::net::Ipv6Addr>,
}

impl BindAddresses {
    fn push_raw(&mut self, raw: &str) -> std::result::Result<(), String> {
        let trimmed = raw.trim();
        let ip: std::net::IpAddr = trimmed.parse().map_err(|_| {
            format!("invalid bind-address '{raw}': expected an IPv4 or IPv6 literal without port")
        })?;
        if ip.is_unspecified() {
            return Err(format!(
                "invalid bind-address '{raw}': unspecified address (0.0.0.0 or ::) is not allowed"
            ));
        }
        if ip.is_multicast() {
            return Err(format!(
                "invalid bind-address '{raw}': multicast address is not allowed"
            ));
        }
        match ip {
            std::net::IpAddr::V4(v4) => {
                if self.ipv4.is_some() {
                    return Err("duplicate IPv4 address in bind-address".into());
                }
                self.ipv4 = Some(v4);
            }
            std::net::IpAddr::V6(v6) => {
                if v6.to_ipv4_mapped().is_some() {
                    return Err(format!(
                        "invalid bind-address '{raw}': use a plain IPv4 address instead of IPv4-mapped IPv6"
                    ));
                }
                if self.ipv6.is_some() {
                    return Err("duplicate IPv6 address in bind-address".into());
                }
                self.ipv6 = Some(v6);
            }
        }
        Ok(())
    }
}

impl<'de> Deserialize<'de> for BindAddresses {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> std::result::Result<Self, D::Error> {
        struct Visitor;
        impl<'de> serde::de::Visitor<'de> for Visitor {
            type Value = BindAddresses;
            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("an IP address string or a [ipv4, ipv6] list")
            }
            fn visit_str<E: serde::de::Error>(
                self,
                v: &str,
            ) -> std::result::Result<Self::Value, E> {
                let mut out = BindAddresses::default();
                out.push_raw(v).map_err(E::custom)?;
                Ok(out)
            }
            fn visit_string<E: serde::de::Error>(
                self,
                v: String,
            ) -> std::result::Result<Self::Value, E> {
                self.visit_str(&v)
            }
            fn visit_seq<A: serde::de::SeqAccess<'de>>(
                self,
                mut seq: A,
            ) -> std::result::Result<Self::Value, A::Error> {
                use serde::de::Error;
                let mut out = BindAddresses::default();
                let mut count = 0usize;
                while let Some(item) = seq.next_element::<String>()? {
                    count += 1;
                    out.push_raw(&item).map_err(A::Error::custom)?;
                }
                if count == 0 {
                    return Err(A::Error::custom("bind-address list cannot be empty"));
                }
                Ok(out)
            }
        }
        d.deserialize_any(Visitor)
    }
}

/// One listening address. An inbound with several has one entry for each, with the same name.
#[derive(Deserialize, Clone)]
pub struct Inbound {
    pub listen: SocketAddr,
    /// Whether this is not the first address of the inbound.
    #[serde(skip)]
    pub extra: bool,
    #[serde(flatten)]
    pub node: Node,
}

const MAX_LISTEN: usize = 256;

pub(crate) fn inbounds<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Vec<Inbound>, D::Error> {
    use serde::de::Error;
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum Listen {
        One(String),
        List(Vec<String>),
    }
    #[derive(Deserialize)]
    struct Raw {
        listen: Listen,
        #[serde(flatten)]
        node: Node,
    }
    let mut out = Vec::new();
    for Raw { listen, node } in Vec::<Raw>::deserialize(d)? {
        let specs = match listen {
            Listen::One(spec) => vec![spec],
            Listen::List(specs) => specs,
        };
        let mut addresses = Vec::new();
        for spec in &specs {
            listen_addresses(spec, &mut addresses)
                .map_err(|error| D::Error::custom(format!("inbound {}: {error}", node.name)))?;
        }
        if addresses.is_empty() {
            return Err(D::Error::custom(format!(
                "inbound {}: listen is empty",
                node.name
            )));
        }
        out.extend(
            addresses
                .into_iter()
                .enumerate()
                .map(|(index, listen)| Inbound {
                    listen,
                    extra: index > 0,
                    node: node.clone(),
                }),
        );
    }
    Ok(out)
}

/// Reads an address with ports such as `127.0.0.1:1080/2000-2010`.
fn listen_addresses(spec: &str, out: &mut Vec<SocketAddr>) -> anyhow::Result<()> {
    use anyhow::{Context, ensure};
    let invalid = || format!("invalid listen address {spec:?}");
    let (ip, ports) = spec.rsplit_once(':').with_context(invalid)?;
    for range in ports.split('/') {
        let (first, last) = range.split_once('-').unwrap_or((range, range));
        let address = |port: &str| {
            format!("{}:{}", ip.trim(), port.trim())
                .parse::<SocketAddr>()
                .with_context(invalid)
        };
        let (first, last) = (address(first)?, address(last)?);
        ensure!(
            first.port() <= last.port(),
            "reversed port range in {spec:?}"
        );
        ensure!(
            out.len() + usize::from(last.port() - first.port()) < MAX_LISTEN,
            "more than {MAX_LISTEN} listen addresses"
        );
        out.extend((first.port()..=last.port()).map(|port| SocketAddr::new(first.ip(), port)));
    }
    Ok(())
}

#[derive(Deserialize, Default, Clone)]
#[serde(default, deny_unknown_fields, rename_all = "kebab-case")]
pub struct Proxy {
    pub tun: Option<Tun>,
    pub system_proxy: Option<Binding>,
}

#[derive(Deserialize, Clone)]
#[serde(deny_unknown_fields)]
pub struct Binding {
    pub inbound: String,
}

#[derive(Deserialize, Clone)]
#[serde(deny_unknown_fields)]
pub struct Tun {
    pub inbound: String,
    #[serde(flatten)]
    pub options: calibox_tun::Config,
}

#[derive(Default, Clone, Copy, Debug, Deserialize, serde::Serialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum Mode {
    #[default]
    Rule,
    Global,
    Direct,
}

#[derive(Default, Clone, Copy, Debug, Deserialize, serde::Serialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum LogLevel {
    Debug,
    #[default]
    Info,
    #[serde(alias = "warn")]
    Warning,
    Error,
    Silent,
}

impl LogLevel {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Debug => "debug",
            Self::Info => "info",
            Self::Warning => "warning",
            Self::Error => "error",
            Self::Silent => "silent",
        }
    }
}

#[derive(Default, Clone, Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "kebab-case")]
pub struct CoreConfig {
    pub data_dir: Option<PathBuf>,
    pub mode: Mode,
    pub log_level: LogLevel,
    pub persist: PersistConfig,
    #[serde(rename = "enable-unified-delay")]
    pub unified_delay: bool,
    #[serde(default)]
    pub on_unprivileged: OnUnprivilegedConfig,
    pub updates: Updates,
}

/// What is saved in databases in `data-dir`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "kebab-case")]
pub struct PersistConfig {
    pub test_history: bool,
    pub runtime_config: bool,
    /// Route rules added through the API.
    pub route: bool,
}

impl Default for PersistConfig {
    fn default() -> Self {
        Self {
            test_history: false,
            runtime_config: false,
            route: true,
        }
    }
}

fn default_true() -> bool {
    true
}

#[derive(Clone, Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "kebab-case")]
pub struct ApiConfig {
    pub enable: bool,
    pub listen: SocketAddr,
    pub secret: Option<String>,
    pub ui: Option<PathBuf>,
    #[serde(default = "default_true")]
    pub redact_logs: bool,
}

impl Default for ApiConfig {
    fn default() -> Self {
        Self {
            enable: false,
            listen: "127.0.0.1:19090".parse().unwrap(),
            secret: None,
            ui: None,
            redact_logs: true,
        }
    }
}

#[derive(Default, Clone, Copy, Debug, PartialEq, Eq, Deserialize, serde::Serialize)]
#[serde(default, deny_unknown_fields, rename_all = "kebab-case")]
pub struct StatsConfig {
    pub persist: bool,
    pub users: Option<bool>,
    pub connections: Option<bool>,
    pub apps: Option<bool>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, serde::Serialize)]
#[serde(rename_all = "kebab-case")]
pub struct ResolvedStatsConfig {
    pub persist: bool,
    pub users: bool,
    pub connections: bool,
    pub apps: bool,
}

impl Default for ResolvedStatsConfig {
    fn default() -> Self {
        Self {
            persist: false,
            users: true,
            connections: true,
            apps: true,
        }
    }
}

impl StatsConfig {
    pub fn resolve(
        self,
        api_enabled: bool,
        has_users: bool,
        find: RoutePerfConfig,
    ) -> ResolvedStatsConfig {
        // Counting apps needs the process of every connection, so this alone does not start it.
        let finds_all = find.find_process == FindMode::Always && find.find_socket != FindMode::Off;
        ResolvedStatsConfig {
            persist: self.persist,
            users: self.users.unwrap_or(api_enabled && has_users),
            connections: self.connections.unwrap_or(api_enabled),
            apps: self.apps.unwrap_or(api_enabled && finds_all),
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
pub struct Config {
    #[serde(default)]
    pub config: CoreConfig,
    #[serde(default)]
    pub perf: PerfConfig,
    #[serde(default)]
    pub stats: StatsConfig,
    #[serde(default)]
    pub api: ApiConfig,
    #[serde(default)]
    pub users: Vec<User>,
    #[serde(deserialize_with = "inbounds")]
    pub inbounds: Vec<Inbound>,
    #[serde(default)]
    pub outbounds: Vec<Node>,
    #[serde(default)]
    pub groups: Vec<calibox_group::Group>,
    #[serde(default)]
    pub dns: calibox_dns::Config,
    #[serde(default)]
    pub sniffer: calibox_sniffer::Config,
    #[serde(default)]
    pub mitm: calibox_mitm::MitmConfig,
    #[serde(default)]
    pub capture: calibox_mitm::CaptureConfig,
    #[serde(default)]
    pub proxy: Proxy,
    #[serde(default)]
    pub qos: calibox_qos::QosConfig,
    pub route: Vec<String>,
}
