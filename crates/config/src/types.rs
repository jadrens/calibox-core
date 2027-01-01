use std::{net::SocketAddr, path::PathBuf};

use serde::Deserialize;

use crate::{FindMode, Node, OnUnprivilegedConfig, PerfConfig, RoutePerfConfig, User};

const UPDATE_INTERVAL_LABEL: &str = "update interval";
const UPDATE_INTERVAL_EXAMPLES: &str = "'30m', '6h', '24h', '7d'";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UpdateInterval(u64);

impl UpdateInterval {
    pub const NEVER: Self = Self(0);
    pub const DEFAULT: Self = Self(86_400);
    pub const MAX_SECS: u64 = 365 * 86_400;

    pub const fn as_secs(self) -> u64 {
        self.0
    }

    pub const fn as_duration(self) -> std::time::Duration {
        std::time::Duration::from_secs(self.0)
    }

    pub fn from_secs(secs: u64) -> std::result::Result<Self, String> {
        calibox_group::validate_interval_secs(secs, UPDATE_INTERVAL_LABEL).map(Self)
    }

    pub fn parse_str(raw: &str) -> std::result::Result<Self, String> {
        calibox_group::parse_interval_str(raw, UPDATE_INTERVAL_LABEL, UPDATE_INTERVAL_EXAMPLES)
            .map(Self)
    }
}

impl Default for UpdateInterval {
    fn default() -> Self {
        Self::DEFAULT
    }
}

impl<'de> Deserialize<'de> for UpdateInterval {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> std::result::Result<Self, D::Error> {
        let value = serde_json::Value::deserialize(d)?;
        if value == 0 {
            return Ok(Self::NEVER);
        }
        calibox_group::deserialize_interval(value, UPDATE_INTERVAL_LABEL, UPDATE_INTERVAL_EXAMPLES)
            .map(Self)
            .map_err(serde::de::Error::custom)
    }
}

#[derive(Default, Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
pub struct Artifact {
    pub url: String,
    #[serde(default)]
    pub interval: UpdateInterval,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "kebab-case")]
pub struct Updates {
    pub core: Option<Artifact>,
    pub geoip: Option<Artifact>,
    pub geosite: Option<Artifact>,
    pub geoapp: Option<Artifact>,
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
            ("geoapp", &self.geoapp),
            ("asn", &self.asn),
            ("ui", &self.ui),
        ]
        .into_iter()
        .filter_map(|(kind, artifact)| Some((kind, artifact.as_ref()?)))
    }

    /// Whether the sources of the core and the dashboard are the same.
    pub fn same_program_sources(&self, other: &Self) -> bool {
        let url = |artifact: &Option<Artifact>| artifact.as_ref().map(|a| a.url.clone());
        url(&self.core) == url(&other.core) && url(&self.ui) == url(&other.ui)
    }

    /// The sources that update themselves, each with its own interval.
    pub fn schedules(&self) -> impl Iterator<Item = (&'static str, std::time::Duration)> {
        self.sources()
            .filter(|(_, artifact)| artifact.interval != UpdateInterval::NEVER)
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
#[serde(rename_all = "kebab-case")]
pub enum ModeSwitchBehavior {
    #[default]
    ResetConn,
    KeepConn,
}

impl ModeSwitchBehavior {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::ResetConn => "reset-conn",
            Self::KeepConn => "keep-conn",
        }
    }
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
    pub mode_switch_behavior: ModeSwitchBehavior,
    pub log_level: LogLevel,
    pub persist: PersistConfig,
    #[serde(rename = "test-semirtt")]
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

// Default type errors can include the offending value.
fn secret_string<'de, D: serde::Deserializer<'de>>(
    d: D,
) -> std::result::Result<Option<String>, D::Error> {
    Option::<String>::deserialize(d)
        .map_err(|_| serde::de::Error::custom("expected a secret string"))
}

#[derive(Clone, Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "kebab-case")]
pub struct ApiConfig {
    pub enable: bool,
    pub listen: SocketAddr,
    #[serde(default, deserialize_with = "secret_string")]
    pub secret: Option<String>,
    pub ui: Option<PathBuf>,
    #[serde(default = "default_true")]
    pub redact_logs: bool,
}

impl ApiConfig {
    pub fn has_secret(&self) -> bool {
        self.secret.as_ref().is_some_and(|s| !s.trim().is_empty())
    }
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

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RecordInterval(u64);

impl RecordInterval {
    pub const fn as_secs(self) -> u64 {
        self.0
    }
}

impl Default for RecordInterval {
    fn default() -> Self {
        Self(15)
    }
}

impl<'de> Deserialize<'de> for RecordInterval {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> std::result::Result<Self, D::Error> {
        const LABEL: &str = "stats.record-interval";
        let secs = calibox_group::deserialize_interval(d, LABEL, "'15s', '1m', '5m'")?;
        // The finest step of the history is 5 minutes.
        if secs > 300 {
            return Err(serde::de::Error::custom(format!(
                "{LABEL} must be at most 5 minutes"
            )));
        }
        Ok(Self(secs))
    }
}

/// How long a step of the traffic history is kept, `None` for ever.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Keep(Option<u64>);

impl Keep {
    pub const fn secs(self) -> Option<u64> {
        self.0
    }
}

impl<'de> Deserialize<'de> for Keep {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> std::result::Result<Self, D::Error> {
        let raw = String::deserialize(d)?;
        if raw.trim() == "forever" {
            return Ok(Self(None));
        }
        calibox_group::parse_duration_str(&raw, "stats.retention", "'2d', '90d' or 'forever'")
            .map(|secs| Self(Some(secs)))
            .map_err(serde::de::Error::custom)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct StatsRetention {
    #[serde(rename = "5m")]
    pub minutes: Keep,
    #[serde(rename = "1h")]
    pub hours: Keep,
    #[serde(rename = "1d")]
    pub days: Keep,
}

impl Default for StatsRetention {
    fn default() -> Self {
        Self {
            minutes: Keep(Some(2 * 86_400)),
            hours: Keep(Some(90 * 86_400)),
            days: Keep(None),
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct StatsRecord {
    pub interval: RecordInterval,
    pub retention: StatsRetention,
}

#[derive(Default, Clone, Copy, Debug, PartialEq, Eq, Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "kebab-case")]
pub struct StatsConfig {
    pub persist: bool,
    pub history: bool,
    pub record_interval: RecordInterval,
    pub retention: StatsRetention,
    pub users: Option<bool>,
    pub connections: Option<bool>,
    pub apps: Option<bool>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, serde::Serialize)]
#[serde(rename_all = "kebab-case")]
pub struct ResolvedStatsConfig {
    pub persist: bool,
    pub history: bool,
    pub users: bool,
    pub connections: bool,
    pub apps: bool,
}

impl Default for ResolvedStatsConfig {
    fn default() -> Self {
        Self {
            persist: false,
            history: false,
            users: true,
            connections: true,
            apps: true,
        }
    }
}

impl StatsConfig {
    pub fn record(self) -> StatsRecord {
        StatsRecord {
            interval: self.record_interval,
            retention: self.retention,
        }
    }

    pub(crate) fn validate(self) -> anyhow::Result<()> {
        for (step, keep, least) in [
            ("5m", self.retention.minutes, 300),
            ("1h", self.retention.hours, 3_600),
            ("1d", self.retention.days, 86_400),
        ] {
            anyhow::ensure!(
                keep.secs().is_none_or(|secs| secs >= least),
                "stats.retention.{step} must be at least {step}"
            );
        }
        Ok(())
    }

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
            history: self.history,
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
