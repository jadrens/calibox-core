mod perf;
mod privilege;
mod users;
use anyhow::{Context, Result, ensure};
use serde::{Deserialize, de::DeserializeOwned};
use serde_json::{Map, Value};
use std::{
    collections::HashSet,
    net::SocketAddr,
    path::{Path, PathBuf},
};
pub use perf::{
    DomainMatcherMode, IpMatcherMode, PerfConfig, PerfProfile, ResolvedDomainMatcher,
    ResolvedIpMatcher, ResolvedPerf, ResolvedSimd, SimdMode, cpu_supports_simd,
};
pub use privilege::{
    AdtpFtcpAction, AdtpFtcpPolicy, IcmpPrivilegePolicy, OnUnprivilegedConfig, PortConflictPolicy,
    PortFormula, PrivilegedPortPolicy, ResolvedOnUnprivileged, SocketBindPrivilegePolicy,
    TcpCcPrivilegePolicy, TproxyPrivilegePolicy, TunPrivilegePolicy, UnprivilegedDefault,
};
pub use users::User;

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

            fn visit_str<E: serde::de::Error>(self, v: &str) -> std::result::Result<Self::Value, E> {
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
    pub interval: Option<UpdateInterval>,
}

#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "kebab-case")]
pub struct Updates {
    pub enable_auto: bool,
    pub interval: UpdateInterval,
    pub core: Option<Artifact>,
    pub geoip: Option<Artifact>,
    pub geosite: Option<Artifact>,
    pub ui: Option<Artifact>,
}

impl Default for Updates {
    fn default() -> Self {
        Self {
            enable_auto: false,
            interval: UpdateInterval::DEFAULT,
            core: None,
            geoip: None,
            geosite: None,
            ui: None,
        }
    }
}

impl Updates {
    pub fn same_sources(&self, other: &Self) -> bool {
        fn url_of(a: &Option<Artifact>) -> Option<&str> {
            a.as_ref().map(|x| x.url.as_str())
        }
        url_of(&self.core) == url_of(&other.core)
            && url_of(&self.geoip) == url_of(&other.geoip)
            && url_of(&self.geosite) == url_of(&other.geosite)
            && url_of(&self.ui) == url_of(&other.ui)
    }

    pub fn core_schedule(&self) -> Option<std::time::Duration> {
        let artifact = self.core.as_ref()?;
        artifact
            .enable_auto
            .unwrap_or(self.enable_auto)
            .then(|| artifact.interval.unwrap_or(self.interval).as_duration())
    }

    pub fn geo_schedule(&self) -> Option<std::time::Duration> {
        let (Some(ip), Some(site)) = (&self.geoip, &self.geosite) else {
            return None;
        };
        let enabled = ip
            .enable_auto
            .or(site.enable_auto)
            .unwrap_or(self.enable_auto);
        enabled.then(|| {
            ip.interval
                .or(site.interval)
                .unwrap_or(self.interval)
                .as_duration()
        })
    }

    pub fn ui_schedule(&self) -> Option<std::time::Duration> {
        let artifact = self.ui.as_ref()?;
        artifact
            .enable_auto
            .unwrap_or(self.enable_auto)
            .then(|| artifact.interval.unwrap_or(self.interval).as_duration())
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
            fn visit_str<E: serde::de::Error>(self, v: &str) -> std::result::Result<Self::Value, E> {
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

fn validate_interface_name(name: &str) -> Result<()> {
    ensure!(
        !name.is_empty() && name.trim() == name && !name.contains('\0') && !name.contains('/'),
        "invalid interface-name '{name}'"
    );
    #[cfg(unix)]
    ensure!(
        name.len() < 16,
        "interface-name '{name}' exceeds 15 bytes (IFNAMSIZ - 1)"
    );
    #[cfg(not(unix))]
    ensure!(name.len() <= 255, "interface-name '{name}' is too long");
    Ok(())
}

#[derive(Deserialize, Clone)]
pub struct Node {
    #[serde(skip)]
    pub accounts: Vec<Option<std::sync::Arc<str>>>,
    #[serde(skip)]
    pub disabled_reason: Option<String>,
    pub name: String,
    #[serde(rename = "type")]
    pub kind: String,
    #[serde(rename = "interface-name", default, deserialize_with = "present")]
    pub interface_name: Option<String>,
    #[serde(rename = "bind-address", default, deserialize_with = "present")]
    pub bind_address: Option<BindAddresses>,
    #[serde(rename = "routing-mark", default, deserialize_with = "present")]
    pub routing_mark: Option<u32>,
    #[serde(rename = "dialer-proxy", default, deserialize_with = "present")]
    pub dialer_proxy: Option<String>,
    #[serde(rename = "allowed-dialer-group", default, deserialize_with = "present")]
    pub allowed_dialer_group: Option<Vec<String>>,
    #[serde(flatten)]
    options: Map<String, Value>,
}
// An explicit null must never widen the API allowlist or turn a proxy into a direct dial.
fn present<'de, D: serde::Deserializer<'de>, T: Deserialize<'de>>(
    d: D,
) -> Result<Option<T>, D::Error> {
    T::deserialize(d).map(Some)
}

impl Node {
    pub fn udp_enabled(&self) -> bool {
        match self.kind.as_str() {
            "direct" | "socks5" | "mixed" => true,
            "tproxy" | "vless" | "hy2" | "ss" | "ss2022" => self
                .options
                .get("enable-udp")
                .and_then(Value::as_bool)
                .unwrap_or(true),
            _ => false,
        }
    }

    pub fn option(&self, key: &str) -> Option<&Value> {
        self.options.get(key)
    }

    pub fn transport_type(&self) -> Option<&str> {
        self.options
            .get("transport")
            .and_then(Value::as_object)
            .and_then(|t| t.get("type"))
            .and_then(Value::as_str)
    }

    pub fn adtp_transport_type(&self) -> Option<&str> {
        if !matches!(self.kind.as_str(), "vless" | "ss" | "ss2022") {
            return None;
        }
        match self.transport_type() {
            Some(t @ ("adtp-udp" | "adtp-ftcp-mimic" | "adtp-ftcp-tun")) => Some(t),
            _ => None,
        }
    }

    pub fn uses_adtp_transport(&self) -> bool {
        self.adtp_transport_type().is_some()
    }

    pub fn uses_external_sip003_transport(&self) -> bool {
        matches!(self.kind.as_str(), "ss" | "ss2022")
            && self.transport_type() == Some("tcp-plug-sip003")
    }

    pub fn set_transport_adtp_udp(&mut self) -> bool {
        let Some(Value::Object(transport)) = self.options.get_mut("transport") else {
            return false;
        };
        transport.insert("type".into(), Value::String("adtp-udp".into()));
        if let Some(Value::Object(cfg)) = transport.get_mut("config") {
            for key in [
                "ebpf-iface",
                "ebpf-object",
                "tun-name",
                "tun-ip",
                "allow-udp-fallback",
            ] {
                cfg.remove(key);
            }
        }
        true
    }

    pub fn set_transport_tcp(&mut self) -> bool {
        if self.adtp_transport_type().is_none() {
            return false;
        }
        self.options
            .insert("transport".into(), serde_json::json!({ "type": "tcp" }));
        true
    }

    pub fn server_port(&self) -> Option<u16> {
        self.options
            .get("port")
            .and_then(Value::as_u64)
            .and_then(|p| u16::try_from(p).ok())
    }

    pub fn set_server_port(&mut self, port: u16) -> bool {
        if !self.options.contains_key("port") {
            return false;
        }
        self.options.insert("port".into(), Value::from(port));
        true
    }

    pub fn adtp_server_addr(&self) -> Option<SocketAddr> {
        self.options
            .get("transport")
            .and_then(Value::as_object)
            .and_then(|t| t.get("config"))
            .and_then(Value::as_object)
            .and_then(|c| c.get("server-addr"))
            .and_then(Value::as_str)
            .and_then(|s| s.parse::<SocketAddr>().ok())
    }

    pub fn set_adtp_server_addr_port(&mut self, port: u16) -> Option<(SocketAddr, SocketAddr)> {
        let cfg = self
            .options
            .get_mut("transport")
            .and_then(Value::as_object_mut)
            .and_then(|t| t.get_mut("config"))
            .and_then(Value::as_object_mut)?;
        let raw = cfg.get("server-addr")?.as_str()?;
        let old = raw.parse::<SocketAddr>().ok()?;
        let mut new = old;
        new.set_port(port);
        cfg.insert("server-addr".into(), Value::String(new.to_string()));
        Some((old, new))
    }

    pub fn mark_disabled(&mut self, reason: String) {
        self.disabled_reason = Some(reason);
    }

    pub fn disabled_reason(&self) -> Option<&str> {
        self.disabled_reason.as_deref()
    }

    pub fn decode<T: DeserializeOwned>(&self) -> Result<T> {
        let mut fields = self.options.clone();
        if matches!(self.kind.as_str(), "http" | "https" | "socks5" | "mixed") {
            fields.insert("type".into(), Value::String(self.kind.clone()));
        }
        serde_json::from_value(Value::Object(fields))
            .map_err(|_| anyhow::anyhow!("invalid {} settings for {}", self.kind, self.name))
    }
}
#[derive(Deserialize, Clone)]
pub struct Inbound {
    pub listen: SocketAddr,
    #[serde(flatten)]
    pub node: Node,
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

#[derive(Clone, Copy, Debug, Deserialize, serde::Serialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum ProcessMode {
    Strict,
    Always,
    Off,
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
    pub find_process_mode: Option<ProcessMode>,
    #[serde(rename = "enable-persist-runtime-config")]
    pub persist_runtime_config: bool,
    #[serde(rename = "enable-save-test-history")]
    pub save_test_history: bool,
    #[serde(rename = "enable-unified-delay")]
    pub unified_delay: bool,
    #[serde(default)]
    pub on_unprivileged: OnUnprivilegedConfig,
    pub updates: Updates,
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
    pub fn resolve(self, api_enabled: bool, has_users: bool) -> ResolvedStatsConfig {
        ResolvedStatsConfig {
            persist: self.persist,
            users: self.users.unwrap_or(api_enabled && has_users),
            connections: self.connections.unwrap_or(api_enabled),
            apps: self.apps.unwrap_or(api_enabled),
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
    pub route: Vec<String>,
}

fn relative_paths(base: &Path, options: &mut Map<String, Value>, keys: &[&str]) -> Result<()> {
    for key in keys {
        if let Some(Value::String(path)) = options.get_mut(*key) {
            if path.trim().is_empty() {
                continue;
            }
            *path = base
                .join(&*path)
                .to_str()
                .context("invalid config path")?
                .to_owned();
        }
    }
    Ok(())
}

fn resolve_tls_paths(base: &Path, tls: &mut Map<String, Value>) -> Result<()> {
    relative_paths(
        base,
        tls,
        &[
            "cert",
            "key",
            "ca-file",
            "client-ca-file",
            "client-cert-file",
            "client-key-file",
        ],
    )?;
    if let Some(certs) = tls.get_mut("certs").and_then(Value::as_array_mut) {
        for cert in certs.iter_mut().filter_map(Value::as_object_mut) {
            relative_paths(base, cert, &["cert-file", "key-file"])?;
        }
    }
    Ok(())
}
fn is_yaml_config_path(path: &Path) -> bool {
    if matches!(
        path.extension().and_then(|s| s.to_str()),
        Some("yaml" | "yml")
    ) {
        return true;
    }
    // Atomic staged temp files (e.g. `config.test.yaml.12345.new` / `foo.yml.123.new`).
    let Some(name) = path.file_name().and_then(|s| s.to_str()) else {
        return false;
    };
    name.ends_with(".new")
        && (name.contains(".yaml.") || name.contains(".yml."))
}

fn resolve_sip003_plugin_opts_paths(base: &Path, raw: &str) -> Result<String> {
    let mut parts = Vec::new();
    let mut cur = String::new();
    let mut escaped = false;
    for ch in raw.chars() {
        if escaped {
            cur.push('\\');
            cur.push(ch);
            escaped = false;
            continue;
        }
        match ch {
            '\\' => escaped = true,
            ';' => {
                parts.push(std::mem::take(&mut cur));
            }
            _ => cur.push(ch),
        }
    }
    if escaped {
        cur.push('\\');
    }
    parts.push(cur);

    let mut out = Vec::with_capacity(parts.len());
    for part in parts {
        // Find first unescaped '='.
        let mut eq_idx = None;
        let mut esc = false;
        for (idx, ch) in part.char_indices() {
            if esc {
                esc = false;
                continue;
            }
            if ch == '\\' {
                esc = true;
            } else if ch == '=' {
                eq_idx = Some(idx);
                break;
            }
        }
        let Some(eq) = eq_idx else {
            out.push(part);
            continue;
        };
        let raw_key = &part[..eq];
        let raw_val = &part[eq + 1..];
        let key = unescape_sip003(raw_key);
        if matches!(key.as_str(), "certificate" | "cert" | "private-key" | "key") {
            let val = unescape_sip003(raw_val);
            if !val.trim().is_empty() && !val.trim_start().starts_with("-----BEGIN") {
                let resolved = base
                    .join(&val)
                    .to_str()
                    .context("invalid config path")?
                    .to_owned();
                out.push(format!("{raw_key}={}", escape_sip003(&resolved)));
                continue;
            }
        }
        out.push(part);
    }
    Ok(out.join(";"))
}

fn unescape_sip003(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut escaped = false;
    for ch in s.chars() {
        if escaped {
            out.push(ch);
            escaped = false;
        } else if ch == '\\' {
            escaped = true;
        } else {
            out.push(ch);
        }
    }
    if escaped {
        out.push('\\');
    }
    out
}

fn escape_sip003(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        if matches!(ch, '\\' | ';' | '=') {
            out.push('\\');
        }
        out.push(ch);
    }
    out
}

impl Config {
    pub fn load(path: &Path) -> Result<Self> {
        let cfg = Self::load_unvalidated(path)?;
        cfg.validate()?;
        Ok(cfg)
    }
    pub fn load_unvalidated(path: &Path) -> Result<Self> {
        let data = std::fs::read_to_string(path)?;
        Self::parse_unvalidated(path, &data)
    }
    pub fn parse(path: &Path, data: &str) -> Result<Self> {
        let cfg = Self::parse_unvalidated(path, data)?;
        cfg.validate()?;
        Ok(cfg)
    }
    pub fn parse_unvalidated(path: &Path, data: &str) -> Result<Self> {
        let mut cfg: Self = if is_yaml_config_path(path) {
            serde_yaml_ng::from_str(data).map_err(|e| match e.location() {
                Some(loc) => {
                    let msg = e.to_string();
                    let suffix = format!(" at line {} column {}", loc.line(), loc.column());
                    let detail = msg.strip_suffix(&suffix).unwrap_or(&msg);
                    anyhow::anyhow!(
                        "invalid YAML configuration at line {}, column {}: {detail}",
                        loc.line(),
                        loc.column()
                    )
                }
                None => anyhow::anyhow!("invalid YAML configuration: {e}"),
            })?
        } else {
            anyhow::bail!("expected .yaml or .yml");
        };
        let directory = users::Directory::new(&cfg.users)?;
        for inbound in &mut cfg.inbounds {
            let node = &mut inbound.node;
            ensure!(
                node.dialer_proxy.is_none() && node.allowed_dialer_group.is_none(),
                "dialer settings are outbound-only"
            );
            ensure!(
                node.bind_address.is_none(),
                "bind-address is outbound-only; set the inbound bind IP in listen"
            );
            ensure!(
                node.routing_mark.is_none(),
                "routing-mark is outbound-only"
            );
            if let Some(iface) = &node.interface_name {
                validate_interface_name(iface)?;
            }
            node.accounts = directory.expand(&node.kind, &mut node.options, true)?;
        }
        for node in &mut cfg.outbounds {
            if let Some(iface) = &node.interface_name {
                validate_interface_name(iface)?;
            }
            if let Some(mark) = node.routing_mark {
                ensure!(
                    (1..=i32::MAX as u32).contains(&mark),
                    "invalid outbound routing-mark {mark}"
                );
            }
            if node.kind == "reject" {
                ensure!(
                    node.interface_name.is_none()
                        && node.bind_address.is_none()
                        && node.routing_mark.is_none(),
                    "reject outbound {} cannot configure interface-name, bind-address, or routing-mark",
                    node.name
                );
            }
            directory.expand(&node.kind, &mut node.options, false)?;
        }
        cfg.dns.normalize();
        let base = path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        cfg.config.data_dir = Some(match cfg.config.data_dir {
            Some(dir) if !dir.as_os_str().is_empty() => base.join(dir),
            _ => base.to_path_buf(),
        });
        if let Some(ui) = cfg.api.ui.take() {
            ensure!(!ui.as_os_str().is_empty(), "api.ui cannot be empty");
            cfg.api.ui = Some(base.join(ui));
        }
        cfg.dns.resolve_paths(base);
        cfg.mitm.resolve_paths(base);
        for node in cfg
            .inbounds
            .iter_mut()
            .map(|i| &mut i.node)
            .chain(&mut cfg.outbounds)
        {
            let options = &mut node.options;
            if let Some(tls) = options.get_mut("tls").and_then(Value::as_object_mut) {
                resolve_tls_paths(base, tls)?;
            }
            if matches!(node.kind.as_str(), "vless" | "ss" | "ss2022")
                && let Some(transport) = options.get_mut("transport").and_then(Value::as_object_mut)
            {
                let kind = transport
                    .get("type")
                    .and_then(Value::as_str)
                    .map(str::to_owned);
                match (kind.as_deref(), transport.get_mut("config")) {
                    (Some("tls"), Some(Value::Object(cfg))) if node.kind == "vless" => {
                        resolve_tls_paths(base, cfg)?;
                    }
                    (Some("wss"), Some(Value::Object(cfg))) if node.kind == "vless" => {
                        if let Some(tls) = cfg.get_mut("tls").and_then(Value::as_object_mut) {
                            resolve_tls_paths(base, tls)?;
                        }
                    }
                    (Some("adtp-ftcp-mimic"), Some(Value::Object(cfg))) => {
                        if let Some(Value::String(obj)) = cfg.get_mut("ebpf-object")
                            && !obj.trim().is_empty()
                            && obj.trim() != "built-in"
                        {
                            *obj = base
                                .join(&*obj)
                                .to_str()
                                .context("invalid config path")?
                                .to_owned();
                        }
                    }
                    (Some("ws-plug-v2ray"), Some(Value::Object(opts)))
                        if matches!(node.kind.as_str(), "ss" | "ss2022") =>
                    {
                        for key in ["certificate", "cert", "private-key", "key"] {
                            if let Some(Value::String(path)) = opts.get_mut(key)
                                && !path.trim().is_empty()
                                && !path.trim_start().starts_with("-----BEGIN")
                            {
                                *path = base
                                    .join(&*path)
                                    .to_str()
                                    .context("invalid config path")?
                                    .to_owned();
                            }
                        }
                    }
                    (Some("ws-plug-v2ray"), Some(Value::String(raw)))
                        if matches!(node.kind.as_str(), "ss" | "ss2022") =>
                    {
                        *raw = resolve_sip003_plugin_opts_paths(base, raw)?;
                    }
                    (Some("tcp-plug-sip003"), Some(Value::Object(cfg)))
                        if matches!(node.kind.as_str(), "ss" | "ss2022") =>
                    {
                        if let Some(Value::String(raw)) = cfg.get_mut("opts") {
                            *raw = resolve_sip003_plugin_opts_paths(base, raw)?;
                        }
                    }
                    _ => {}
                }
            }
            if node.kind == "hy2" {
                if let Some(security) =
                    options.get_mut("security").and_then(Value::as_object_mut)
                    && security.get("type").and_then(Value::as_str) == Some("masque")
                    && let Some(masque) =
                        security.get_mut("config").and_then(Value::as_object_mut)
                {
                    relative_paths(base, masque, &["dir"])?;
                }
                relative_paths(
                    base,
                    options,
                    &["ca", "client-cert-file", "client-key-file"],
                )?;
            }
        }
        Ok(cfg)
    }
    pub fn inbound(&self, name: &str) -> Result<&Inbound> {
        self.inbounds
            .iter()
            .find(|i| i.node.name == name)
            .with_context(|| format!("unknown inbound {name}"))
    }
    pub fn validate(&self) -> Result<()> {
        ensure!(
            !self.inbounds.is_empty() && !self.route.is_empty(),
            "inbounds and route required"
        );
        let mut names = HashSet::new();
        let mut tcp_addresses: Vec<(Option<&str>, std::net::IpAddr, u16, u16)> = Vec::new();
        let mut udp_addresses: Vec<(Option<&str>, std::net::IpAddr, u16, u16)> = Vec::new();
        ensure!(self.dns.mode == "fake-ip", "only fake-ip DNS is supported");
        self.perf.validate()?;
        self.sniffer.validate()?;
        self.mitm.validate()?;
        self.capture.validate()?;
        if self.dns.enable {
            ensure!(self.dns.listen.port() != 0, "DNS port must be nonzero");
            tcp_addresses.push((
                None,
                self.dns.listen.ip(),
                self.dns.listen.port(),
                self.dns.listen.port(),
            ));
            udp_addresses.push((
                None,
                self.dns.listen.ip(),
                self.dns.listen.port(),
                self.dns.listen.port(),
            ));
        }
        for i in &self.inbounds {
            if let Some(iface) = &i.node.interface_name {
                validate_interface_name(iface)?;
            }
            ensure!(
                i.node.bind_address.is_none(),
                "bind-address is outbound-only; set the inbound bind IP in listen"
            );
            ensure!(
                !i.node.name.trim().is_empty() && names.insert(&i.node.name),
                "duplicate or empty inbound"
            );
            ensure!(
                i.listen.port() != 0,
                "conflicting listen address {}",
                i.listen
            );
            let iface = i.node.interface_name.as_deref();
            let (uses_tcp, uses_udp) = inbound_transports(i);
            if uses_tcp {
                ensure!(
                    reserve_port_range(
                        &mut tcp_addresses,
                        iface,
                        i.listen.ip(),
                        i.listen.port(),
                        i.listen.port()
                    ),
                    "conflicting listen address {}",
                    i.listen
                );
            }
            if uses_udp {
                ensure!(
                    reserve_port_range(
                        &mut udp_addresses,
                        iface,
                        i.listen.ip(),
                        i.listen.port(),
                        i.listen.port()
                    ),
                    "conflicting listen address {}",
                    i.listen
                );
            }
            if i.node.kind == "hy2"
                && let Some(spec) = i.node.option("hop-ports").and_then(Value::as_str)
            {
                for (first, last) in parse_hop_port_ranges(spec)? {
                    let listen_port = i.listen.port();
                    if first <= listen_port && listen_port <= last {
                        if first < listen_port {
                            ensure!(
                                reserve_port_range(
                                    &mut udp_addresses,
                                    iface,
                                    i.listen.ip(),
                                    first,
                                    listen_port - 1
                                ),
                                "conflicting listen address {} (hop-ports)",
                                i.listen
                            );
                        }
                        if listen_port < last {
                            ensure!(
                                reserve_port_range(
                                    &mut udp_addresses,
                                    iface,
                                    i.listen.ip(),
                                    listen_port + 1,
                                    last
                                ),
                                "conflicting listen address {} (hop-ports)",
                                i.listen
                            );
                        }
                    } else {
                        ensure!(
                            reserve_port_range(&mut udp_addresses, iface, i.listen.ip(), first, last),
                            "conflicting listen address {} (hop-ports)",
                            i.listen
                        );
                    }
                }
            }
        }
        for o in &self.outbounds {
            if let Some(iface) = &o.interface_name {
                validate_interface_name(iface)?;
            }
            if let Some(mark) = o.routing_mark {
                ensure!(
                    (1..=i32::MAX as u32).contains(&mark),
                    "invalid outbound routing-mark {mark}"
                );
            }
            if o.kind == "reject" {
                ensure!(
                    o.interface_name.is_none()
                        && o.bind_address.is_none()
                        && o.routing_mark.is_none(),
                    "reject outbound {} cannot configure interface-name, bind-address, or routing-mark",
                    o.name
                );
            }
        }
        if self.api.enable {
            let api = self.api.listen;
            ensure!(
                api.port() != 0
                    && reserve_port_range(&mut tcp_addresses, None, api.ip(), api.port(), api.port()),
                "invalid API listen address"
            );
            ensure!(
                api.ip().is_loopback()
                    || self
                        .api
                        .secret
                        .as_ref()
                        .is_some_and(|s| !s.trim().is_empty()),
                "non-loopback API requires secret"
            );
        }
        if let Some(tun) = &self.proxy.tun {
            self.inbound(&tun.inbound)?;
            validate_adtp_ftcp_tun_conflicts(tun, &self.inbounds, &self.outbounds)?;
        }
        if let Some(system) = &self.proxy.system_proxy {
            let listener = self.inbound(&system.inbound)?;
            ensure!(
                matches!(listener.node.kind.as_str(), "http" | "socks5" | "mixed"),
                "system-proxy requires HTTP, SOCKS5 or mixed"
            );
        }
        Ok(())
    }
}

fn parse_cidr(raw: &str) -> Option<(std::net::IpAddr, u8)> {
    let (addr_str, prefix_str) = raw.trim().split_once('/')?;
    let addr: std::net::IpAddr = addr_str.parse().ok()?;
    let prefix: u8 = prefix_str.parse().ok()?;
    let max = if addr.is_ipv4() { 32 } else { 128 };
    (prefix <= max).then_some((addr, prefix))
}

fn cidrs_overlap(a: (std::net::IpAddr, u8), b: (std::net::IpAddr, u8)) -> bool {
    match (a.0, b.0) {
        (std::net::IpAddr::V4(ip_a), std::net::IpAddr::V4(ip_b)) => {
            let prefix = a.1.min(b.1);
            if prefix == 0 {
                return true;
            }
            let mask = u32::MAX << (32 - prefix);
            (u32::from(ip_a) & mask) == (u32::from(ip_b) & mask)
        }
        (std::net::IpAddr::V6(ip_a), std::net::IpAddr::V6(ip_b)) => {
            let prefix = a.1.min(b.1);
            if prefix == 0 {
                return true;
            }
            let mask = u128::MAX << (128 - prefix);
            (u128::from(ip_a) & mask) == (u128::from(ip_b) & mask)
        }
        _ => false,
    }
}

fn validate_adtp_ftcp_tun_conflicts(
    tun: &Tun,
    inbounds: &[Inbound],
    outbounds: &[Node],
) -> Result<()> {
    let tun_cidrs: Vec<(&str, (std::net::IpAddr, u8))> = tun
        .options
        .addresses
        .iter()
        .filter_map(|s| Some((s.as_str(), parse_cidr(s)?)))
        .collect();
    let adtp_nodes = inbounds
        .iter()
        .map(|i| ("inbound", &i.node))
        .chain(outbounds.iter().map(|o| ("outbound", o)));
    for (role, node) in adtp_nodes {
        if node.adtp_transport_type() != Some("adtp-ftcp-tun") {
            continue;
        }
        let Some(tcfg) = node
            .option("transport")
            .and_then(Value::as_object)
            .and_then(|t| t.get("config"))
            .and_then(Value::as_object)
        else {
            continue;
        };
        if let Some(tun_name) = tcfg
            .get("tun-name")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
        {
            ensure!(
                tun_name != tun.options.device,
                "{role} {}: adtp-ftcp-tun tun-name {tun_name:?} conflicts with proxy.tun device {:?}",
                node.name,
                tun.options.device
            );
        }
        if let Some(tun_ip_raw) = tcfg.get("tun-ip").and_then(Value::as_str)
            && let Some(adtp_cidr) = parse_cidr(tun_ip_raw)
        {
            for &(tun_addr_raw, tun_cidr) in &tun_cidrs {
                ensure!(
                    !cidrs_overlap(adtp_cidr, tun_cidr),
                    "{role} {}: adtp-ftcp-tun tun-ip {tun_ip_raw:?} overlaps proxy.tun address {tun_addr_raw:?}",
                    node.name
                );
            }
        }
    }
    Ok(())
}

fn ips_collide(a: std::net::IpAddr, b: std::net::IpAddr) -> bool {
    let a = a.to_canonical();
    let b = b.to_canonical();
    if a == b {
        return true;
    }
    match (a, b) {
        (std::net::IpAddr::V4(x), std::net::IpAddr::V4(y)) => {
            x.is_unspecified() || y.is_unspecified()
        }
        (std::net::IpAddr::V6(x), std::net::IpAddr::V6(y)) => {
            x.is_unspecified() || y.is_unspecified()
        }
        (std::net::IpAddr::V6(v6), std::net::IpAddr::V4(_))
        | (std::net::IpAddr::V4(_), std::net::IpAddr::V6(v6)) => v6.is_unspecified(),
    }
}

fn interfaces_collide(a: Option<&str>, b: Option<&str>) -> bool {
    match (a, b) {
        (Some(x), Some(y)) => x == y,
        _ => true,
    }
}

fn reserve_port_range<'a>(
    existing: &mut Vec<(Option<&'a str>, std::net::IpAddr, u16, u16)>,
    iface: Option<&'a str>,
    ip: std::net::IpAddr,
    first: u16,
    last: u16,
) -> bool {
    if existing
        .iter()
        .any(|&(other_iface, other_ip, other_first, other_last)| {
            first <= other_last
                && other_first <= last
                && interfaces_collide(iface, other_iface)
                && ips_collide(ip, other_ip)
        })
    {
        return false;
    }
    existing.push((iface, ip, first, last));
    true
}

fn parse_hop_port_ranges(spec: &str) -> Result<Vec<(u16, u16)>> {
    let mut ranges = Vec::new();
    for item in spec.split(',') {
        let (first, last) = item.split_once('-').unwrap_or((item, item));
        let first: u16 = first.trim().parse().context("invalid HY2 hop port")?;
        let last: u16 = last.trim().parse().context("invalid HY2 hop port")?;
        ensure!(first != 0 && first <= last, "invalid HY2 hop port range");
        ranges.push((first, last));
    }
    ranges.sort_unstable();
    for pair in ranges.windows(2) {
        ensure!(pair[0].1 < pair[1].0, "overlapping HY2 hop port ranges");
    }
    Ok(ranges)
}

fn inbound_transports(inbound: &Inbound) -> (bool, bool) {
    match inbound.node.adtp_transport_type() {
        Some("adtp-udp") => return (false, true),
        Some("adtp-ftcp-mimic") => return (true, true),
        Some("adtp-ftcp-tun") => return (true, false),
        _ => {}
    }
    match inbound.node.kind.as_str() {
        "hy2" => (false, true),
        "ss" | "ss2022" => (
            true,
            inbound
                .node
                .option("enable-udp")
                .and_then(Value::as_bool)
                .unwrap_or(true),
        ),
        "tproxy" => (
            inbound
                .node
                .option("enable-tcp")
                .and_then(Value::as_bool)
                .unwrap_or(true),
            inbound
                .node
                .option("enable-udp")
                .and_then(Value::as_bool)
                .unwrap_or(true),
        ),
        _ => (true, false),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn core_config_block_parses_all_fields_and_rejects_stray_top_level_keys() {
        let base = |extra: &str| {
            format!(
                r#"
inbounds:
  - {{ name: local, type: socks5, listen: '127.0.0.1:17891' }}
route:
  - 'MATCH,DIRECT'
{extra}
"#
            )
        };

        let minimal = Config::parse(Path::new("cfg.yaml"), &base("")).unwrap();
        assert_eq!(minimal.config.mode, Mode::Rule);
        assert!(!minimal.config.persist_runtime_config);
        assert!(!minimal.config.save_test_history);
        assert!(!minimal.api.enable);
        assert!(minimal.api.redact_logs);
        assert_eq!(minimal.api.listen, "127.0.0.1:19090".parse().unwrap());
        assert!(minimal.api.ui.is_none());

        let full = Config::parse(
            Path::new("dir/cfg.yaml"),
            &base(
                r#"
config:
  data-dir: ./state
  mode: global
  find-process-mode: always
  enable-persist-runtime-config: true
  enable-save-test-history: true
  updates:
    core: { url: 'https://updates.example.org/core' }
api:
  enable: true
  listen: '127.0.0.1:19090'
  secret: test-secret
  ui: ./dashboard
"#,
            ),
        )
        .unwrap();
        assert_eq!(full.config.data_dir, Some(PathBuf::from("dir/./state")));
        assert!(full.api.enable);
        assert_eq!(full.api.listen, "127.0.0.1:19090".parse().unwrap());
        assert_eq!(full.api.secret.as_deref(), Some("test-secret"));
        assert_eq!(full.api.ui, Some(PathBuf::from("dir/./dashboard")));
        assert_eq!(full.config.mode, Mode::Global);
        assert_eq!(full.config.find_process_mode, Some(ProcessMode::Always));
        assert!(full.config.persist_runtime_config);
        assert!(full.config.save_test_history);
        assert!(full.config.updates.core.is_some());
        assert!(!full.config.updates.enable_auto);
        assert_eq!(full.config.updates.interval, UpdateInterval::DEFAULT);
        assert_eq!(full.config.updates.core_schedule(), None);
        assert!(
            Config::parse(
                Path::new("cfg.yaml"),
                &base("config:\n  updates:\n    core: { url: 'https://updates.example.org/core', sha256: 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa' }")
            )
            .is_err()
        );

        let auto_updates = Config::parse(
            Path::new("cfg.yaml"),
            &base(
                r#"
config:
  updates:
    enable-auto: true
    interval: 12h
    core:
      url: 'https://updates.example.org/core'
      enable-auto: false
    geoip:
      url: 'https://updates.example.org/geoip.dat'
    geosite:
      url: 'https://updates.example.org/geosite.dat'
    ui:
      url: 'https://updates.example.org/ui.zip'
      interval: 1d12h
"#,
            ),
        )
        .unwrap();
        assert!(auto_updates.config.updates.enable_auto);
        assert_eq!(auto_updates.config.updates.interval.as_secs(), 43_200);
        assert_eq!(auto_updates.config.updates.core_schedule(), None);
        assert_eq!(
            auto_updates.config.updates.geo_schedule(),
            Some(std::time::Duration::from_secs(43_200))
        );
        assert_eq!(
            auto_updates.config.updates.ui_schedule(),
            Some(std::time::Duration::from_secs(129_600))
        );

        let numeric_interval = Config::parse(
            Path::new("cfg.yaml"),
            &base("config:\n  updates:\n    enable-auto: true\n    interval: 3600\n    ui: { url: 'https://updates.example.org/ui.zip' }"),
        )
        .unwrap();
        assert_eq!(
            numeric_interval.config.updates.ui_schedule(),
            Some(std::time::Duration::from_secs(3600))
        );

        for bad_updates in [
            "config:\n  updates:\n    interval: 0",
            "config:\n  updates:\n    interval: -10",
            "config:\n  updates:\n    interval: ''",
            "config:\n  updates:\n    interval: 10ms",
            "config:\n  updates:\n    interval: 366d",
            "config:\n  updates:\n    core: { enable-auto: true }",
        ] {
            assert!(
                Config::parse(Path::new("cfg.yaml"), &base(bad_updates)).is_err(),
                "expected error for: {bad_updates}"
            );
        }

        let api_default_listen = Config::parse(Path::new("cfg.yaml"), &base("api: { enable: true }")).unwrap();
        assert!(api_default_listen.api.enable);
        assert!(api_default_listen.api.redact_logs);
        assert_eq!(
            api_default_listen.api.listen,
            "127.0.0.1:19090".parse().unwrap()
        );

        let api_no_redact =
            Config::parse(Path::new("cfg.yaml"), &base("api: { redact-logs: false }")).unwrap();
        assert!(!api_no_redact.api.redact_logs);

        let api_disabled_nonloopback =
            Config::parse(Path::new("cfg.yaml"), &base("api: { listen: '0.0.0.0:19090' }")).unwrap();
        assert!(!api_disabled_nonloopback.api.enable);

        let api_disabled_explicit = Config::parse(
            Path::new("cfg.yaml"),
            &base("api: { enable: false, listen: '0.0.0.0:19090' }"),
        )
        .unwrap();
        assert!(!api_disabled_explicit.api.enable);

        let api_disabled_conflict = Config::parse(
            Path::new("cfg.yaml"),
            &base("api: { enable: false, listen: '127.0.0.1:17891' }"),
        )
        .unwrap();
        assert!(!api_disabled_conflict.api.enable);

        assert!(
            Config::parse(
                Path::new("cfg.yaml"),
                &base("api: { enable: true, listen: '0.0.0.0:19090' }"),
            )
            .is_err()
        );
        assert!(
            Config::parse(
                Path::new("cfg.yaml"),
                &base("api: { enable: true, listen: '127.0.0.1:0' }"),
            )
            .is_err()
        );
        assert!(
            Config::parse(
                Path::new("cfg.yaml"),
                &base("api: { enable: true, listen: '127.0.0.1:17891' }"),
            )
            .is_err()
        );

        assert!(Config::parse(Path::new("cfg.yaml"), &base("api: { ui: '' }"),).is_err());

        for stray in [
            "data-dir: .",
            "external-controller: '127.0.0.1:19090'",
            "secret: s",
            "ui: ./dashboard",
            "external-ui: ./dashboard",
            "listen: '127.0.0.1:19090'",
            "mode: rule",
            "find-process-mode: strict",
            "enable-persist-runtime-config: true",
            "enable-save-test-history: true",
            "config:\n  persist-runtime-config: true",
            "config:\n  save-test-history: true",
            "updates: {}",
            "unknown-top-key: 1",
            "config:\n  external-controller: '127.0.0.1:19090'",
            "config:\n  secret: s",
            "config:\n  ui: ./dashboard",
        ] {
            assert!(
                Config::parse(Path::new("cfg.yaml"), &base(stray)).is_err(),
                "stray/misplaced key must fail: {stray}"
            );
        }
    }

    #[test]
    fn tcp_and_udp_listeners_can_share_a_port_without_conflicting_within_protocol() {
        let parse = |yaml: &str| Config::parse(Path::new("cfg.yaml"), yaml);

        assert!(
            parse(
                r#"
inbounds:
  - { name: vless-in, type: vless, listen: '[::]:54443' }
  - { name: hy2-in, type: hy2, listen: '[::]:54443' }
route:
  - 'MATCH,DIRECT'
"#
            )
            .is_ok()
        );

        let tcp_conflict = parse(
            r#"
inbounds:
  - { name: vless-in, type: vless, listen: '[::]:54443' }
  - { name: http-in, type: http, listen: '[::]:54443' }
route:
  - 'MATCH,DIRECT'
"#,
        )
        .err()
        .unwrap();
        assert!(
            tcp_conflict
                .to_string()
                .contains("conflicting listen address"),
            "{tcp_conflict:#}"
        );

        let udp_conflict = parse(
            r#"
inbounds:
  - { name: hy2-a, type: hy2, listen: '[::]:54443' }
  - { name: hy2-b, type: hy2, listen: '[::]:54443' }
route:
  - 'MATCH,DIRECT'
"#,
        )
        .err()
        .unwrap();
        assert!(
            udp_conflict
                .to_string()
                .contains("conflicting listen address"),
            "{udp_conflict:#}"
        );

        let ss_udp_conflict = parse(
            r#"
inbounds:
  - { name: hy2-in, type: hy2, listen: '[::]:54443' }
  - { name: ss-in, type: ss2022, listen: '[::]:54443', enable-udp: true }
route:
  - 'MATCH,DIRECT'
"#,
        )
        .err()
        .unwrap();
        assert!(
            ss_udp_conflict
                .to_string()
                .contains("conflicting listen address"),
            "{ss_udp_conflict:#}"
        );

        assert!(
            parse(
                r#"
inbounds:
  - { name: hy2-in, type: hy2, listen: '[::]:54443' }
  - { name: ss-in, type: ss2022, listen: '[::]:54443', enable-udp: false }
route:
  - 'MATCH,DIRECT'
"#
            )
            .is_ok()
        );

        assert!(
            parse(
                r#"
api:
  enable: true
  listen: '127.0.0.1:19090'
inbounds:
  - { name: hy2-in, type: hy2, listen: '127.0.0.1:19090' }
route:
  - 'MATCH,DIRECT'
"#
            )
            .is_ok()
        );

        assert!(
            parse(
                r#"
api:
  enable: true
  listen: '127.0.0.1:19090'
inbounds:
  - { name: socks-in, type: socks5, listen: '127.0.0.1:19090' }
route:
  - 'MATCH,DIRECT'
"#
            )
            .is_err()
        );

        let min_yaml = "inbounds:\n  - { name: socks-in, type: socks5, listen: '127.0.0.1:1080' }\nroute:\n  - 'MATCH,DIRECT'\n";
        assert!(Config::parse(Path::new("config.test.yaml.12345.new"), min_yaml).is_ok());
        assert!(Config::parse(Path::new("config.yml.abc.new"), min_yaml).is_ok());
        assert!(Config::parse(Path::new("config.txt.123.new"), min_yaml).is_err());

        let v2ray_cfg = Config::parse(
            Path::new("/etc/calibox/config.yaml"),
            r#"
inbounds:
  - name: ss-in
    type: ss
    listen: '127.0.0.1:17895'
    cipher: aes-128-gcm
    password: secret
    transport:
      type: ws-plug-v2ray
      config:
        mode: websocket
        tls: true
        certificate: ./certs/site.pem
        private-key: "-----BEGIN PRIVATE KEY-----\ninline\n-----END PRIVATE KEY-----"
route:
  - 'MATCH,DIRECT'
"#,
        )
        .unwrap();
        let opts = v2ray_cfg.inbounds[0].node.options["transport"]["config"]
            .as_object()
            .unwrap();
        assert_eq!(opts["certificate"], "/etc/calibox/./certs/site.pem");
        assert!(
            opts["private-key"]
                .as_str()
                .unwrap()
                .starts_with("-----BEGIN")
        );
    }

    #[test]
    fn yaml_parse_error_reports_human_readable_location_and_unknown_field_name() {
        let err = Config::parse(
            Path::new("cfg.yaml"),
            "inbounds:\n  - { name: local, type: socks5, listen: '127.0.0.1:17891' }\nroute:\n  - 'MATCH,DIRECT'\nconfig:\n  bogus-field: true\n",
        )
        .err()
        .unwrap();
        let msg = err.to_string();
        assert!(msg.contains("invalid YAML configuration at line "), "{msg}");
        assert!(msg.contains(", column "), "{msg}");
        assert!(!msg.contains("Some(("), "{msg}");
        assert!(msg.contains("bogus-field"), "{msg}");
    }

    #[test]
    fn parentless_config_path_and_empty_paths_are_handled_safely() {
        let cfg = Config::parse(
            Path::new("config.yaml"),
            r#"
config:
  data-dir: ""
inbounds:
  - name: https-in
    type: https
    listen: '127.0.0.1:17892'
    tls:
      cert: ""
      key: ""
  - name: ss-in
    type: ss
    listen: '127.0.0.1:17895'
    cipher: aes-128-gcm
    password: secret
    transport:
      type: ws-plug-v2ray
      config:
        mode: websocket
        tls: true
        certificate: ""
        private-key: ""
route:
  - 'MATCH,DIRECT'
"#,
        )
        .unwrap();
        assert_eq!(cfg.config.data_dir, Some(PathBuf::from(".")));
        let tls = cfg.inbounds[0].node.options["tls"].as_object().unwrap();
        assert_eq!(tls["cert"], "");
        assert_eq!(tls["key"], "");
        let plugin_opts = cfg.inbounds[1].node.options["transport"]["config"]
            .as_object()
            .unwrap();
        assert_eq!(plugin_opts["certificate"], "");
        assert_eq!(plugin_opts["private-key"], "");
    }

    #[test]
    fn wildcard_collisions_hy2_hop_ports_and_sip003_string_paths() {
        let parse = |yaml: &str| Config::parse(Path::new("/etc/calibox/cfg.yaml"), yaml);

        // Wildcard 0.0.0.0 vs specific 127.0.0.1 on same protocol conflicts
        assert!(
            parse(
                r#"
inbounds:
  - { name: a, type: socks5, listen: '0.0.0.0:17891' }
  - { name: b, type: http, listen: '127.0.0.1:17891' }
route: ['MATCH,DIRECT']
"#
            )
            .is_err()
        );
        // Dual-stack wildcard [::] vs 127.0.0.1 on same protocol conflicts
        assert!(
            parse(
                r#"
inbounds:
  - { name: a, type: socks5, listen: '[::]:17891' }
  - { name: b, type: http, listen: '127.0.0.1:17891' }
route: ['MATCH,DIRECT']
"#
            )
            .is_err()
        );
        // HY2 hop-ports colliding with another UDP listener conflicts
        assert!(
            parse(
                r#"
inbounds:
  - { name: hy2-in, type: hy2, listen: '0.0.0.0:54443', hop-ports: '20000-20010,54443' }
  - { name: ss-in, type: ss2022, listen: '127.0.0.1:20005', enable-udp: true }
route: ['MATCH,DIRECT']
"#
            )
            .is_err()
        );
        // HY2 hop-ports including its own listen port does not self-conflict
        assert!(
            parse(
                r#"
inbounds:
  - { name: hy2-in, type: hy2, listen: '0.0.0.0:54443', hop-ports: '20000-20010,54443' }
route: ['MATCH,DIRECT']
"#
            )
            .is_ok()
        );
        // String-form SIP003 config under ws-plug-v2ray resolves relative cert/key paths
        let sip_cfg = parse(
            r#"
inbounds:
  - name: ss-in
    type: ss
    listen: '127.0.0.1:17895'
    cipher: aes-128-gcm
    password: secret
    transport:
      type: ws-plug-v2ray
      config: 'server;tls;cert=./certs/a.pem;key=./certs/a.key;host=example.com'
route: ['MATCH,DIRECT']
"#,
        )
        .unwrap();
        assert_eq!(
            sip_cfg.inbounds[0].node.options["transport"]["config"],
            "server;tls;cert=/etc/calibox/./certs/a.pem;key=/etc/calibox/./certs/a.key;host=example.com"
        );
        // ProcessMode::Off and LogLevel
        let core_cfg = parse(
            r#"
config:
  find-process-mode: off
  log-level: warn
inbounds:
  - { name: local, type: socks5, listen: '127.0.0.1:17891' }
route: ['MATCH,DIRECT']
"#,
        )
        .unwrap();
        assert_eq!(core_cfg.config.find_process_mode, Some(ProcessMode::Off));
        assert_eq!(core_cfg.config.log_level, LogLevel::Warning);
    }

    #[test]
    fn adtp_inbounds_reserve_carrier_ports_and_resolve_ebpf_object() {
        let parse = |yaml: &str| Config::parse(Path::new("/etc/calibox/cfg.yaml"), yaml);

        // VLESS over adtp-udp shares port with TCP VLESS (UDP vs TCP);
        // adtp-ftcp-mimic resolves custom ebpf-object paths while preserving 'built-in'.
        let ok = parse(
            r#"
inbounds:
  - { name: vless-tcp, type: vless, listen: '[::]:54443' }
  - name: vless-adtp-udp
    type: vless
    listen: '[::]:54443'
    transport:
      type: adtp-udp
  - name: vless-mimic-custom
    type: vless
    listen: '[::]:54447'
    transport:
      type: adtp-ftcp-mimic
      config:
        ebpf-object: ./bpf/adtp_mimic.o
  - name: vless-mimic-builtin
    type: vless
    listen: '[::]:54448'
    transport:
      type: adtp-ftcp-mimic
      config:
        ebpf-object: built-in
route: ['MATCH,DIRECT']
"#,
        )
        .unwrap();
        assert!(!ok.inbounds[0].node.uses_adtp_transport());
        assert!(ok.inbounds[1].node.uses_adtp_transport());
        assert_eq!(
            ok.inbounds[2].node.options["transport"]["config"]["ebpf-object"],
            "/etc/calibox/./bpf/adtp_mimic.o"
        );
        assert_eq!(
            ok.inbounds[3].node.options["transport"]["config"]["ebpf-object"],
            "built-in"
        );

        // SS2022 over adtp-udp shares port with TCP HTTP; adtp-ftcp-tun shares port with UDP HY2
        assert!(
            parse(
                r#"
inbounds:
  - { name: http-in, type: http, listen: '127.0.0.1:54444' }
  - name: ss-adtp
    type: ss2022
    listen: '127.0.0.1:54444'
    transport: { type: adtp-udp }
  - { name: hy2-in, type: hy2, listen: '127.0.0.1:54449' }
  - name: ss-ftcp-tun
    type: ss2022
    listen: '127.0.0.1:54449'
    transport: { type: adtp-ftcp-tun }
route: ['MATCH,DIRECT']
"#
            )
            .is_ok()
        );

        // VLESS over adtp-udp conflicts with HY2 on the same UDP port
        assert!(
            parse(
                r#"
inbounds:
  - { name: hy2-in, type: hy2, listen: '127.0.0.1:54445' }
  - name: vless-adtp
    type: vless
    listen: '127.0.0.1:54445'
    transport: { type: adtp-udp }
route: ['MATCH,DIRECT']
"#
            )
            .is_err()
        );

        // SS over adtp-udp conflicts with VLESS over adtp-udp on the same UDP port
        assert!(
            parse(
                r#"
inbounds:
  - name: ss-adtp
    type: ss
    listen: '127.0.0.1:54446'
    transport: { type: adtp-udp }
  - name: vless-adtp
    type: vless
    listen: '127.0.0.1:54446'
    transport: { type: adtp-udp }
route: ['MATCH,DIRECT']
"#
            )
            .is_err()
        );
    }

    #[test]
    fn inbound_and_outbound_interface_and_bind_address_validation() {
        let parse = |yaml: &str| Config::parse(Path::new("/etc/calibox/cfg.yaml"), yaml);

        // Distinct interface-name allows binding the same wildcard port on separate NICs
        let multi_nic = parse(
            r#"
inbounds:
  - { name: lan-a, type: mixed, listen: '0.0.0.0:17890', interface-name: eth0 }
  - { name: lan-b, type: mixed, listen: '0.0.0.0:17890', interface-name: wg0 }
outbounds:
  - { name: wan-v4, type: direct, interface-name: eth1, bind-address: '198.51.100.2' }
  - { name: wan-dual, type: socks5, server: 198.51.100.9, port: 1080, interface-name: ppp0, bind-address: ['198.51.100.3', '2001:db8::3'] }
route: ['MATCH,wan-v4']
"#,
        )
        .unwrap();
        assert_eq!(
            multi_nic.inbounds[0].node.interface_name.as_deref(),
            Some("eth0")
        );
        assert_eq!(
            multi_nic.inbounds[1].node.interface_name.as_deref(),
            Some("wg0")
        );
        assert_eq!(
            multi_nic.outbounds[0].interface_name.as_deref(),
            Some("eth1")
        );
        assert_eq!(
            multi_nic.outbounds[0].bind_address,
            Some(BindAddresses {
                ipv4: Some("198.51.100.2".parse().unwrap()),
                ipv6: None,
            })
        );
        assert_eq!(
            multi_nic.outbounds[1].bind_address,
            Some(BindAddresses {
                ipv4: Some("198.51.100.3".parse().unwrap()),
                ipv6: Some("2001:db8::3".parse().unwrap()),
            })
        );

        // Same interface-name on the same wildcard port still conflicts
        assert!(
            parse(
                r#"
inbounds:
  - { name: lan-a, type: mixed, listen: '0.0.0.0:17890', interface-name: eth0 }
  - { name: lan-b, type: http, listen: '0.0.0.0:17890', interface-name: eth0 }
route: ['MATCH,DIRECT']
"#
            )
            .is_err()
        );

        // Unbound wildcard conflicts with interface-bound wildcard on the same port
        assert!(
            parse(
                r#"
inbounds:
  - { name: all, type: mixed, listen: '0.0.0.0:17890' }
  - { name: lan, type: http, listen: '0.0.0.0:17890', interface-name: eth0 }
route: ['MATCH,DIRECT']
"#
            )
            .is_err()
        );

        // bind-address on inbound is rejected
        assert!(
            parse(
                r#"
inbounds:
  - { name: bad-in, type: socks5, listen: '0.0.0.0:17890', bind-address: '127.0.0.1' }
route: ['MATCH,DIRECT']
"#
            )
            .is_err()
        );

        // interface-name / bind-address on reject outbound is rejected
        assert!(
            parse(
                r#"
inbounds:
  - { name: in0, type: socks5, listen: '127.0.0.1:17890' }
outbounds:
  - { name: bad-rej, type: reject, interface-name: eth0 }
route: ['MATCH,DIRECT']
"#
            )
            .is_err()
        );

        // Invalid bind-address variants: unspecified, duplicate family, empty list, mapped IPv6, oversized interface name
        for bad in [
            "bind-address: '0.0.0.0'",
            "bind-address: '::'",
            "bind-address: ['192.0.2.1', '192.0.2.2']",
            "bind-address: []",
            "bind-address: '::ffff:192.0.2.1'",
            "interface-name: '0123456789abcdef'",
            "interface-name: ''",
            "routing-mark: 0",
        ] {
            assert!(
                parse(&format!(
                    "inbounds:\n  - {{ name: in0, type: socks5, listen: '127.0.0.1:17890' }}\noutbounds:\n  - {{ name: d, type: direct, {bad} }}\nroute: ['MATCH,d']\n"
                ))
                .is_err(),
                "expected error for {bad}"
            );
        }

        // Valid outbound routing-mark parses; inbound and reject outbound routing-mark are rejected.
        let ok_mark = parse(
            r#"
inbounds:
  - { name: in0, type: socks5, listen: '127.0.0.1:17890' }
outbounds:
  - { name: cap, type: direct, interface-name: card4g, routing-mark: 17217 }
route: ['MATCH,cap']
"#,
        )
        .unwrap();
        assert_eq!(ok_mark.outbounds[0].routing_mark, Some(17217));

        assert!(
            parse(
                r#"
inbounds:
  - { name: in0, type: socks5, listen: '127.0.0.1:17890', routing-mark: 17217 }
route: ['MATCH,DIRECT']
"#
            )
            .is_err()
        );
        assert!(
            parse(
                r#"
inbounds:
  - { name: in0, type: socks5, listen: '127.0.0.1:17890' }
outbounds:
  - { name: bad-rej, type: reject, routing-mark: 17217 }
route: ['MATCH,DIRECT']
"#
            )
            .is_err()
        );
    }

    #[test]
    fn adtp_ftcp_tun_conflicts_with_proxy_tun_are_rejected() {
        let parse = |yaml: &str| Config::parse(Path::new("/etc/calibox/cfg.yaml"), yaml);
        let base_tun = |tun_addrs: &str, inbounds_extra: &str, outbounds_extra: &str| {
            format!(
                r#"
proxy:
  tun:
    inbound: local
    device: calibox0
    addresses: [{tun_addrs}]
inbounds:
  - {{ name: local, type: socks5, listen: '127.0.0.1:17890' }}
{inbounds_extra}
outbounds:
{outbounds_extra}
route: ['MATCH,DIRECT']
"#
            )
        };

        // Inbound tun-name matches proxy.tun.device.
        let err = parse(&base_tun(
            "'172.19.0.1/32'",
            r#"
  - name: adtp-in
    type: vless
    listen: '0.0.0.0:8443'
    transport:
      type: adtp-ftcp-tun
      config:
        tun-name: calibox0
"#,
            "",
        ))
        .err()
        .expect("expected inbound tun-name conflict");
        assert!(format!("{err:#}").contains("tun-name"));

        // Outbound tun-name matches proxy.tun.device.
        let err = parse(&base_tun(
            "'172.19.0.1/32'",
            "",
            r#"
  - name: adtp-out
    type: vless
    server: 198.51.100.1
    port: 443
    transport:
      type: adtp-ftcp-tun
      config:
        tun-name: calibox0
"#,
        ))
        .err()
        .expect("expected outbound tun-name conflict");
        assert!(format!("{err:#}").contains("tun-name"));

        // Inbound tun-ip overlaps proxy.tun address (172.19.0.1/30 vs 172.19.0.1/32).
        let err = parse(&base_tun(
            "'172.19.0.1/32'",
            r#"
  - name: adtp-in
    type: ss2022
    listen: '0.0.0.0:8444'
    transport:
      type: adtp-ftcp-tun
      config:
        tun-ip: '172.19.0.1/30'
"#,
            "",
        ))
        .err()
        .expect("expected inbound tun-ip overlap");
        assert!(format!("{err:#}").contains("tun-ip"));

        // Outbound tun-ip overlaps proxy.tun address (100.127.40.1/30 vs 100.127.40.2/30).
        let err = parse(&base_tun(
            "'100.127.40.2/30'",
            "",
            r#"
  - name: adtp-out
    type: ss2022
    server: 198.51.100.2
    port: 443
    transport:
      type: adtp-ftcp-tun
      config:
        tun-ip: '100.127.40.1/30'
"#,
        ))
        .err()
        .expect("expected outbound tun-ip overlap");
        assert!(format!("{err:#}").contains("tun-ip"));

        // Non-conflicting names and CIDRs pass validation.
        assert!(
            parse(&base_tun(
                "'172.19.0.1/32'",
                r#"
  - name: adtp-in
    type: vless
    listen: '0.0.0.0:8443'
    transport:
      type: adtp-ftcp-tun
      config:
        tun-name: adtps8443
        tun-ip: '100.127.50.1/30'
"#,
                r#"
  - name: adtp-out
    type: vless
    server: 198.51.100.1
    port: 443
    transport:
      type: adtp-ftcp-tun
      config:
        tun-name: adtpc1
        tun-ip: '100.127.51.1/30'
"#,
            ))
            .is_ok()
        );
    }
}
