use anyhow::{Context, Result, bail, ensure};
use http::{StatusCode, Uri};
use parking_lot::{Mutex, RwLock};
use serde::{Deserialize, Deserializer, Serialize};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::net::IpAddr;
use std::ops::RangeInclusive;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicUsize, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

pub const DEFAULT_TEST_URL: &str = "https://www.gstatic.com/generate_204";
pub const DEFAULT_INTERVAL_SECS: u64 = 300;
pub const DEFAULT_TIMEOUT_MS: u64 = 5000;
pub const DEFAULT_MAX_FAILED_TIMES: u32 = 5;

const MAX_INTERVAL_SECS: u64 = 365 * 86_400;
const MAX_TIMEOUT_MS: u64 = 60_000;
const MAX_FAILED_LIMIT: u32 = 1_000;
const STICKY_TTL: Duration = Duration::from_secs(600);
const STICKY_MAX_ENTRIES: usize = 4096;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum SwitchBehavior {
    #[default]
    #[serde(rename = "reset-conn")]
    ResetConn,
    #[serde(rename = "keep-conn")]
    KeepConn,
    #[serde(rename = "trans-conn")]
    TransConn,
}

impl SwitchBehavior {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ResetConn => "reset-conn",
            Self::KeepConn => "keep-conn",
            Self::TransConn => "trans-conn",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum GroupKind {
    #[serde(rename = "select")]
    Select,
    #[serde(rename = "url-test")]
    UrlTest,
    #[serde(rename = "fallback")]
    Fallback,
    #[serde(rename = "load-balance")]
    LoadBalance,
}

impl GroupKind {
    pub fn parse(raw: &str) -> Option<Self> {
        match raw {
            "select" => Some(Self::Select),
            "url-test" => Some(Self::UrlTest),
            "fallback" => Some(Self::Fallback),
            "load-balance" => Some(Self::LoadBalance),
            _ => None,
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Select => "select",
            Self::UrlTest => "url-test",
            Self::Fallback => "fallback",
            Self::LoadBalance => "load-balance",
        }
    }

    pub const fn api_type(self) -> &'static str {
        match self {
            Self::Select => "Selector",
            Self::UrlTest => "URLTest",
            Self::Fallback => "Fallback",
            Self::LoadBalance => "LoadBalance",
        }
    }

    pub const fn is_auto(self) -> bool {
        matches!(self, Self::UrlTest | Self::Fallback | Self::LoadBalance)
    }

    pub const fn supports_fix(self) -> bool {
        matches!(self, Self::UrlTest | Self::Fallback)
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum LoadBalanceStrategy {
    #[default]
    RoundRobin,
    ConsistentHashing,
    StickySessions,
}

impl LoadBalanceStrategy {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::RoundRobin => "round-robin",
            Self::ConsistentHashing => "consistent-hashing",
            Self::StickySessions => "sticky-sessions",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum HashKey {
    InUser,
}

impl HashKey {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::InUser => "in-user",
        }
    }
}

fn interval_unit_secs(unit: &str) -> Option<u64> {
    let mut buf = [0u8; 7];
    let bytes = unit.as_bytes();
    if bytes.len() > buf.len() {
        return None;
    }
    for (dst, &b) in buf.iter_mut().zip(bytes) {
        *dst = b.to_ascii_lowercase();
    }
    match &buf[..bytes.len()] {
        b"s" | b"sec" | b"secs" | b"second" | b"seconds" => Some(1),
        b"m" | b"min" | b"mins" | b"minute" | b"minutes" => Some(60),
        b"h" | b"hr" | b"hrs" | b"hour" | b"hours" => Some(3_600),
        b"d" | b"day" | b"days" => Some(86_400),
        b"w" | b"week" | b"weeks" => Some(604_800),
        _ => None,
    }
}

pub fn validate_interval_secs(secs: u64, label: &str) -> std::result::Result<u64, String> {
    if secs == 0 {
        return Err(format!("{label} must be at least 1 second"));
    }
    if secs > MAX_INTERVAL_SECS {
        return Err(format!(
            "{label} {secs}s exceeds maximum {MAX_INTERVAL_SECS}s (365d)"
        ));
    }
    Ok(secs)
}

pub fn parse_interval_str(
    raw: &str,
    label: &str,
    examples: &str,
) -> std::result::Result<u64, String> {
    validate_interval_secs(parse_duration_str(raw, label, examples)?, label)
}

/// Like [`parse_interval_str`], but without the limits of an interval.
pub fn parse_duration_str(
    raw: &str,
    label: &str,
    examples: &str,
) -> std::result::Result<u64, String> {
    let s = raw.trim();
    if s.is_empty() {
        return Err(format!("{label} must not be empty"));
    }
    if s.bytes().all(|b| b.is_ascii_digit()) {
        return s.parse().map_err(|_| format!("invalid {label} '{raw}'"));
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
                "invalid {label} '{raw}': expected positive integer seconds or duration like {examples}"
            ));
        }
        let val: u64 = rest[..num_len]
            .parse()
            .map_err(|_| format!("invalid {label} number in '{raw}'"))?;
        rest = rest[num_len..].trim_start();
        let unit_len = rest.bytes().take_while(u8::is_ascii_alphabetic).count();
        if unit_len == 0 {
            return Err(format!(
                "invalid {label} '{raw}': missing time unit (s, m, h, d, w)"
            ));
        }
        let unit = &rest[..unit_len];
        rest = &rest[unit_len..];
        let factor = interval_unit_secs(unit).ok_or_else(|| {
            format!("invalid {label} unit '{unit}' in '{raw}': expected s, m, h, d, or w")
        })?;
        let add = val
            .checked_mul(factor)
            .ok_or_else(|| format!("{label} '{raw}' overflows"))?;
        total = total
            .checked_add(add)
            .ok_or_else(|| format!("{label} '{raw}' overflows"))?;
        parsed_any = true;
    }
    if !parsed_any {
        return Err(format!("invalid {label} '{raw}'"));
    }
    Ok(total)
}

pub fn deserialize_interval<'de, D: Deserializer<'de>>(
    d: D,
    label: &'static str,
    examples: &'static str,
) -> std::result::Result<u64, D::Error> {
    struct Visitor {
        label: &'static str,
        examples: &'static str,
    }
    impl<'de> serde::de::Visitor<'de> for Visitor {
        type Value = u64;

        fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            write!(
                f,
                "a positive integer number of seconds or a duration string (e.g. {})",
                self.examples
            )
        }

        fn visit_u64<E: serde::de::Error>(self, v: u64) -> std::result::Result<Self::Value, E> {
            validate_interval_secs(v, self.label).map_err(E::custom)
        }

        fn visit_i64<E: serde::de::Error>(self, v: i64) -> std::result::Result<Self::Value, E> {
            if v <= 0 {
                return Err(E::custom(format!(
                    "{} must be at least 1 second",
                    self.label
                )));
            }
            validate_interval_secs(v as u64, self.label).map_err(E::custom)
        }

        fn visit_str<E: serde::de::Error>(self, v: &str) -> std::result::Result<Self::Value, E> {
            parse_interval_str(v, self.label, self.examples).map_err(E::custom)
        }
    }
    d.deserialize_any(Visitor { label, examples })
}

const GROUP_INTERVAL_LABEL: &str = "interval";
const GROUP_INTERVAL_EXAMPLES: &str = "'30s', '5m', '1h'";

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
pub struct GroupInterval(u64);

impl GroupInterval {
    pub const DEFAULT: Self = Self(DEFAULT_INTERVAL_SECS);

    pub const fn as_secs(self) -> u64 {
        self.0
    }

    pub const fn as_duration(self) -> Duration {
        Duration::from_secs(self.0)
    }

    pub fn from_secs(secs: u64) -> std::result::Result<Self, String> {
        validate_interval_secs(secs, GROUP_INTERVAL_LABEL).map(Self)
    }

    pub fn parse_str(raw: &str) -> std::result::Result<Self, String> {
        parse_interval_str(raw, GROUP_INTERVAL_LABEL, GROUP_INTERVAL_EXAMPLES).map(Self)
    }
}

impl Default for GroupInterval {
    fn default() -> Self {
        Self::DEFAULT
    }
}

impl<'de> Deserialize<'de> for GroupInterval {
    fn deserialize<D: Deserializer<'de>>(d: D) -> std::result::Result<Self, D::Error> {
        deserialize_interval(d, GROUP_INTERVAL_LABEL, GROUP_INTERVAL_EXAMPLES).map(Self)
    }
}

fn deserialize_opt_expected_status<'de, D>(d: D) -> std::result::Result<Option<String>, D::Error>
where
    D: Deserializer<'de>,
{
    struct Visitor;
    impl<'de> serde::de::Visitor<'de> for Visitor {
        type Value = Option<String>;

        fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str(
                "an HTTP status code integer or status range string (e.g. 204 or '200-299/302')",
            )
        }

        fn visit_none<E: serde::de::Error>(self) -> std::result::Result<Self::Value, E> {
            Ok(None)
        }

        fn visit_unit<E: serde::de::Error>(self) -> std::result::Result<Self::Value, E> {
            Ok(None)
        }

        fn visit_some<D: Deserializer<'de>>(
            self,
            deserializer: D,
        ) -> std::result::Result<Self::Value, D::Error> {
            deserializer.deserialize_any(self)
        }

        fn visit_u64<E: serde::de::Error>(self, v: u64) -> std::result::Result<Self::Value, E> {
            Ok(Some(v.to_string()))
        }

        fn visit_i64<E: serde::de::Error>(self, v: i64) -> std::result::Result<Self::Value, E> {
            if v < 0 {
                return Err(E::custom(format!("invalid HTTP status code {v}")));
            }
            Ok(Some(v.to_string()))
        }

        fn visit_str<E: serde::de::Error>(self, v: &str) -> std::result::Result<Self::Value, E> {
            Ok(Some(v.to_owned()))
        }

        fn visit_string<E: serde::de::Error>(
            self,
            v: String,
        ) -> std::result::Result<Self::Value, E> {
            Ok(Some(v))
        }
    }
    d.deserialize_option(Visitor)
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Group {
    pub name: String,
    #[serde(rename = "type")]
    pub kind: String,
    pub proxies: Vec<String>,
    #[serde(default, rename = "enable-hidden")]
    pub hidden: Option<bool>,
    #[serde(default)]
    pub icon: Option<String>,
    #[serde(default, rename = "switch-behavior")]
    pub switch_behavior: SwitchBehavior,
    #[serde(default)]
    pub url: Option<String>,
    #[serde(default)]
    pub interval: Option<GroupInterval>,
    #[serde(default)]
    pub timeout: Option<u64>,
    #[serde(default, rename = "enable-lazy")]
    pub lazy: Option<bool>,
    #[serde(
        default,
        rename = "expected-status",
        deserialize_with = "deserialize_opt_expected_status"
    )]
    pub expected_status: Option<String>,
    #[serde(default, rename = "max-failed-times")]
    pub max_failed_times: Option<u32>,
    #[serde(default)]
    pub tolerance: Option<u16>,
    #[serde(default)]
    pub strategy: Option<LoadBalanceStrategy>,
    #[serde(default, rename = "hash-key")]
    pub hash_key: Option<HashKey>,
}

impl Group {
    pub fn select(name: impl Into<String>, proxies: Vec<String>) -> Self {
        Self {
            name: name.into(),
            kind: "select".into(),
            proxies,
            hidden: None,
            icon: None,
            switch_behavior: SwitchBehavior::default(),
            url: None,
            interval: None,
            timeout: None,
            lazy: None,
            expected_status: None,
            max_failed_times: None,
            tolerance: None,
            strategy: None,
            hash_key: None,
        }
    }

    pub fn has_non_dialer_options(&self) -> bool {
        self.icon.is_some()
            || self.url.is_some()
            || self.interval.is_some()
            || self.timeout.is_some()
            || self.lazy.is_some()
            || self.expected_status.is_some()
            || self.max_failed_times.is_some()
            || self.tolerance.is_some()
            || self.strategy.is_some()
            || self.hash_key.is_some()
    }
}

/// Validates a probe URL using the same constraints as `src/delay.rs`.
pub fn validate_probe_url(raw: &str) -> Result<()> {
    let trimmed = raw.trim();
    let without_fragment = trimmed.split('#').next().unwrap_or(trimmed);
    let uri: Uri = without_fragment
        .try_into()
        .with_context(|| format!("invalid probe url: {raw}"))?;

    let (is_https, default_port) = match uri.scheme_str().map(str::to_ascii_lowercase).as_deref() {
        Some("http") => (false, 80),
        Some("https") => (true, 443),
        Some(other) => bail!("unsupported url scheme: {other}"),
        None => bail!("missing url scheme"),
    };
    let _ = is_https;

    if uri.authority().is_some_and(|a| a.as_str().contains('@')) || uri.port_u16() == Some(0) {
        bail!("invalid probe authority");
    }
    let raw_host = uri
        .host()
        .ok_or_else(|| anyhow::anyhow!("url missing host"))?;
    let host = raw_host.trim_start_matches('[').trim_end_matches(']');
    if host.is_empty() {
        bail!("url has empty host");
    }
    let port = uri.port_u16().unwrap_or(default_port);
    let host_header = if port == default_port {
        raw_host.to_string()
    } else {
        format!("{raw_host}:{port}")
    };
    let raw_target = uri.path_and_query().map(|pq| pq.as_str()).unwrap_or("/");
    let target = if raw_target.starts_with('/') {
        raw_target.to_string()
    } else {
        format!("/{raw_target}")
    };
    if host_header.contains(['\r', '\n']) || target.contains(['\r', '\n']) {
        bail!("url contains invalid control characters");
    }
    Ok(())
}

/// Validates an HTTP status expectation expression (e.g. `204`, `200-299/302`, `*`).
pub fn validate_expected_status(spec: Option<&str>) -> Result<()> {
    let Some(raw) = spec else {
        return Ok(());
    };
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed == "*" {
        return Ok(());
    }
    let mut _ranges: Vec<RangeInclusive<u16>> = Vec::new();
    for part in trimmed.split(['/', ',']) {
        let token = part.trim();
        if token.is_empty() {
            bail!("invalid expected-status: {raw}");
        }
        if token == "*" {
            return Ok(());
        }
        if let Some((lo_s, hi_s)) = token.split_once('-') {
            let lo: u16 = lo_s
                .trim()
                .parse()
                .with_context(|| format!("invalid expected-status range: {raw}"))?;
            let hi: u16 = hi_s
                .trim()
                .parse()
                .with_context(|| format!("invalid expected-status range: {raw}"))?;
            StatusCode::from_u16(lo)
                .with_context(|| format!("invalid status code {lo} in expected-status"))?;
            StatusCode::from_u16(hi)
                .with_context(|| format!("invalid status code {hi} in expected-status"))?;
            if lo > hi {
                bail!("invalid expected-status range {lo}-{hi}: start > end");
            }
            _ranges.push(lo..=hi);
        } else {
            let code: u16 = token
                .parse()
                .with_context(|| format!("invalid expected-status code: {raw}"))?;
            StatusCode::from_u16(code)
                .with_context(|| format!("invalid status code {code} in expected-status"))?;
            _ranges.push(code..=code);
        }
    }
    Ok(())
}

#[derive(Clone, Copy, Debug, Default)]
pub struct FlowKey<'a> {
    pub source_ip: Option<IpAddr>,
    pub host: &'a str,
    pub port: u16,
    pub in_user: Option<&'a str>,
}

pub struct GroupSnapshot<'a> {
    pub name: &'a str,
    pub kind: GroupKind,
    pub all: &'a [String],
    pub now: String,
    pub fixed: Option<String>,
    pub hidden: bool,
    pub icon: Option<&'a str>,
    pub switch_behavior: SwitchBehavior,
    pub test_url: Option<&'a str>,
    pub expected_status: Option<&'a str>,
}

#[derive(Clone, Debug)]
pub struct AutoGroupConfig {
    pub name: String,
    pub kind: GroupKind,
    pub topo_rank: usize,
    pub members: Vec<String>,
    pub url: String,
    pub interval: Duration,
    pub timeout_ms: u64,
    pub lazy: bool,
    pub expected_status: Option<String>,
}

struct GroupMeta {
    kind: GroupKind,
    proxies: Vec<String>,
    hidden: bool,
    icon: Option<String>,
    switch_behavior: SwitchBehavior,
    url: String,
    interval_secs: u64,
    timeout_ms: u64,
    lazy: bool,
    expected_status: Option<String>,
    max_failed_times: u32,
    tolerance: u16,
    strategy: LoadBalanceStrategy,
    hash_key: Option<HashKey>,
    topo_rank: usize,
}

#[derive(Clone, Copy, Debug)]
struct NodeHealth {
    tested: bool,
    alive: bool,
    delay: u16,
    disabled: bool,
}

impl Default for NodeHealth {
    fn default() -> Self {
        Self {
            tested: false,
            alive: true,
            delay: 0,
            disabled: false,
        }
    }
}

struct GroupsState {
    selected: BTreeMap<String, String>,
    fixed: BTreeMap<String, String>,
    node_health: HashMap<String, NodeHealth>,
    lb_alive: HashMap<String, Vec<bool>>,
}

struct StickyEntry {
    member: String,
    expires_at: Instant,
}

#[derive(Default)]
struct StickyCache {
    map: HashMap<String, StickyEntry>,
}

impl StickyCache {
    fn get_valid(&mut self, key: &str, now: Instant) -> Option<String> {
        let entry = self.map.get(key)?;
        if entry.expires_at > now {
            return Some(entry.member.clone());
        }
        self.map.remove(key);
        None
    }

    fn insert(&mut self, key: String, member: String, now: Instant) {
        if self.map.len() >= STICKY_MAX_ENTRIES && !self.map.contains_key(&key) {
            self.map.retain(|_, v| v.expires_at > now);
            if self.map.len() >= STICKY_MAX_ENTRIES
                && let Some(oldest_key) = self
                    .map
                    .iter()
                    .min_by_key(|(_, v)| v.expires_at)
                    .map(|(k, _)| k.clone())
            {
                self.map.remove(&oldest_key);
            }
        }
        self.map.insert(
            key,
            StickyEntry {
                member,
                expires_at: now + STICKY_TTL,
            },
        );
    }

    fn clear(&mut self) {
        self.map.clear();
    }
}

struct LazyState {
    last_touch_ms: AtomicU64,
    last_probe_ms: AtomicU64,
    probe_pending: AtomicBool,
}

impl Default for LazyState {
    fn default() -> Self {
        Self {
            last_touch_ms: AtomicU64::new(0),
            last_probe_ms: AtomicU64::new(0),
            probe_pending: AtomicBool::new(false),
        }
    }
}

pub type WakeHook = Arc<dyn Fn() + Send + Sync>;

pub struct Groups {
    nodes: HashSet<String>,
    groups: BTreeMap<String, GroupMeta>,
    topo_order: Vec<String>,
    node_fail_thresholds: HashMap<String, u32>,
    node_auto_groups: HashMap<String, Vec<String>>,
    failed_times: HashMap<String, AtomicU32>,
    rr_cursors: HashMap<String, AtomicUsize>,
    sticky_caches: HashMap<String, Mutex<StickyCache>>,
    lazy_state: HashMap<String, LazyState>,
    wake_hook: RwLock<Option<WakeHook>>,
    state: RwLock<GroupsState>,
}

pub fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

fn hash_str(s: &str) -> u64 {
    // FNV-1a 64-bit: deterministic across processes and platforms.
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for b in s.as_bytes() {
        h ^= u64::from(*b);
        h = h.wrapping_mul(0x0100_0000_01b3);
    }
    h
}

fn splitmix64(mut x: u64) -> u64 {
    x = x.wrapping_add(0x9e37_79b9_7f4a_7c15);
    x = (x ^ (x >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    x = (x ^ (x >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    x ^ (x >> 31)
}

/// Lamping & Veach Jump Consistent Hash. Returns an index in `0..num_buckets`.
fn jump_consistent_hash(mut key: u64, num_buckets: usize) -> usize {
    if num_buckets <= 1 {
        return 0;
    }
    let mut b: i64 = -1;
    let mut j: i64 = 0;
    let n = num_buckets as i64;
    while j < n {
        b = j;
        key = key.wrapping_mul(2_862_933_555_777_941_757).wrapping_add(1);
        let denom = ((key >> 33).wrapping_add(1)) as f64;
        j = ((b + 1) as f64 * ((1u64 << 31) as f64 / denom)) as i64;
    }
    (b.max(0) as usize).min(num_buckets - 1)
}

fn is_common_cc_sld(sld: &str, tld: &str) -> bool {
    matches!(
        (sld, tld),
        ("co", "uk")
            | ("org", "uk")
            | ("ac", "uk")
            | ("gov", "uk")
            | ("com", "cn")
            | ("net", "cn")
            | ("org", "cn")
            | ("gov", "cn")
            | ("edu", "cn")
            | ("ac", "cn")
            | ("com", "hk")
            | ("org", "hk")
            | ("net", "hk")
            | ("com", "tw")
            | ("org", "tw")
            | ("net", "tw")
            | ("idv", "tw")
            | ("co", "jp")
            | ("ne", "jp")
            | ("or", "jp")
            | ("ac", "jp")
            | ("go", "jp")
            | ("co", "kr")
            | ("or", "kr")
            | ("ne", "kr")
            | ("com", "sg")
            | ("org", "sg")
            | ("net", "sg")
            | ("com", "au")
            | ("net", "au")
            | ("org", "au")
            | ("co", "nz")
            | ("org", "nz")
            | ("com", "br")
            | ("com", "ru")
            | ("co", "in")
            | ("com", "my")
            | ("com", "ph")
            | ("com", "id")
            | ("co", "th")
            | ("com", "vn")
            | ("com", "tr")
            | ("co", "za")
            | ("com", "mx")
            | ("com", "ar")
    )
}

pub fn registrable_domain(host: &str) -> String {
    let trimmed = host.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    let unbracketed = trimmed
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(trimmed);
    if let Ok(ip) = unbracketed.parse::<IpAddr>() {
        return ip.to_canonical().to_string();
    }
    let normalized = unbracketed.trim_end_matches('.').to_ascii_lowercase();
    let labels: Vec<&str> = normalized.split('.').collect();
    if labels.len() >= 3 && is_common_cc_sld(labels[labels.len() - 2], labels[labels.len() - 1]) {
        return labels[labels.len() - 3..].join(".");
    }
    if labels.len() >= 2 {
        return labels[labels.len() - 2..].join(".");
    }
    normalized
}

fn collect_leaf_thresholds(
    group_name: &str,
    threshold: u32,
    groups: &BTreeMap<String, GroupMeta>,
    nodes: &HashSet<String>,
    visited: &mut HashSet<String>,
    out: &mut HashMap<String, u32>,
) {
    if !visited.insert(group_name.to_owned()) {
        return;
    }
    let Some(meta) = groups.get(group_name) else {
        return;
    };
    for member in &meta.proxies {
        if nodes.contains(member) {
            out.entry(member.clone())
                .and_modify(|cur| *cur = (*cur).min(threshold))
                .or_insert(threshold);
        } else {
            collect_leaf_thresholds(member, threshold, groups, nodes, visited, out);
        }
    }
}

impl Groups {
    pub fn new(nodes: impl IntoIterator<Item = String>, groups: Vec<Group>) -> Result<Self> {
        let mut seen = HashSet::new();
        for node in nodes {
            ensure!(
                !node.trim().is_empty() && seen.insert(node),
                "duplicate or invalid outbound"
            );
        }
        let mut all = seen;
        all.insert("DIRECT".to_owned());
        all.insert("REJECT".to_owned());

        let mut meta_map = BTreeMap::new();
        let mut selected = BTreeMap::new();
        for group in groups {
            let name = group.name;
            let Some(kind) = GroupKind::parse(&group.kind) else {
                bail!("duplicate or invalid group {name}");
            };
            ensure!(
                !name.trim().is_empty() && !all.contains(&name) && !meta_map.contains_key(&name),
                "duplicate or invalid group {name}"
            );
            let first = group.proxies.first().context("empty group")?.clone();
            if let Some(icon) = &group.icon {
                ensure!(
                    !icon.trim().is_empty(),
                    "group {name}: icon cannot be empty"
                );
            }
            if let Some(timeout) = group.timeout {
                ensure!(
                    (1..=MAX_TIMEOUT_MS).contains(&timeout),
                    "group {name}: timeout must be in 1..={MAX_TIMEOUT_MS}"
                );
            }
            if let Some(mft) = group.max_failed_times {
                ensure!(
                    (1..=MAX_FAILED_LIMIT).contains(&mft),
                    "group {name}: max-failed-times must be in 1..={MAX_FAILED_LIMIT}"
                );
            }
            if let Some(url) = &group.url {
                validate_probe_url(url).with_context(|| format!("group {name}"))?;
            }
            if group.expected_status.is_some() {
                validate_expected_status(group.expected_status.as_deref())
                    .with_context(|| format!("group {name}"))?;
            }

            match kind {
                GroupKind::Select => {
                    ensure!(
                        group.url.is_none()
                            && group.interval.is_none()
                            && group.timeout.is_none()
                            && group.lazy.is_none()
                            && group.expected_status.is_none()
                            && group.max_failed_times.is_none()
                            && group.tolerance.is_none()
                            && group.strategy.is_none()
                            && group.hash_key.is_none(),
                        "group {name}: select groups do not support auto-selection or load-balance options"
                    );
                }
                GroupKind::UrlTest => {
                    ensure!(
                        group.strategy.is_none() && group.hash_key.is_none(),
                        "group {name}: url-test groups do not support strategy or hash-key"
                    );
                }
                GroupKind::Fallback => {
                    ensure!(
                        group.tolerance.is_none()
                            && group.strategy.is_none()
                            && group.hash_key.is_none(),
                        "group {name}: fallback groups do not support tolerance, strategy, or hash-key"
                    );
                }
                GroupKind::LoadBalance => {
                    ensure!(
                        group.tolerance.is_none(),
                        "group {name}: load-balance groups do not support tolerance"
                    );
                    let strategy = group.strategy.unwrap_or_default();
                    ensure!(
                        !(group.hash_key.is_some() && strategy == LoadBalanceStrategy::RoundRobin),
                        "group {name}: hash-key requires strategy consistent-hashing or sticky-sessions"
                    );
                }
            }

            if kind != GroupKind::LoadBalance {
                selected.insert(name.clone(), first);
            }

            let url = group.url.unwrap_or_else(|| DEFAULT_TEST_URL.to_owned());
            let interval_secs = group.interval.unwrap_or_default().as_secs();
            let timeout_ms = group.timeout.unwrap_or(DEFAULT_TIMEOUT_MS);
            let lazy = group.lazy.unwrap_or(false);
            let max_failed_times = group.max_failed_times.unwrap_or(DEFAULT_MAX_FAILED_TIMES);
            let tolerance = group.tolerance.unwrap_or(0);
            let strategy = group.strategy.unwrap_or_default();
            let hidden = group.hidden.unwrap_or(false);

            meta_map.insert(
                name,
                GroupMeta {
                    kind,
                    proxies: group.proxies,
                    hidden,
                    icon: group.icon,
                    switch_behavior: group.switch_behavior,
                    url,
                    interval_secs,
                    timeout_ms,
                    lazy,
                    expected_status: group.expected_status,
                    max_failed_times,
                    tolerance,
                    strategy,
                    hash_key: group.hash_key,
                    topo_rank: 0,
                },
            );
        }

        // Verify DAG and compute topological order (children strictly before parents).
        let mut ready = all.clone();
        let mut topo_order = Vec::with_capacity(meta_map.len());
        while ready.len() < all.len() + meta_map.len() {
            let before = ready.len();
            let mut newly_ready = Vec::new();
            for (name, meta) in &meta_map {
                if !ready.contains(name) && meta.proxies.iter().all(|m| ready.contains(m)) {
                    newly_ready.push(name.clone());
                }
            }
            for name in newly_ready {
                let rank = topo_order.len();
                if let Some(meta) = meta_map.get_mut(&name) {
                    meta.topo_rank = rank;
                }
                ready.insert(name.clone());
                topo_order.push(name);
            }
            ensure!(
                ready.len() > before,
                "group cycle or missing outbound in {:?}",
                meta_map
                    .keys()
                    .filter(|n| !ready.contains(*n))
                    .collect::<Vec<_>>()
            );
        }

        // Precompute per-node failure thresholds and enclosing auto groups.
        let mut node_fail_thresholds = HashMap::new();
        let mut node_auto_groups: HashMap<String, Vec<String>> = HashMap::new();
        for (name, meta) in &meta_map {
            if meta.kind.is_auto() {
                let mut group_leaves = HashMap::new();
                let mut visited = HashSet::new();
                collect_leaf_thresholds(
                    name,
                    meta.max_failed_times,
                    &meta_map,
                    &all,
                    &mut visited,
                    &mut group_leaves,
                );
                for (leaf, threshold) in group_leaves {
                    node_fail_thresholds
                        .entry(leaf.clone())
                        .and_modify(|cur: &mut u32| *cur = (*cur).min(threshold))
                        .or_insert(threshold);
                    node_auto_groups.entry(leaf).or_default().push(name.clone());
                }
            }
        }

        let mut failed_times = HashMap::with_capacity(all.len());
        let mut node_health = HashMap::with_capacity(all.len());
        for node in &all {
            failed_times.insert(node.clone(), AtomicU32::new(0));
            node_health.insert(node.clone(), NodeHealth::default());
        }

        let mut rr_cursors = HashMap::new();
        let mut sticky_caches = HashMap::new();
        let mut lazy_state = HashMap::new();
        let mut lb_alive = HashMap::new();
        for (name, meta) in &meta_map {
            if meta.kind.is_auto() {
                lazy_state.insert(name.clone(), LazyState::default());
            }
            if meta.kind == GroupKind::LoadBalance {
                lb_alive.insert(name.clone(), vec![true; meta.proxies.len()]);
                match meta.strategy {
                    LoadBalanceStrategy::RoundRobin => {
                        rr_cursors.insert(name.clone(), AtomicUsize::new(0));
                    }
                    LoadBalanceStrategy::StickySessions => {
                        sticky_caches.insert(name.clone(), Mutex::new(StickyCache::default()));
                    }
                    LoadBalanceStrategy::ConsistentHashing => {}
                }
            }
        }

        Ok(Self {
            nodes: all,
            groups: meta_map,
            topo_order,
            node_fail_thresholds,
            node_auto_groups,
            failed_times,
            rr_cursors,
            sticky_caches,
            lazy_state,
            wake_hook: RwLock::new(None),
            state: RwLock::new(GroupsState {
                selected,
                fixed: BTreeMap::new(),
                node_health,
                lb_alive,
            }),
        })
    }

    pub fn set_wake_hook(&self, hook: WakeHook) {
        *self.wake_hook.write() = Some(hook);
    }

    pub fn has_group(&self, name: &str) -> bool {
        self.groups.contains_key(name)
    }

    pub fn group_kind(&self, name: &str) -> Option<GroupKind> {
        self.groups.get(name).map(|m| m.kind)
    }

    pub fn is_load_balance(&self, group: &str) -> bool {
        self.groups
            .get(group)
            .is_some_and(|m| m.kind == GroupKind::LoadBalance)
    }

    pub fn is_member_alive(&self, group: &str, member: &str) -> bool {
        let Some(meta) = self.groups.get(group) else {
            return false;
        };
        if !meta.proxies.iter().any(|m| m == member) {
            return false;
        }
        let st = self.state.read();
        self.member_health_locked(member, &st).0
    }

    pub fn effective_delay(&self, member: &str) -> Option<u16> {
        let st = self.state.read();
        self.member_health_locked(member, &st).1
    }

    pub fn node_alive(&self, node: &str) -> Option<bool> {
        let st = self.state.read();
        st.node_health.get(node).map(|h| h.alive)
    }

    pub fn leaf_members(&self, group: &str) -> Vec<String> {
        let mut out = Vec::new();
        let mut seen_nodes = HashSet::new();
        let mut visited_groups = HashSet::new();
        let mut stack = vec![group.to_owned()];
        while let Some(name) = stack.pop() {
            if !visited_groups.insert(name.clone()) {
                continue;
            }
            let Some(meta) = self.groups.get(&name) else {
                continue;
            };
            for member in &meta.proxies {
                if self.groups.contains_key(member) {
                    stack.push(member.clone());
                } else if seen_nodes.insert(member.clone()) {
                    out.push(member.clone());
                }
            }
        }
        out
    }

    pub fn has_auto_groups(&self) -> bool {
        !self.lazy_state.is_empty()
    }

    pub fn auto_group_configs(&self) -> Vec<AutoGroupConfig> {
        self.topo_order
            .iter()
            .filter_map(|name| {
                let meta = self.groups.get(name)?;
                if !meta.kind.is_auto() {
                    return None;
                }
                Some(AutoGroupConfig {
                    name: name.clone(),
                    kind: meta.kind,
                    topo_rank: meta.topo_rank,
                    members: meta.proxies.clone(),
                    url: meta.url.clone(),
                    interval: Duration::from_secs(meta.interval_secs),
                    timeout_ms: meta.timeout_ms,
                    lazy: meta.lazy,
                    expected_status: meta.expected_status.clone(),
                })
            })
            .collect()
    }

    pub fn auto_test_params(&self, group: &str) -> Option<(String, u64, Option<String>)> {
        let meta = self.groups.get(group)?;
        if !meta.kind.is_auto() {
            return None;
        }
        Some((
            meta.url.clone(),
            meta.timeout_ms,
            meta.expected_status.clone(),
        ))
    }

    pub fn take_pending_probes(&self) -> HashSet<String> {
        let mut out = HashSet::new();
        for (name, lazy) in &self.lazy_state {
            if lazy.probe_pending.swap(false, Ordering::AcqRel) {
                out.insert(name.clone());
            }
        }
        out
    }

    pub fn mark_probed(&self, group: &str, now_ms: u64) {
        if let Some(lazy) = self.lazy_state.get(group) {
            lazy.last_probe_ms.store(now_ms, Ordering::Release);
            lazy.probe_pending.store(false, Ordering::Release);
        }
    }

    pub fn is_lazy_active(&self, group: &str, now_ms: u64) -> bool {
        let Some(meta) = self.groups.get(group) else {
            return false;
        };
        if !meta.lazy {
            return true;
        }
        let Some(lazy) = self.lazy_state.get(group) else {
            return false;
        };
        let last_touch = lazy.last_touch_ms.load(Ordering::Acquire);
        if last_touch == 0 {
            return false;
        }
        let window_ms = meta.interval_secs.saturating_mul(2).saturating_mul(1000);
        now_ms.saturating_sub(last_touch) <= window_ms
    }

    pub fn set_disabled_nodes(&self, disabled: &HashSet<String>) {
        let mut st = self.state.write();
        for (node, health) in &mut st.node_health {
            let is_disabled = disabled.contains(node);
            health.disabled = is_disabled;
            if is_disabled {
                health.alive = false;
            }
        }
        let _ = self.reevaluate_all_locked(&mut st);
    }

    pub fn inherit_runtime_state(&self, previous: &Self, disabled: &HashSet<String>) {
        let prev_st = previous.state.read();
        let mut st = self.state.write();
        for (node, health) in &mut st.node_health {
            let is_disabled = disabled.contains(node);
            if let Some(prev_h) = prev_st.node_health.get(node) {
                if is_disabled {
                    *health = NodeHealth {
                        tested: prev_h.tested,
                        alive: false,
                        delay: 0,
                        disabled: true,
                    };
                } else if prev_h.disabled {
                    *health = NodeHealth::default();
                } else {
                    *health = *prev_h;
                }
            } else if is_disabled {
                health.disabled = true;
                health.alive = false;
            }
        }
        for (name, meta) in &self.groups {
            if !meta.kind.supports_fix() {
                continue;
            }
            let same_kind = previous
                .groups
                .get(name)
                .is_some_and(|prev_m| prev_m.kind == meta.kind);
            if !same_kind {
                continue;
            }
            if let Some(prev_fixed) = prev_st.fixed.get(name)
                && meta.proxies.iter().any(|m| m == prev_fixed)
            {
                st.fixed.insert(name.clone(), prev_fixed.clone());
            }
            if let Some(prev_sel) = prev_st.selected.get(name)
                && meta.proxies.iter().any(|m| m == prev_sel)
            {
                st.selected.insert(name.clone(), prev_sel.clone());
            }
        }
        let _ = self.reevaluate_all_locked(&mut st);
    }

    pub fn on_network_changed(&self) {
        for cache in self.sticky_caches.values() {
            cache.lock().clear();
        }
        for counter in self.failed_times.values() {
            counter.store(0, Ordering::Release);
        }
        let mut wake = false;
        for (name, meta) in &self.groups {
            if let Some(lazy) = self.lazy_state.get(name)
                && (!meta.lazy || lazy.last_touch_ms.load(Ordering::Acquire) > 0)
            {
                lazy.probe_pending.store(true, Ordering::Release);
                wake = true;
            }
        }
        if wake && let Some(hook) = self.wake_hook.read().clone() {
            hook();
        }
    }

    fn member_health_locked(&self, member: &str, st: &GroupsState) -> (bool, Option<u16>) {
        if let Some(meta) = self.groups.get(member) {
            match meta.kind {
                GroupKind::Select | GroupKind::UrlTest | GroupKind::Fallback => {
                    match st.selected.get(member) {
                        Some(child) => self.member_health_locked(child, st),
                        None => (false, None),
                    }
                }
                GroupKind::LoadBalance => {
                    let mut any_alive = false;
                    let mut min_delay: Option<u16> = None;
                    for child in &meta.proxies {
                        let (alive, delay) = self.member_health_locked(child, st);
                        if alive {
                            any_alive = true;
                            if let Some(d) = delay {
                                min_delay = Some(min_delay.map_or(d, |cur| cur.min(d)));
                            }
                        }
                    }
                    (any_alive, min_delay)
                }
            }
        } else {
            let h = st.node_health.get(member).copied().unwrap_or_default();
            let delay = (h.tested && h.alive && h.delay > 0).then_some(h.delay);
            (h.alive, delay)
        }
    }

    fn reevaluate_all_locked(&self, st: &mut GroupsState) -> Vec<String> {
        let mut changed = Vec::new();
        for name in &self.topo_order {
            let meta = &self.groups[name];
            match meta.kind {
                GroupKind::Select => {}
                GroupKind::UrlTest => {
                    let prev = st.selected.get(name).cloned().unwrap_or_default();
                    let next = if let Some(fixed) = st.fixed.get(name) {
                        fixed.clone()
                    } else {
                        let mut best: Option<(&str, u16)> = None;
                        let mut cur_delay: Option<u16> = None;
                        let mut cur_alive = false;
                        let mut first_alive: Option<&str> = None;
                        for member in &meta.proxies {
                            let (alive, delay) = self.member_health_locked(member, st);
                            if alive && first_alive.is_none() {
                                first_alive = Some(member.as_str());
                            }
                            if member == &prev {
                                cur_alive = alive;
                                cur_delay = delay;
                            }
                            if alive && let Some(d) = delay {
                                match best {
                                    None => best = Some((member.as_str(), d)),
                                    Some((_, best_d)) if d < best_d => {
                                        best = Some((member.as_str(), d));
                                    }
                                    _ => {}
                                }
                            }
                        }
                        match best {
                            Some((best_member, best_d)) => {
                                if cur_alive
                                    && let Some(cd) = cur_delay
                                    && cd <= best_d.saturating_add(meta.tolerance)
                                {
                                    prev.clone()
                                } else {
                                    best_member.to_owned()
                                }
                            }
                            None => {
                                if cur_alive {
                                    prev.clone()
                                } else if let Some(alive_member) = first_alive {
                                    alive_member.to_owned()
                                } else {
                                    prev.clone()
                                }
                            }
                        }
                    };
                    if next != prev {
                        st.selected.insert(name.clone(), next);
                        changed.push(name.clone());
                    }
                }
                GroupKind::Fallback => {
                    let prev = st.selected.get(name).cloned().unwrap_or_default();
                    let next = if let Some(fixed) = st.fixed.get(name) {
                        fixed.clone()
                    } else {
                        meta.proxies
                            .iter()
                            .find(|m| self.member_health_locked(m, st).0)
                            .unwrap_or(&meta.proxies[0])
                            .clone()
                    };
                    if next != prev {
                        st.selected.insert(name.clone(), next);
                        changed.push(name.clone());
                    }
                }
                GroupKind::LoadBalance => {
                    let next_alive: Vec<bool> = meta
                        .proxies
                        .iter()
                        .map(|m| self.member_health_locked(m, st).0)
                        .collect();
                    let mut dropped = false;
                    if let Some(prev_alive) = st.lb_alive.get(name) {
                        for (&was_alive, &now_alive) in prev_alive.iter().zip(next_alive.iter()) {
                            if was_alive && !now_alive {
                                dropped = true;
                                break;
                            }
                        }
                    }
                    st.lb_alive.insert(name.clone(), next_alive);
                    if dropped {
                        changed.push(name.clone());
                    }
                }
            }
        }
        changed
    }

    fn touch_lazy(&self, group: &str) -> bool {
        let Some(meta) = self.groups.get(group) else {
            return false;
        };
        if !meta.kind.is_auto() {
            return false;
        }
        let Some(lazy) = self.lazy_state.get(group) else {
            return false;
        };
        let now_ms = now_unix_ms();
        lazy.last_touch_ms.store(now_ms, Ordering::Relaxed);
        if !meta.lazy {
            return false;
        }
        let last_probe = lazy.last_probe_ms.load(Ordering::Acquire);
        let interval_ms = meta.interval_secs.saturating_mul(1000);
        if (last_probe == 0 || now_ms.saturating_sub(last_probe) >= interval_ms)
            && lazy
                .probe_pending
                .compare_exchange(false, true, Ordering::AcqRel, Ordering::Relaxed)
                .is_ok()
        {
            return true;
        }
        false
    }

    fn pick_lb_member_locked(
        &self,
        name: &str,
        meta: &GroupMeta,
        st: &GroupsState,
        flow: FlowKey<'_>,
        mutate: bool,
    ) -> String {
        let alive_flags: Vec<bool> = meta
            .proxies
            .iter()
            .map(|m| self.member_health_locked(m, st).0)
            .collect();
        let alive_indices: Vec<usize> = alive_flags
            .iter()
            .enumerate()
            .filter_map(|(i, &alive)| alive.then_some(i))
            .collect();
        if alive_indices.len() == 1 {
            return meta.proxies[alive_indices[0]].clone();
        }
        let any_alive = !alive_indices.is_empty();
        let candidates: Vec<usize> = if any_alive {
            alive_indices
        } else {
            (0..meta.proxies.len()).collect()
        };

        if !mutate && meta.strategy == LoadBalanceStrategy::RoundRobin {
            return meta.proxies[candidates[0]].clone();
        }

        match meta.strategy {
            LoadBalanceStrategy::RoundRobin => {
                let idx = if let Some(cursor) = self.rr_cursors.get(name) {
                    cursor.fetch_add(1, Ordering::Relaxed) % candidates.len()
                } else {
                    0
                };
                meta.proxies[candidates[idx]].clone()
            }
            LoadBalanceStrategy::ConsistentHashing => {
                let key_str = if meta.hash_key == Some(HashKey::InUser)
                    && let Some(user) = flow.in_user.filter(|u| !u.is_empty())
                {
                    user.to_owned()
                } else {
                    let dom = registrable_domain(flow.host);
                    if dom.is_empty() {
                        "default".to_owned()
                    } else {
                        dom
                    }
                };
                let h = hash_str(&key_str);
                for attempt in 0u64..8 {
                    let seed = if attempt == 0 {
                        h
                    } else {
                        splitmix64(h.wrapping_add(attempt))
                    };
                    let idx = jump_consistent_hash(seed, meta.proxies.len());
                    if !any_alive || alive_flags[idx] {
                        return meta.proxies[idx].clone();
                    }
                }
                let fallback_idx = jump_consistent_hash(h, candidates.len());
                meta.proxies[candidates[fallback_idx]].clone()
            }
            LoadBalanceStrategy::StickySessions => {
                let key_str = if meta.hash_key == Some(HashKey::InUser)
                    && let Some(user) = flow.in_user.filter(|u| !u.is_empty())
                {
                    format!("u:{user}")
                } else {
                    let src = flow
                        .source_ip
                        .map(|ip| ip.to_canonical().to_string())
                        .unwrap_or_default();
                    format!("{src}|{}", registrable_domain(flow.host))
                };
                let now = Instant::now();
                if let Some(cache_lock) = self.sticky_caches.get(name) {
                    let mut cache = cache_lock.lock();
                    if let Some(cached) = cache.get_valid(&key_str, now)
                        && let Some(pos) = meta.proxies.iter().position(|m| m == &cached)
                        && (!any_alive || alive_flags[pos])
                    {
                        return cached;
                    }
                    let h = hash_str(&key_str);
                    let chosen_idx = jump_consistent_hash(h, candidates.len());
                    let chosen = meta.proxies[candidates[chosen_idx]].clone();
                    if mutate {
                        cache.insert(key_str, chosen.clone(), now);
                    }
                    chosen
                } else {
                    let h = hash_str(&key_str);
                    let chosen_idx = jump_consistent_hash(h, candidates.len());
                    meta.proxies[candidates[chosen_idx]].clone()
                }
            }
        }
    }

    fn chains_inner(
        &self,
        target: &str,
        flow: FlowKey<'_>,
        mutate: bool,
        touch_lazy: bool,
    ) -> Result<(Vec<String>, bool)> {
        let st = self.state.read();
        let mut node = target;
        let mut path = vec![target.to_owned()];
        let mut next_owned: String;
        let mut wake = false;
        while let Some(meta) = self.groups.get(node) {
            if touch_lazy {
                wake |= self.touch_lazy(node);
            }
            next_owned = match meta.kind {
                GroupKind::LoadBalance => self.pick_lb_member_locked(node, meta, &st, flow, mutate),
                GroupKind::Select | GroupKind::UrlTest | GroupKind::Fallback => st
                    .selected
                    .get(node)
                    .cloned()
                    .context("missing selected group member")?,
            };
            path.push(next_owned.clone());
            // Safety: `next_owned` is stored in `path` which outlives the loop? No, it's reassigned,
            // so clone via matching index in `meta.proxies` (immutable for lifetime of `&self`).
            node = meta
                .proxies
                .iter()
                .find(|m| m.as_str() == next_owned.as_str())
                .map(String::as_str)
                .context("invalid selected group member")?;
        }
        ensure!(self.nodes.contains(node), "unknown target {node}");
        path.reverse();
        Ok((path, wake))
    }

    pub fn resolve(&self, target: &str) -> Result<String> {
        let (path, _) = self.chains_inner(target, FlowKey::default(), false, false)?;
        Ok(path.into_iter().next().unwrap())
    }

    /// Clash lists the final node first. Take one read lock for the entire decision.
    pub fn chains(&self, target: &str) -> Result<Vec<String>> {
        let (path, _) = self.chains_inner(target, FlowKey::default(), false, false)?;
        Ok(path)
    }

    /// Whether the member depends on earlier connections, so that [`Self::peek_chains`] cannot
    /// stand in for opening one.
    pub fn takes_turns(&self, name: &str) -> bool {
        self.groups.get(name).is_some_and(|meta| {
            meta.kind == GroupKind::LoadBalance
                && meta.strategy != LoadBalanceStrategy::ConsistentHashing
        })
    }

    /// Like [`Self::chains_for_flow`], but changes nothing.
    pub fn peek_chains(&self, target: &str, flow: FlowKey<'_>) -> Result<Vec<String>> {
        let (path, _) = self.chains_inner(target, flow, false, false)?;
        Ok(path)
    }

    /// Resolve a group chain for an actual connection flow. Advances `round-robin`, updates
    /// `sticky-sessions`, and triggers `enable-lazy` health checks when due.
    pub fn chains_for_flow(&self, target: &str, flow: FlowKey<'_>) -> Result<Vec<String>> {
        let (path, wake) = self.chains_inner(target, flow, true, true)?;
        if wake && let Some(hook) = self.wake_hook.read().clone() {
            hook();
        }
        Ok(path)
    }

    /// Resolve a group for DNS routing by domain without advancing `round-robin` or mutating
    /// `sticky-sessions`.
    pub fn resolve_for_domain(&self, target: &str, domain: &str) -> Result<String> {
        let flow = FlowKey {
            host: domain,
            ..Default::default()
        };
        let (path, wake) = self.chains_inner(target, flow, false, true)?;
        if wake && let Some(hook) = self.wake_hook.read().clone() {
            hook();
        }
        Ok(path.into_iter().next().unwrap())
    }

    /// Restore persisted group selections that still exist and are valid members of `select` groups.
    pub fn restore(&mut self, saved: impl IntoIterator<Item = (String, String)>) {
        let st = self.state.get_mut();
        for (name, member) in saved {
            if self.groups.get(&name).is_some_and(|meta| {
                meta.kind == GroupKind::Select && meta.proxies.iter().any(|v| v == &member)
            }) {
                st.selected.insert(name, member);
            }
        }
    }

    pub fn has_member(&self, name: &str, member: &str) -> bool {
        self.groups
            .get(name)
            .is_some_and(|meta| meta.proxies.iter().any(|v| v == member))
    }

    pub fn select(&self, name: &str, member: &str) -> Result<()> {
        ensure!(self.has_member(name, member), "not a group member");
        let meta = &self.groups[name];
        ensure!(
            meta.kind == GroupKind::Select,
            "use fix_selection for automatic groups"
        );
        let mut st = self.state.write();
        st.selected.insert(name.into(), member.into());
        let _ = self.reevaluate_all_locked(&mut st);
        Ok(())
    }

    pub fn fix_selection(&self, group: &str, member: &str) -> Result<Vec<String>> {
        ensure!(self.has_member(group, member), "not a group member");
        let meta = &self.groups[group];
        ensure!(
            meta.kind.supports_fix(),
            "group {group} does not support fixed selection"
        );
        let mut st = self.state.write();
        st.fixed.insert(group.into(), member.into());
        Ok(self.reevaluate_all_locked(&mut st))
    }

    pub fn unfix_selection(&self, group: &str) -> Result<Vec<String>> {
        let meta = self
            .groups
            .get(group)
            .with_context(|| format!("unknown group {group}"))?;
        ensure!(
            meta.kind.supports_fix(),
            "group {group} does not support fixed selection"
        );
        let mut st = self.state.write();
        st.fixed.remove(group);
        Ok(self.reevaluate_all_locked(&mut st))
    }

    /// Clear `fixed` without re-evaluating `selected` immediately so `GET /group/{name}/delay`
    /// transitions once after fresh probe results land.
    pub fn clear_fixed(&self, group: &str) -> Result<()> {
        let meta = self
            .groups
            .get(group)
            .with_context(|| format!("unknown group {group}"))?;
        ensure!(
            meta.kind.supports_fix(),
            "group {group} does not support fixed selection"
        );
        self.state.write().fixed.remove(group);
        Ok(())
    }

    pub fn apply_group_probe_results(
        &self,
        _group: &str,
        results: &HashMap<String, u16>,
    ) -> Vec<String> {
        let mut st = self.state.write();
        for (member, &delay) in results {
            if let Some(health) = st.node_health.get_mut(member) {
                health.tested = true;
                health.delay = delay;
                health.alive = !health.disabled && delay > 0;
                if delay > 0
                    && let Some(counter) = self.failed_times.get(member)
                {
                    counter.store(0, Ordering::Release);
                }
            }
        }
        self.reevaluate_all_locked(&mut st)
    }

    pub fn apply_batch_node_delays(&self, results: &HashMap<String, u16>) -> Vec<String> {
        let mut st = self.state.write();
        for (name, &delay) in results {
            if let Some(health) = st.node_health.get_mut(name) {
                health.tested = true;
                health.delay = delay;
                health.alive = !health.disabled && delay > 0;
                if delay > 0
                    && let Some(counter) = self.failed_times.get(name)
                {
                    counter.store(0, Ordering::Release);
                }
            }
        }
        self.reevaluate_all_locked(&mut st)
    }

    pub fn update_node_delay(&self, name: &str, delay: u16) -> Vec<String> {
        let mut st = self.state.write();
        let Some(health) = st.node_health.get_mut(name) else {
            return Vec::new();
        };
        health.tested = true;
        health.delay = delay;
        health.alive = !health.disabled && delay > 0;
        if delay > 0
            && let Some(counter) = self.failed_times.get(name)
        {
            counter.store(0, Ordering::Release);
        }
        self.reevaluate_all_locked(&mut st)
    }

    pub fn record_dial_success(&self, leaf: &str) {
        if let Some(counter) = self.failed_times.get(leaf)
            && counter.load(Ordering::Acquire) != 0
        {
            counter.store(0, Ordering::Release);
        }
    }

    pub fn record_dial_failure(&self, leaf: &str) -> Vec<String> {
        let Some(&threshold) = self.node_fail_thresholds.get(leaf) else {
            return Vec::new();
        };
        let Some(counter) = self.failed_times.get(leaf) else {
            return Vec::new();
        };
        let count = counter.fetch_add(1, Ordering::AcqRel) + 1;
        if count < threshold {
            return Vec::new();
        }
        let mut st = self.state.write();
        let Some(health) = st.node_health.get_mut(leaf) else {
            return Vec::new();
        };
        if !health.alive {
            return Vec::new();
        }
        health.alive = false;
        health.delay = 0;
        let changed = self.reevaluate_all_locked(&mut st);
        drop(st);
        let mut wake = false;
        if let Some(groups) = self.node_auto_groups.get(leaf) {
            for group in groups {
                if let Some(meta) = self.groups.get(group)
                    && let Some(lazy) = self.lazy_state.get(group)
                    && (!meta.lazy || lazy.last_touch_ms.load(Ordering::Acquire) > 0)
                {
                    lazy.probe_pending.store(true, Ordering::Release);
                    wake = true;
                }
            }
        }
        if wake && let Some(hook) = self.wake_hook.read().clone() {
            hook();
        }
        changed
    }

    pub fn switch_behavior(&self, name: &str) -> Option<SwitchBehavior> {
        self.groups.get(name).map(|m| m.switch_behavior)
    }

    pub fn snapshot(&self) -> Vec<(&str, &[String], String)> {
        let current = self.state.read();
        self.groups
            .iter()
            .map(|(k, meta)| {
                let now = if meta.kind == GroupKind::LoadBalance {
                    String::new()
                } else {
                    current.selected.get(k).cloned().unwrap_or_default()
                };
                (k.as_str(), meta.proxies.as_slice(), now)
            })
            .collect()
    }

    pub fn snapshots(&self) -> Vec<GroupSnapshot<'_>> {
        let current = self.state.read();
        self.groups
            .iter()
            .map(|(k, meta)| {
                let now = if meta.kind == GroupKind::LoadBalance {
                    String::new()
                } else {
                    current.selected.get(k).cloned().unwrap_or_default()
                };
                let fixed = current.fixed.get(k).cloned();
                let (test_url, expected_status) = if meta.kind.is_auto() {
                    (Some(meta.url.as_str()), meta.expected_status.as_deref())
                } else {
                    (None, None)
                };
                GroupSnapshot {
                    name: k.as_str(),
                    kind: meta.kind,
                    all: meta.proxies.as_slice(),
                    now,
                    fixed,
                    hidden: meta.hidden,
                    icon: meta.icon.as_deref(),
                    switch_behavior: meta.switch_behavior,
                    test_url,
                    expected_status,
                }
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reject_unselected_loop_and_reselect() {
        let group =
            |name: &str, second: &str| Group::select(name, vec!["DIRECT".into(), second.into()]);
        assert!(Groups::new([], vec![group("a", "b"), group("b", "a")]).is_err());
        let groups = Groups::new([], vec![group("a", "b"), group("b", "REJECT")]).unwrap();
        groups.select("a", "b").unwrap();
        assert_eq!(groups.resolve("a").unwrap(), "DIRECT");
        groups.select("b", "REJECT").unwrap();
        assert_eq!(groups.resolve("a").unwrap(), "REJECT");
    }

    #[test]
    fn restores_only_valid_members_for_select_groups() {
        let load = |second: &str| {
            let mut groups = Groups::new(
                [],
                vec![
                    Group::select("pool", vec!["DIRECT".into(), second.into()]),
                    Group {
                        name: "auto".into(),
                        kind: "url-test".into(),
                        proxies: vec!["DIRECT".into(), second.into()],
                        ..Group::select("auto", vec![])
                    },
                ],
            )
            .unwrap();
            groups.restore([
                ("pool".to_owned(), "REJECT".to_owned()),
                ("auto".to_owned(), "REJECT".to_owned()),
            ]);
            groups
        };
        let g = load("REJECT");
        assert_eq!(g.chains("pool").unwrap(), ["REJECT", "pool"]);
        assert_eq!(g.resolve("auto").unwrap(), "DIRECT");
        assert_eq!(load("DIRECT").resolve("pool").unwrap(), "DIRECT");
    }

    #[test]
    fn builtin_direct_and_reject_can_be_overridden_without_duplicates() {
        let groups = Groups::new(
            ["DIRECT".into(), "REJECT".into(), "edge".into()],
            vec![Group::select(
                "pick",
                vec!["edge".into(), "DIRECT".into(), "REJECT".into()],
            )],
        )
        .unwrap();
        assert_eq!(groups.resolve("DIRECT").unwrap(), "DIRECT");
        assert_eq!(groups.resolve("REJECT").unwrap(), "REJECT");
        assert_eq!(groups.resolve("pick").unwrap(), "edge");

        assert!(Groups::new(["DIRECT".into(), "DIRECT".into()], Vec::new()).is_err());
        assert!(Groups::new(["REJECT".into(), "REJECT".into()], Vec::new()).is_err());

        for reserved in ["DIRECT", "REJECT"] {
            assert!(Groups::new([], vec![Group::select(reserved, vec!["DIRECT".into()])]).is_err());
        }
    }

    #[test]
    fn switch_behavior_defaults_to_reset() {
        let def: Group = serde_json::from_value(serde_json::json!({
            "name": "g1",
            "type": "select",
            "proxies": ["DIRECT"]
        }))
        .unwrap();
        assert_eq!(def.switch_behavior, SwitchBehavior::ResetConn);
        assert_eq!(def.switch_behavior.as_str(), "reset-conn");

        let keep: Group = serde_json::from_value(serde_json::json!({
            "name": "g2",
            "type": "select",
            "switch-behavior": "keep-conn",
            "proxies": ["DIRECT"]
        }))
        .unwrap();
        assert_eq!(keep.switch_behavior, SwitchBehavior::KeepConn);

        let trans: Group = serde_json::from_value(serde_json::json!({
            "name": "g3",
            "type": "select",
            "switch-behavior": "trans-conn",
            "proxies": ["DIRECT"]
        }))
        .unwrap();
        assert_eq!(trans.switch_behavior, SwitchBehavior::TransConn);

        assert!(
            serde_json::from_value::<Group>(serde_json::json!({
                "name": "bad",
                "type": "select",
                "switch-behavior": "invalid",
                "proxies": ["DIRECT"]
            }))
            .is_err()
        );
    }

    #[test]
    fn validates_type_specific_options() {
        let parse = |val: serde_json::Value| -> Result<Groups> {
            let g: Group = serde_json::from_value(val)?;
            Groups::new(["n1".into(), "n2".into()], vec![g])
        };

        assert!(
            parse(serde_json::json!({
                "name": "s", "type": "select", "proxies": ["n1"], "tolerance": 50
            }))
            .is_err()
        );
        assert!(
            parse(serde_json::json!({
                "name": "u", "type": "url-test", "proxies": ["n1"], "strategy": "round-robin"
            }))
            .is_err()
        );
        assert!(
            parse(serde_json::json!({
                "name": "f", "type": "fallback", "proxies": ["n1"], "tolerance": 100
            }))
            .is_err()
        );
        assert!(
            parse(serde_json::json!({
                "name": "lb", "type": "load-balance", "proxies": ["n1"], "tolerance": 10
            }))
            .is_err()
        );
        assert!(
            parse(serde_json::json!({
                "name": "lb", "type": "load-balance", "proxies": ["n1"], "hash-key": "in-user"
            }))
            .is_err()
        );
        assert!(
            parse(serde_json::json!({
                "name": "lb", "type": "load-balance", "proxies": ["n1"],
                "strategy": "round-robin", "hash-key": "in-user"
            }))
            .is_err()
        );
        assert!(
            parse(serde_json::json!({
                "name": "lb", "type": "load-balance", "proxies": ["n1"],
                "strategy": "consistent-hashing", "hash-key": "in-user",
                "expected-status": 204, "interval": "5m"
            }))
            .is_ok()
        );
        assert!(
            parse(serde_json::json!({
                "name": "u", "type": "url-test", "proxies": ["n1"],
                "url": "ftp://example.com"
            }))
            .is_err()
        );
        assert!(
            parse(serde_json::json!({
                "name": "u", "type": "url-test", "proxies": ["n1"],
                "expected-status": "300-200"
            }))
            .is_err()
        );
    }

    #[test]
    fn url_test_tolerance_and_fixed_selection() {
        let g: Group = serde_json::from_value(serde_json::json!({
            "name": "auto",
            "type": "url-test",
            "proxies": ["n1", "n2", "n3"],
            "tolerance": 50
        }))
        .unwrap();
        let groups = Groups::new(["n1".into(), "n2".into(), "n3".into()], vec![g]).unwrap();
        assert_eq!(groups.resolve("auto").unwrap(), "n1");

        // n2 is faster than n1 by 30ms (<= tolerance 50), so stay on n1.
        let changed = groups.apply_group_probe_results(
            "auto",
            &HashMap::from([("n1".into(), 100), ("n2".into(), 70), ("n3".into(), 200)]),
        );
        assert!(changed.is_empty());
        assert_eq!(groups.resolve("auto").unwrap(), "n1");

        // n2 is faster by 60ms (> tolerance 50), switch to n2.
        let changed = groups.apply_group_probe_results(
            "auto",
            &HashMap::from([("n1".into(), 100), ("n2".into(), 40), ("n3".into(), 200)]),
        );
        assert_eq!(changed, vec!["auto"]);
        assert_eq!(groups.resolve("auto").unwrap(), "n2");

        // Manually fix n3 (even though n2 is faster).
        let changed = groups.fix_selection("auto", "n3").unwrap();
        assert_eq!(changed, vec!["auto"]);
        assert_eq!(groups.resolve("auto").unwrap(), "n3");
        assert_eq!(groups.snapshots()[0].fixed.as_deref(), Some("n3"));

        // Probes must respect fixed selection.
        let changed = groups.apply_group_probe_results(
            "auto",
            &HashMap::from([("n1".into(), 10), ("n2".into(), 20), ("n3".into(), 0)]),
        );
        assert!(changed.is_empty());
        assert_eq!(groups.resolve("auto").unwrap(), "n3");

        // Releasing fixed returns to fastest alive (n1).
        let changed = groups.unfix_selection("auto").unwrap();
        assert_eq!(changed, vec!["auto"]);
        assert_eq!(groups.resolve("auto").unwrap(), "n1");
    }

    #[test]
    fn fallback_order_and_recovery() {
        let g: Group = serde_json::from_value(serde_json::json!({
            "name": "fb",
            "type": "fallback",
            "proxies": ["n1", "n2", "n3"]
        }))
        .unwrap();
        let groups = Groups::new(["n1".into(), "n2".into(), "n3".into()], vec![g]).unwrap();
        assert_eq!(groups.resolve("fb").unwrap(), "n1");

        // n1 fails -> fallback to n2 (even though n3 is faster).
        let changed = groups.apply_group_probe_results(
            "fb",
            &HashMap::from([("n1".into(), 0), ("n2".into(), 300), ("n3".into(), 50)]),
        );
        assert_eq!(changed, vec!["fb"]);
        assert_eq!(groups.resolve("fb").unwrap(), "n2");

        // n1 recovers -> switch back to n1.
        let changed = groups.apply_group_probe_results(
            "fb",
            &HashMap::from([("n1".into(), 500), ("n2".into(), 300), ("n3".into(), 50)]),
        );
        assert_eq!(changed, vec!["fb"]);
        assert_eq!(groups.resolve("fb").unwrap(), "n1");

        // All fail -> stay on first member.
        let _ = groups.apply_group_probe_results(
            "fb",
            &HashMap::from([("n1".into(), 0), ("n2".into(), 0), ("n3".into(), 0)]),
        );
        assert_eq!(groups.resolve("fb").unwrap(), "n1");
    }

    #[test]
    fn load_balance_strategies_and_registrable_domain() {
        assert_eq!(registrable_domain("sub.a.example.com."), "example.com");
        assert_eq!(registrable_domain("api.shop.co.uk"), "shop.co.uk");
        assert_eq!(
            registrable_domain("www.sub.example.com.cn"),
            "example.com.cn"
        );
        assert_eq!(registrable_domain("[::1]"), "::1");
        assert_eq!(registrable_domain("192.0.2.1"), "192.0.2.1");

        let nodes = ["n1", "n2", "n3"].map(String::from);
        let rr: Group = serde_json::from_value(serde_json::json!({
            "name": "rr", "type": "load-balance", "proxies": ["n1", "n2", "n3"]
        }))
        .unwrap();
        let ch: Group = serde_json::from_value(serde_json::json!({
            "name": "ch", "type": "load-balance", "proxies": ["n1", "n2", "n3"],
            "strategy": "consistent-hashing", "hash-key": "in-user"
        }))
        .unwrap();
        let ss: Group = serde_json::from_value(serde_json::json!({
            "name": "ss", "type": "load-balance", "proxies": ["n1", "n2", "n3"],
            "strategy": "sticky-sessions"
        }))
        .unwrap();
        let groups = Groups::new(nodes, vec![rr, ch, ss]).unwrap();

        // Round-robin cycles and resolve() does not advance cursor.
        assert_eq!(groups.resolve("rr").unwrap(), "n1");
        assert_eq!(groups.resolve("rr").unwrap(), "n1");
        let seq: Vec<String> = (0..6)
            .map(|_| groups.chains_for_flow("rr", FlowKey::default()).unwrap()[0].clone())
            .collect();
        assert_eq!(seq, ["n1", "n2", "n3", "n1", "n2", "n3"]);

        // Consistent hashing with hash-key: in-user pins by user across domains.
        let alice_a = groups
            .chains_for_flow(
                "ch",
                FlowKey {
                    host: "a.example.com",
                    in_user: Some("alice"),
                    ..Default::default()
                },
            )
            .unwrap()[0]
            .clone();
        let alice_b = groups
            .chains_for_flow(
                "ch",
                FlowKey {
                    host: "b.other.org",
                    in_user: Some("alice"),
                    ..Default::default()
                },
            )
            .unwrap()[0]
            .clone();
        assert_eq!(alice_a, alice_b);

        // Unauthenticated falls back to registrable domain.
        let dom_a = groups
            .chains_for_flow(
                "ch",
                FlowKey {
                    host: "img.site.example",
                    ..Default::default()
                },
            )
            .unwrap()[0]
            .clone();
        let dom_b = groups
            .chains_for_flow(
                "ch",
                FlowKey {
                    host: "api.site.example",
                    ..Default::default()
                },
            )
            .unwrap()[0]
            .clone();
        assert_eq!(dom_a, dom_b);

        // Sticky sessions pin by (source_ip, registrable_domain).
        let src: IpAddr = "10.0.0.1".parse().unwrap();
        let sticky_1 = groups
            .chains_for_flow(
                "ss",
                FlowKey {
                    source_ip: Some(src),
                    host: "cdn.foo.co.uk",
                    ..Default::default()
                },
            )
            .unwrap()[0]
            .clone();
        let sticky_2 = groups
            .chains_for_flow(
                "ss",
                FlowKey {
                    source_ip: Some(src),
                    host: "api.foo.co.uk",
                    ..Default::default()
                },
            )
            .unwrap()[0]
            .clone();
        assert_eq!(sticky_1, sticky_2);

        // Killing the sticky target evicts to another alive member and emits change.
        let changed = groups.update_node_delay(&sticky_1, 0);
        assert!(changed.contains(&"ss".to_owned()));
        let sticky_3 = groups
            .chains_for_flow(
                "ss",
                FlowKey {
                    source_ip: Some(src),
                    host: "api.foo.co.uk",
                    ..Default::default()
                },
            )
            .unwrap()[0]
            .clone();
        assert_ne!(sticky_3, sticky_1);
    }

    #[test]
    fn dial_failure_threshold_triggers_switch() {
        let g: Group = serde_json::from_value(serde_json::json!({
            "name": "fb",
            "type": "fallback",
            "proxies": ["n1", "n2"],
            "max-failed-times": 3
        }))
        .unwrap();
        let groups = Groups::new(["n1".into(), "n2".into()], vec![g]).unwrap();
        assert!(groups.record_dial_failure("n1").is_empty());
        assert!(groups.record_dial_failure("n1").is_empty());
        // Success resets counter.
        groups.record_dial_success("n1");
        assert!(groups.record_dial_failure("n1").is_empty());
        assert!(groups.record_dial_failure("n1").is_empty());
        assert_eq!(groups.record_dial_failure("n1"), vec!["fb"]);
        assert_eq!(groups.resolve("fb").unwrap(), "n2");
    }

    #[test]
    fn dial_failure_arms_pending_probe_and_propagates_through_nested_groups() {
        let sel = Group::select("sel", vec!["n1".into()]);
        let lb: Group = serde_json::from_value(serde_json::json!({
            "name": "lb",
            "type": "load-balance",
            "proxies": ["n1", "n2"]
        }))
        .unwrap();
        let fb: Group = serde_json::from_value(serde_json::json!({
            "name": "fb",
            "type": "fallback",
            "proxies": ["sel", "lb", "n3"],
            "max-failed-times": 2
        }))
        .unwrap();
        let groups =
            Groups::new(["n1".into(), "n2".into(), "n3".into()], vec![fb, lb, sel]).unwrap();
        let woken = Arc::new(AtomicUsize::new(0));
        let woken_clone = Arc::clone(&woken);
        groups.set_wake_hook(Arc::new(move || {
            woken_clone.fetch_add(1, Ordering::Relaxed);
        }));

        assert!(groups.record_dial_failure("n1").is_empty());
        let changed = groups.record_dial_failure("n1");
        assert!(changed.contains(&"fb".to_owned()));
        assert!(changed.contains(&"lb".to_owned()));
        assert_eq!(groups.node_alive("n1"), Some(false));
        assert_eq!(woken.load(Ordering::Relaxed), 1);
        let pending = groups.take_pending_probes();
        assert!(pending.contains("fb"));
        assert!(pending.contains("lb"));
        // sel is dead (only n1), lb is still alive (n2), so fb falls back to n2.
        assert_eq!(groups.resolve("fb").unwrap(), "n2");
    }

    #[test]
    fn nested_auto_groups_propagate_health_bottom_up() {
        let inner: Group = serde_json::from_value(serde_json::json!({
            "name": "inner",
            "type": "url-test",
            "proxies": ["n1", "n2"]
        }))
        .unwrap();
        let outer: Group = serde_json::from_value(serde_json::json!({
            "name": "outer",
            "type": "fallback",
            "proxies": ["inner", "n3"]
        }))
        .unwrap();
        let groups =
            Groups::new(["n1".into(), "n2".into(), "n3".into()], vec![outer, inner]).unwrap();
        assert_eq!(groups.resolve("outer").unwrap(), "n1");

        // Both n1 and n2 die -> inner is dead -> outer falls back to n3.
        let changed = groups.apply_batch_node_delays(&HashMap::from([
            ("n1".into(), 0),
            ("n2".into(), 0),
            ("n3".into(), 80),
        ]));
        assert!(changed.contains(&"outer".to_owned()));
        assert_eq!(groups.resolve("outer").unwrap(), "n3");

        // n2 recovers -> inner is alive -> outer returns to inner -> n2.
        let changed = groups.update_node_delay("n2", 50);
        assert!(changed.contains(&"inner".to_owned()));
        assert!(changed.contains(&"outer".to_owned()));
        assert_eq!(groups.resolve("outer").unwrap(), "n2");
    }

    #[test]
    fn lazy_wakeup_and_active_window() {
        let g: Group = serde_json::from_value(serde_json::json!({
            "name": "lazy-auto",
            "type": "url-test",
            "proxies": ["n1", "n2"],
            "enable-lazy": true,
            "interval": 60
        }))
        .unwrap();
        let groups = Groups::new(["n1".into(), "n2".into()], vec![g]).unwrap();
        let woken = Arc::new(AtomicUsize::new(0));
        let woken_clone = Arc::clone(&woken);
        groups.set_wake_hook(Arc::new(move || {
            woken_clone.fetch_add(1, Ordering::Relaxed);
        }));
        assert!(!groups.is_lazy_active("lazy-auto", now_unix_ms()));
        let _ = groups
            .chains_for_flow("lazy-auto", FlowKey::default())
            .unwrap();
        assert_eq!(woken.load(Ordering::Relaxed), 1);
        assert!(groups.take_pending_probes().contains("lazy-auto"));
        groups.mark_probed("lazy-auto", now_unix_ms());
        assert!(groups.is_lazy_active("lazy-auto", now_unix_ms()));
        // Immediate second flow does not re-trigger wake while within interval.
        let _ = groups
            .chains_for_flow("lazy-auto", FlowKey::default())
            .unwrap();
        assert_eq!(woken.load(Ordering::Relaxed), 1);
    }
}
