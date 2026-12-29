//! Configuration schemas and validators for NaiveProxy (`type: naive`) outbound and inbound.

use std::collections::{BTreeMap, HashSet};
use std::fmt;
use std::path::PathBuf;
use std::time::Duration;

use anyhow::{Context, Result, bail, ensure};
use base64::Engine as _;
use calibox_transport::net::{Congestion, HappyEyeballsOptions, Tfo, deserialize_congestion};
use calibox_transport::tls::ServerTls;
use http::{HeaderName, HeaderValue};
use serde::{Deserialize, Deserializer, Serialize};

use crate::padding::{HEADER_PADDING, HEADER_PADDING_TYPE_REPLY, HEADER_PADDING_TYPE_REQUEST};

/// Default HTTP/2 and HTTP/3 per-stream initial receive window (6 MiB, matching Chrome).
pub const DEFAULT_STREAM_RECEIVE_WINDOW: u32 = 6 * 1024 * 1024;

/// Default HTTP/2 and HTTP/3 connection-wide initial receive window (15 MiB, matching Chrome).
pub const DEFAULT_CONNECTION_RECEIVE_WINDOW: u32 = 15 * 1024 * 1024;

/// Minimum allowed receive window (64 KiB, RFC 9113 default).
pub const MIN_RECEIVE_WINDOW: u32 = 65_535;

/// Maximum allowed receive window (`(1 << 31) - 1`, RFC 9113 flow-control ceiling).
pub const MAX_RECEIVE_WINDOW: u32 = 0x7fff_ffff;

/// Basic Auth credentials (`username` + `password`).
#[derive(Clone, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Auth {
    pub username: String,
    pub password: String,
}

impl fmt::Debug for Auth {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Auth([redacted])")
    }
}

impl Auth {
    pub fn validate(&self) -> Result<()> {
        ensure!(
            !self.username.is_empty(),
            "naive username must not be empty"
        );
        ensure!(
            !self.password.is_empty(),
            "naive password must not be empty"
        );
        ensure!(
            !self.username.contains(':'),
            "naive Basic Auth username must not contain ':'"
        );
        ensure!(
            !self.username.chars().any(char::is_control)
                && !self.password.chars().any(char::is_control),
            "naive credentials must not contain control characters"
        );
        Ok(())
    }

    pub fn basic_header_value(&self) -> Result<HeaderValue> {
        self.validate()?;
        let raw = format!("{}:{}", self.username, self.password);
        let encoded = base64::engine::general_purpose::STANDARD.encode(raw.as_bytes());
        let mut hv = HeaderValue::from_str(&format!("Basic {encoded}"))
            .context("invalid Basic authorization header")?;
        hv.set_sensitive(true);
        Ok(hv)
    }
}

/// Inbound user entry supporting optional attribution `name`.
#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
pub struct InboundUser {
    #[serde(default)]
    pub name: Option<String>,
    pub username: String,
    pub password: String,
}

impl fmt::Debug for InboundUser {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("InboundUser")
            .field("name", &self.name)
            .field("username", &"[redacted]")
            .finish()
    }
}

/// QUIC congestion control algorithm for HTTP/3 mode.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, Serialize)]
pub enum QuicCongestion {
    #[serde(rename = "cubic")]
    Cubic,
    #[serde(rename = "bbr", alias = "bbr2")]
    Bbr,
    #[serde(rename = "reno", alias = "new_reno", alias = "new-reno")]
    NewReno,
}

fn default_outbound_quic_cc() -> QuicCongestion {
    QuicCongestion::Cubic
}

fn default_inbound_quic_cc() -> QuicCongestion {
    QuicCongestion::Bbr
}

/// Client TLS settings for Naive outbound connections.
#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
pub struct ClientTls {
    #[serde(default)]
    pub server_name: Option<String>,
    #[serde(default)]
    pub alpn: Option<Vec<String>>,
    #[serde(default)]
    pub disable_cert_verify: bool,
    #[serde(default)]
    pub disable_sni: bool,
    #[serde(default)]
    pub ca_file: Option<PathBuf>,
    #[serde(default)]
    pub ca: Option<Vec<String>>,
    #[serde(default, deserialize_with = "deserialize_string_or_vec")]
    pub pin_sha256: Option<Vec<String>>,
    #[serde(default)]
    pub client_cert_file: Option<PathBuf>,
    #[serde(default)]
    pub client_key_file: Option<PathBuf>,
    #[serde(default)]
    pub client_cert: Option<Vec<String>>,
    #[serde(default)]
    pub client_key: Option<Vec<String>>,
    #[serde(default)]
    pub ech_config: Option<String>,
}

/// `udp-over-tcp` setting accepting either a boolean or `{ enabled, version }`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UotOption {
    pub enabled: bool,
    pub version: Option<u8>,
}

impl<'de> Deserialize<'de> for UotOption {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> std::result::Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(untagged)]
        enum Raw {
            Bool(bool),
            Obj {
                #[serde(default = "default_true", alias = "enable")]
                enabled: bool,
                #[serde(default)]
                version: Option<u8>,
            },
        }
        match Raw::deserialize(deserializer)? {
            Raw::Bool(enabled) => Ok(Self {
                enabled,
                version: None,
            }),
            Raw::Obj { enabled, version } => Ok(Self { enabled, version }),
        }
    }
}

/// Outbound NaiveProxy (`type: naive`) configuration.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
pub struct Proxy {
    pub server: String,
    pub port: u16,
    #[serde(default)]
    pub username: Option<String>,
    #[serde(default)]
    pub password: Option<String>,
    #[serde(default)]
    pub auth: Option<Auth>,
    #[serde(default)]
    pub quic: bool,
    #[serde(default = "default_outbound_quic_cc", alias = "congestion-control")]
    pub quic_congestion_control: QuicCongestion,
    #[serde(default = "default_insecure_concurrency")]
    pub insecure_concurrency: usize,
    #[serde(default, alias = "headers")]
    pub extra_headers: BTreeMap<String, String>,
    #[serde(default = "default_true")]
    pub padding: bool,
    #[serde(default = "default_true")]
    pub allow_udp: bool,
    #[serde(default)]
    pub udp_over_tcp: Option<UotOption>,
    #[serde(default)]
    pub udp_over_tcp_version: Option<u8>,
    #[serde(default, deserialize_with = "deserialize_bytes_u32_opt")]
    pub stream_receive_window: Option<u32>,
    #[serde(default, deserialize_with = "deserialize_bytes_u32_opt")]
    pub connection_receive_window: Option<u32>,
    #[serde(default, deserialize_with = "deserialize_duration_opt")]
    pub connection_rotation_interval: Option<Duration>,
    #[serde(default)]
    pub tls: ClientTls,
    #[serde(default, rename = "tfo")]
    pub tfo: Tfo,
    #[serde(default)]
    pub happy_eyeballs: HappyEyeballsOptions,
    #[serde(
        default,
        rename = "tcp-congestion",
        deserialize_with = "deserialize_congestion"
    )]
    pub congestion: Option<Congestion>,
}

impl Proxy {
    pub fn resolved_auth(&self) -> Result<Option<Auth>> {
        if self.auth.is_some() && (self.username.is_some() || self.password.is_some()) {
            bail!("naive outbound cannot specify both 'auth' and 'username'/'password'");
        }
        if let Some(auth) = &self.auth {
            auth.validate()?;
            return Ok(Some(auth.clone()));
        }
        match (&self.username, &self.password) {
            (None, None) => Ok(None),
            (Some(u), Some(p)) => {
                let auth = Auth {
                    username: u.clone(),
                    password: p.clone(),
                };
                auth.validate()?;
                Ok(Some(auth))
            }
            (Some(_), None) => bail!("naive outbound username requires password"),
            (None, Some(_)) => bail!("naive outbound password requires username"),
        }
    }

    pub fn effective_concurrency(&self) -> usize {
        self.insecure_concurrency.max(1)
    }

    pub fn udp_enabled(&self) -> bool {
        if !self.allow_udp {
            return false;
        }
        match self.udp_over_tcp {
            Some(opt) => opt.enabled,
            None => true,
        }
    }

    pub fn uot_version(&self) -> u8 {
        self.udp_over_tcp
            .and_then(|o| o.version)
            .or(self.udp_over_tcp_version)
            .unwrap_or(2)
    }

    pub fn effective_stream_window(&self) -> u32 {
        self.stream_receive_window
            .unwrap_or(DEFAULT_STREAM_RECEIVE_WINDOW)
    }

    pub fn effective_connection_window(&self) -> u32 {
        self.connection_receive_window
            .unwrap_or(DEFAULT_CONNECTION_RECEIVE_WINDOW)
            .max(self.effective_stream_window())
    }

    pub fn validated_extra_headers(&self) -> Result<Vec<(HeaderName, HeaderValue)>> {
        let mut out = Vec::with_capacity(self.extra_headers.len());
        for (raw_name, raw_val) in &self.extra_headers {
            let trimmed = raw_name.trim();
            ensure!(
                !trimmed.is_empty() && !trimmed.starts_with(':'),
                "invalid naive extra-headers name '{raw_name}'"
            );
            let name = HeaderName::from_bytes(trimmed.as_bytes())
                .with_context(|| format!("invalid naive extra-headers name '{raw_name}'"))?;
            let lower = name.as_str();
            ensure!(
                !matches!(
                    lower,
                    "host"
                        | "connection"
                        | "proxy-connection"
                        | "keep-alive"
                        | "transfer-encoding"
                        | "upgrade"
                        | "proxy-authorization"
                        | HEADER_PADDING
                        | HEADER_PADDING_TYPE_REQUEST
                        | HEADER_PADDING_TYPE_REPLY
                ),
                "naive extra-headers cannot override reserved header '{lower}'"
            );
            let val = HeaderValue::from_str(raw_val)
                .with_context(|| format!("invalid naive extra-headers value for '{lower}'"))?;
            out.push((name, val));
        }
        Ok(out)
    }

    pub fn check(&self) -> Result<()> {
        ensure!(
            !self.server.trim().is_empty(),
            "naive outbound requires non-empty server"
        );
        ensure!(self.port != 0, "naive outbound port must be non-zero");
        ensure!(
            (1..=64).contains(&self.insecure_concurrency),
            "naive outbound insecure-concurrency must be between 1 and 64"
        );
        let _ = self.resolved_auth()?;
        calibox_transport::tls::check_ca(
            self.tls.ca_file.is_some(),
            self.tls.ca.is_some(),
            self.tls.disable_cert_verify,
        )?;
        let _ = self.validated_extra_headers()?;
        let uot_ver = self.uot_version();
        ensure!(
            matches!(uot_ver, 1 | 2),
            "unsupported naive udp-over-tcp version {uot_ver} (expected 1 or 2)"
        );
        if let Some(win) = self.stream_receive_window {
            ensure!(
                (MIN_RECEIVE_WINDOW..=MAX_RECEIVE_WINDOW).contains(&win),
                "naive stream-receive-window must be between {MIN_RECEIVE_WINDOW} and {MAX_RECEIVE_WINDOW}"
            );
        }
        if let Some(win) = self.connection_receive_window {
            ensure!(
                (MIN_RECEIVE_WINDOW..=MAX_RECEIVE_WINDOW).contains(&win),
                "naive connection-receive-window must be between {MIN_RECEIVE_WINDOW} and {MAX_RECEIVE_WINDOW}"
            );
        }
        if let (Some(sw), Some(cw)) = (self.stream_receive_window, self.connection_receive_window) {
            ensure!(
                sw <= cw,
                "naive stream-receive-window ({sw}) cannot exceed connection-receive-window ({cw})"
            );
        }
        self.happy_eyeballs.validate()?;
        Ok(())
    }
}

/// Listener transport selector (`"tcp"`, `"udp"`, or `["tcp", "udp"]`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InboundNetwork {
    pub tcp: bool,
    pub udp: bool,
}

impl<'de> Deserialize<'de> for InboundNetwork {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> std::result::Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(untagged)]
        enum Raw {
            One(String),
            Many(Vec<String>),
        }
        let items = match Raw::deserialize(deserializer)? {
            Raw::One(s) => vec![s],
            Raw::Many(v) => v,
        };
        let mut tcp = false;
        let mut udp = false;
        for item in items {
            match item.trim().to_ascii_lowercase().as_str() {
                "tcp" => tcp = true,
                "udp" => udp = true,
                "" => {}
                other => {
                    return Err(serde::de::Error::custom(format!(
                        "invalid naive inbound network '{other}': expected 'tcp' or 'udp'"
                    )));
                }
            }
        }
        if !tcp && !udp {
            return Err(serde::de::Error::custom(
                "naive inbound network cannot be empty",
            ));
        }
        Ok(Self { tcp, udp })
    }
}

/// Raw TCP fallback target (`"host:port"` or `{ server, port }`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct FallbackTarget {
    pub server: String,
    pub port: u16,
}

impl<'de> Deserialize<'de> for FallbackTarget {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> std::result::Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(untagged)]
        enum Raw {
            Addr(String),
            Obj { server: String, port: u16 },
        }
        match Raw::deserialize(deserializer)? {
            Raw::Obj { server, port } => Ok(Self { server, port }),
            Raw::Addr(s) => parse_host_port(&s).map_err(serde::de::Error::custom),
        }
    }
}

fn parse_host_port(s: &str) -> std::result::Result<FallbackTarget, String> {
    let s = s.trim();
    if let Some(rest) = s.strip_prefix('[') {
        let Some((host, port_part)) = rest.split_once("]:") else {
            return Err(format!(
                "invalid fallback address '{s}': expected [host]:port"
            ));
        };
        let port = port_part
            .parse::<u16>()
            .map_err(|e| format!("invalid fallback port in '{s}': {e}"))?;
        return Ok(FallbackTarget {
            server: host.to_owned(),
            port,
        });
    }
    let Some((host, port_part)) = s.rsplit_once(':') else {
        return Err(format!(
            "invalid fallback address '{s}': expected host:port"
        ));
    };
    let port = port_part
        .parse::<u16>()
        .map_err(|e| format!("invalid fallback port in '{s}': {e}"))?;
    Ok(FallbackTarget {
        server: host.to_owned(),
        port,
    })
}

/// Decoy HTTP site configuration served to active probers and ordinary web browsers.
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(
    tag = "type",
    rename_all = "kebab-case",
    rename_all_fields = "kebab-case",
    deny_unknown_fields
)]
pub enum Masquerade {
    #[default]
    #[serde(alias = "404")]
    NotFound,
    #[serde(alias = "text")]
    String {
        #[serde(default = "default_status_ok", alias = "status_code")]
        status_code: u16,
        #[serde(default)]
        headers: BTreeMap<String, String>,
        #[serde(default)]
        content: String,
    },
    File {
        dir: PathBuf,
    },
    Proxy {
        url: String,
        #[serde(default, alias = "rewrite_host")]
        rewrite_host: bool,
        #[serde(default)]
        insecure: bool,
    },
}

fn default_status_ok() -> u16 {
    200
}

/// Inbound NaiveProxy (`type: naive`) server configuration.
#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
pub struct Inbound {
    #[serde(default)]
    pub users: Vec<InboundUser>,
    #[serde(default)]
    pub tls: Option<ServerTls>,
    #[serde(default)]
    pub network: Option<InboundNetwork>,
    #[serde(default = "default_true")]
    pub allow_tcp: bool,
    #[serde(default = "default_true")]
    pub allow_udp: bool,
    #[serde(default = "default_true", alias = "uot")]
    pub udp_over_tcp: bool,
    #[serde(default = "default_inbound_quic_cc", alias = "congestion-control")]
    pub quic_congestion_control: QuicCongestion,
    #[serde(default = "default_true")]
    pub probe_resistance: bool,
    #[serde(default)]
    pub masquerade: Option<Masquerade>,
    #[serde(default)]
    pub fallback: Option<FallbackTarget>,
    #[serde(default)]
    pub fallback_for_alpn: Option<BTreeMap<String, FallbackTarget>>,
    #[serde(default, deserialize_with = "deserialize_bytes_u32_opt")]
    pub stream_receive_window: Option<u32>,
    #[serde(default, deserialize_with = "deserialize_bytes_u32_opt")]
    pub connection_receive_window: Option<u32>,
    #[serde(default, rename = "tfo")]
    pub tfo: Tfo,
    #[serde(
        default,
        rename = "tcp-congestion",
        deserialize_with = "deserialize_congestion"
    )]
    pub congestion: Option<Congestion>,
}

impl Inbound {
    /// Resolves `(listen_tcp, listen_udp)` matching `calibox_config::Node::listen_networks()`.
    pub fn listen_networks(&self) -> (bool, bool) {
        if let Some(net) = &self.network {
            return (net.tcp, net.udp);
        }
        (true, self.tls.is_some())
    }

    pub fn effective_stream_window(&self) -> u32 {
        self.stream_receive_window
            .unwrap_or(DEFAULT_STREAM_RECEIVE_WINDOW)
    }

    pub fn effective_connection_window(&self) -> u32 {
        self.connection_receive_window
            .unwrap_or(DEFAULT_CONNECTION_RECEIVE_WINDOW)
            .max(self.effective_stream_window())
    }

    pub fn check(&self) -> Result<()> {
        ensure!(
            !self.users.is_empty(),
            "naive inbound requires at least one user"
        );
        let mut seen = HashSet::new();
        for (idx, u) in self.users.iter().enumerate() {
            let auth = Auth {
                username: u.username.clone(),
                password: u.password.clone(),
            };
            auth.validate()
                .with_context(|| format!("naive inbound users[{idx}]"))?;
            ensure!(
                seen.insert(u.username.as_str()),
                "duplicate naive inbound username '{}' at users[{idx}]",
                u.username
            );
        }

        let (use_tcp, use_udp) = self.listen_networks();
        ensure!(
            use_tcp || use_udp,
            "naive inbound must enable at least one of TCP or UDP"
        );
        ensure!(
            self.allow_tcp || (self.allow_udp && self.udp_over_tcp),
            "naive inbound must allow at least one of TCP or UDP relay"
        );
        if use_udp && self.tls.is_none() {
            bail!("naive inbound over UDP (HTTP/3 QUIC) requires tls");
        }
        if self
            .fallback_for_alpn
            .as_ref()
            .is_some_and(|m| !m.is_empty())
            && self.tls.is_none()
        {
            bail!("naive inbound fallback-for-alpn requires tls");
        }
        if let Some(fb) = &self.fallback {
            ensure!(
                !fb.server.trim().is_empty() && fb.port != 0,
                "naive inbound fallback requires non-empty server and non-zero port"
            );
        }
        if let Some(map) = &self.fallback_for_alpn {
            for (alpn, fb) in map {
                ensure!(
                    (1..=255).contains(&alpn.len()) && !fb.server.trim().is_empty() && fb.port != 0,
                    "naive inbound fallback-for-alpn entry '{alpn}' is invalid"
                );
            }
        }
        if let Some(win) = self.stream_receive_window {
            ensure!(
                (MIN_RECEIVE_WINDOW..=MAX_RECEIVE_WINDOW).contains(&win),
                "naive inbound stream-receive-window out of range"
            );
        }
        if let Some(win) = self.connection_receive_window {
            ensure!(
                (MIN_RECEIVE_WINDOW..=MAX_RECEIVE_WINDOW).contains(&win),
                "naive inbound connection-receive-window out of range"
            );
        }
        if let (Some(sw), Some(cw)) = (self.stream_receive_window, self.connection_receive_window) {
            ensure!(
                sw <= cw,
                "naive inbound stream-receive-window ({sw}) cannot exceed connection-receive-window ({cw})"
            );
        }
        if let Some(masquerade) = &self.masquerade {
            crate::masquerade::DecoySite::validate(masquerade)?;
        }
        if let Some(tls) = &self.tls {
            tls.check_client_ca()?;
            let _ = crate::tls::build_tcp_server_config(tls, self.fallback_for_alpn.as_ref())?;
            if use_udp {
                let _ = crate::tls::build_quic_server_config(
                    tls,
                    self.quic_congestion_control,
                    self.effective_stream_window(),
                    self.effective_connection_window(),
                )?;
            }
        }
        Ok(())
    }
}

fn default_true() -> bool {
    true
}

fn default_insecure_concurrency() -> usize {
    1
}

fn deserialize_string_or_vec<'de, D: Deserializer<'de>>(
    d: D,
) -> std::result::Result<Option<Vec<String>>, D::Error> {
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum OneOrMany {
        One(String),
        Many(Vec<String>),
    }
    Ok(match Option::<OneOrMany>::deserialize(d)? {
        None => None,
        Some(OneOrMany::One(s)) => Some(vec![s]),
        Some(OneOrMany::Many(v)) => Some(v),
    })
}

pub fn parse_duration_str(raw: &str) -> std::result::Result<Duration, String> {
    let s = raw.trim();
    if s.is_empty() {
        return Err("empty duration".to_owned());
    }
    if let Ok(secs) = s.parse::<u64>() {
        return Ok(Duration::from_secs(secs));
    }
    let mut total = Duration::ZERO;
    let mut rest = s;
    while !rest.is_empty() {
        let num_end = rest
            .find(|c: char| !c.is_ascii_digit())
            .ok_or_else(|| format!("missing duration unit in '{raw}'"))?;
        if num_end == 0 {
            return Err(format!("invalid duration '{raw}'"));
        }
        let val: u64 = rest[..num_end]
            .parse()
            .map_err(|_| format!("invalid duration number in '{raw}'"))?;
        let after_num = &rest[num_end..];
        let unit_end = after_num
            .find(|c: char| c.is_ascii_digit())
            .unwrap_or(after_num.len());
        let unit = &after_num[..unit_end];
        let part = match unit {
            "ms" => Duration::from_millis(val),
            "s" => Duration::from_secs(val),
            "m" => Duration::from_secs(val.saturating_mul(60)),
            "h" => Duration::from_secs(val.saturating_mul(3600)),
            _ => return Err(format!("unknown duration unit '{unit}' in '{raw}'")),
        };
        total = total.saturating_add(part);
        rest = &after_num[unit_end..];
    }
    Ok(total)
}

fn deserialize_duration_opt<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> std::result::Result<Option<Duration>, D::Error> {
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum Raw {
        Secs(u64),
        Text(String),
    }
    match Option::<Raw>::deserialize(deserializer)? {
        None => Ok(None),
        Some(Raw::Secs(0)) => Ok(None),
        Some(Raw::Secs(s)) => Ok(Some(Duration::from_secs(s))),
        Some(Raw::Text(t)) => {
            let d = parse_duration_str(&t).map_err(serde::de::Error::custom)?;
            Ok((!d.is_zero()).then_some(d))
        }
    }
}

pub fn parse_byte_size_u32(raw: &str) -> std::result::Result<u32, String> {
    let s = raw.trim();
    if s.is_empty() {
        return Err("empty byte size".to_owned());
    }
    let split_at = s.find(|c: char| !c.is_ascii_digit()).unwrap_or(s.len());
    if split_at == 0 {
        return Err(format!("invalid byte size '{raw}'"));
    }
    let n: u64 = s[..split_at]
        .parse()
        .map_err(|_| format!("invalid byte size '{raw}'"))?;
    let unit = s[split_at..].trim().to_ascii_lowercase();
    let mul: u64 = match unit.as_str() {
        "" | "b" => 1,
        "k" | "kb" | "kib" => 1024,
        "m" | "mb" | "mib" => 1024 * 1024,
        "g" | "gb" | "gib" => 1024 * 1024 * 1024,
        _ => return Err(format!("unknown byte size unit '{unit}' in '{raw}'")),
    };
    let bytes = n
        .checked_mul(mul)
        .ok_or_else(|| format!("byte size '{raw}' overflows"))?;
    u32::try_from(bytes).map_err(|_| format!("byte size '{raw}' exceeds u32"))
}

fn deserialize_bytes_u32_opt<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> std::result::Result<Option<u32>, D::Error> {
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum Raw {
        Num(u32),
        Text(String),
    }
    match Option::<Raw>::deserialize(deserializer)? {
        None => Ok(None),
        Some(Raw::Num(n)) => Ok(Some(n)),
        Some(Raw::Text(s)) => parse_byte_size_u32(&s)
            .map(Some)
            .map_err(serde::de::Error::custom),
    }
}
