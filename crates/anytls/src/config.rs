use std::collections::BTreeMap;
use std::fmt;
use std::time::Duration;

use anyhow::{Result, bail};
use calibox_transport::net::{Congestion, HappyEyeballsOptions, deserialize_congestion};
use calibox_transport::tls::ServerTls;
use serde::{Deserialize, Deserializer, Serialize};

use crate::tls::ClientTls;

pub const DEFAULT_IDLE_CHECK_INTERVAL: Duration = Duration::from_secs(30);
pub const DEFAULT_IDLE_TIMEOUT: Duration = Duration::from_secs(30);

/// Outbound AnyTLS configuration matching `sing-box` / `calibox-core`.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
pub struct Proxy {
    pub server: String,
    pub port: u16,
    pub password: String,
    #[serde(default)]
    pub tls: ClientTls,
    #[serde(
        default = "default_idle_duration",
        alias = "idle_session_check_interval",
        deserialize_with = "deserialize_duration_opt"
    )]
    pub idle_session_check_interval: Option<Duration>,
    #[serde(
        default = "default_idle_duration",
        alias = "idle_session_timeout",
        deserialize_with = "deserialize_duration_opt"
    )]
    pub idle_session_timeout: Option<Duration>,
    #[serde(default, alias = "min_idle_session")]
    pub min_idle_session: usize,
    #[serde(default, alias = "client_metadata")]
    pub client_metadata: Option<String>,
    #[serde(default, alias = "disable_reuse")]
    pub disable_reuse: bool,
    #[serde(default = "default_true", alias = "enable_udp")]
    pub enable_udp: bool,
    #[serde(default, rename = "enable-tfo", alias = "tfo")]
    pub tfo: bool,
    #[serde(default)]
    pub happy_eyeballs: HappyEyeballsOptions,
    #[serde(
        default,
        rename = "tcp-congestion",
        deserialize_with = "deserialize_congestion"
    )]
    pub congestion: Option<Congestion>,
}

/// Inbound AnyTLS user entry.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
pub struct User {
    #[serde(default)]
    pub name: Option<String>,
    pub password: String,
}

/// Inbound fallback destination (`"host:port"` or `{ server, port }`).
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
            server: host.to_string(),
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
        server: host.to_string(),
        port,
    })
}

/// Inbound AnyTLS configuration matching `forked/sing-box/protocol/anytls/inbound.go`.
#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
pub struct Inbound {
    #[serde(default)]
    pub users: Vec<User>,
    #[serde(default)]
    pub tls: Option<ServerTls>,
    #[serde(default, alias = "padding_scheme")]
    pub padding_scheme: Option<Vec<String>>,
    #[serde(default)]
    pub fallback: Option<FallbackTarget>,
    #[serde(default, alias = "fallback_for_alpn")]
    pub fallback_for_alpn: Option<BTreeMap<String, FallbackTarget>>,
    #[serde(default = "default_true", alias = "enable_udp")]
    pub enable_udp: bool,
    #[serde(default, rename = "enable-tfo", alias = "tfo")]
    pub tfo: bool,
    #[serde(
        default,
        rename = "tcp-congestion",
        deserialize_with = "deserialize_congestion"
    )]
    pub congestion: Option<Congestion>,
}

impl Inbound {
    pub fn check(&self) -> Result<()> {
        if self.users.is_empty() {
            bail!("anytls inbound requires at least one user");
        }
        let mut seen = std::collections::HashSet::new();
        for (i, u) in self.users.iter().enumerate() {
            if u.password.is_empty() {
                bail!("anytls inbound user {i} has empty password");
            }
            if !seen.insert(u.password.as_str()) {
                bail!("duplicate anytls user password at users[{i}]");
            }
        }
        if let Some(lines) = &self.padding_scheme {
            crate::padding::PaddingFactory::from_lines(lines)?;
        }
        if self
            .fallback_for_alpn
            .as_ref()
            .is_some_and(|m| !m.is_empty())
            && self.tls.is_none()
        {
            bail!("anytls inbound fallback-for-alpn requires tls");
        }
        if let Some(tls) = &self.tls {
            crate::tls::build_server_config(tls)?;
        }
        if let Some(fb) = &self.fallback {
            if fb.server.is_empty() || fb.port == 0 {
                bail!("anytls inbound fallback must have non-empty server and non-zero port");
            }
        }
        if let Some(map) = &self.fallback_for_alpn {
            for (alpn, fb) in map {
                if alpn.is_empty() || fb.server.is_empty() || fb.port == 0 {
                    bail!("anytls inbound fallback-for-alpn entry '{alpn}' is invalid");
                }
            }
        }
        Ok(())
    }
}

fn default_true() -> bool {
    true
}

fn default_idle_duration() -> Option<Duration> {
    Some(DEFAULT_IDLE_CHECK_INTERVAL)
}

fn deserialize_duration_opt<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> std::result::Result<Option<Duration>, D::Error> {
    struct Visitor;
    impl<'de> serde::de::Visitor<'de> for Visitor {
        type Value = Option<Duration>;

        fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("duration string (e.g. '30s', '500ms') or integer seconds")
        }

        fn visit_none<E: serde::de::Error>(self) -> std::result::Result<Self::Value, E> {
            Ok(None)
        }

        fn visit_unit<E: serde::de::Error>(self) -> std::result::Result<Self::Value, E> {
            Ok(None)
        }

        fn visit_u64<E: serde::de::Error>(self, v: u64) -> std::result::Result<Self::Value, E> {
            Ok(if v == 0 {
                None
            } else {
                Some(Duration::from_secs(v))
            })
        }

        fn visit_i64<E: serde::de::Error>(self, v: i64) -> std::result::Result<Self::Value, E> {
            if v < 0 {
                return Err(E::custom("duration cannot be negative"));
            }
            self.visit_u64(v as u64)
        }

        fn visit_str<E: serde::de::Error>(self, s: &str) -> std::result::Result<Self::Value, E> {
            let s = s.trim();
            if s.is_empty() {
                return Ok(None);
            }
            parse_go_duration(s).map(Some).map_err(E::custom)
        }
    }
    deserializer.deserialize_any(Visitor)
}

/// Parse Go-style duration strings (`"30s"`, `"1m30s"`, `"500ms"`, `"2h"`).
pub fn parse_go_duration(input: &str) -> std::result::Result<Duration, String> {
    let mut s = input.trim();
    if s.is_empty() {
        return Err("empty duration".into());
    }
    if let Ok(secs) = s.parse::<u64>() {
        return Ok(Duration::from_secs(secs));
    }
    let mut total_nanos: u128 = 0;
    while !s.is_empty() {
        let num_end = s
            .find(|c: char| !(c.is_ascii_digit() || c == '.'))
            .unwrap_or(s.len());
        if num_end == 0 {
            return Err(format!("invalid duration '{input}'"));
        }
        let val: f64 = s[..num_end]
            .parse()
            .map_err(|e| format!("invalid duration number in '{input}': {e}"))?;
        s = &s[num_end..];
        let unit_end = s
            .find(|c: char| c.is_ascii_digit() || c == '.')
            .unwrap_or(s.len());
        let unit = &s[..unit_end];
        s = &s[unit_end..];
        let mult: f64 = match unit {
            "ns" => 1.0,
            "us" | "µs" => 1_000.0,
            "ms" => 1_000_000.0,
            "s" => 1_000_000_000.0,
            "m" => 60.0 * 1_000_000_000.0,
            "h" => 3_600.0 * 1_000_000_000.0,
            "" => 1_000_000_000.0,
            other => return Err(format!("unknown duration unit '{other}' in '{input}'")),
        };
        total_nanos += (val * mult) as u128;
    }
    let secs = (total_nanos / 1_000_000_000) as u64;
    let nanos = (total_nanos % 1_000_000_000) as u32;
    Ok(Duration::new(secs, nanos))
}
