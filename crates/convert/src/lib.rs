//! Converts Clash (Mihomo), Xray and sing-box configurations to calibox-core configurations.
//!
//! The crate is pure data transformation: text in, text out. It depends on no runtime, platform
//! API or other calibox crate, so the core, the Android app, desktop clients and WebAssembly can
//! all use it.
//!
//! ```
//! let source = r#"{ "outbounds": [{ "type": "shadowsocks", "tag": "hk", "server": "192.0.2.1",
//!     "server_port": 8388, "method": "aes-128-gcm", "password": "secret" }] }"#;
//! let converted = calibox_convert::convert(source, None, &Default::default()).unwrap();
//! assert_eq!(converted.format, calibox_convert::Format::SingBox);
//! println!("{}", converted.to_yaml());
//! for warning in &converted.warnings {
//!     eprintln!("{warning}");
//! }
//! ```
//!
//! Whatever calibox-core cannot express is left out and reported in
//! [`Conversion::warnings`]. Warnings name nodes and options but never contain credentials.

mod builder;
mod clash;
mod json;
mod rule;
mod singbox;
pub mod util;
mod xray;
pub mod yaml;

use std::{cell::RefCell, fmt, path::PathBuf, str::FromStr};

use anyhow::{Context, Result, bail, ensure};
use serde_json::{Map, Value};

pub use clash::{convert_clash, convert_nameservers};

/// A configuration format that can be read.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Format {
    /// Already a calibox-core configuration; passed through unchanged.
    Calibox,
    /// Clash, Clash.Meta or Mihomo.
    Clash,
    /// An Xray or V2Ray configuration, or a JSON subscription holding a list of them.
    Xray,
    SingBox,
}

impl Format {
    /// Recognizes the format by its structure. Anything unknown is treated as Clash, whose
    /// conversion then reports what is missing.
    pub fn detect(doc: &Value) -> Self {
        let Some(root) = doc.as_object() else {
            return if doc.is_array() {
                Self::Xray
            } else {
                Self::Clash
            };
        };
        if ["proxies", "proxy-groups", "proxy-providers", "rules"]
            .iter()
            .any(|key| root.contains_key(*key))
        {
            return Self::Clash;
        }
        let entry_has = |key: &str| {
            ["outbounds", "inbounds", "endpoints"]
                .iter()
                .any(|section| {
                    util::array(root, section)
                        .iter()
                        .any(|item| item.get(key).is_some())
                })
        };
        if root.get("routing").is_some_and(Value::is_object) || entry_has("protocol") {
            Self::Xray
        } else if root.get("route").is_some_and(Value::is_object)
            || root.contains_key("endpoints")
            || (entry_has("type") && !entry_has("name"))
        {
            Self::SingBox
        } else if root.contains_key("inbounds") || root.contains_key("route") {
            Self::Calibox
        } else {
            Self::Clash
        }
    }

    /// Whether a mapping is already a calibox-core configuration.
    pub fn is_native(root: &Map<String, Value>) -> bool {
        (root.contains_key("inbounds") || root.contains_key("route"))
            && !["proxies", "proxy-groups", "rules"]
                .iter()
                .any(|key| root.contains_key(*key))
    }
}

impl fmt::Display for Format {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Calibox => "calibox",
            Self::Clash => "clash",
            Self::Xray => "xray",
            Self::SingBox => "sing-box",
        })
    }
}

impl FromStr for Format {
    type Err = anyhow::Error;

    fn from_str(s: &str) -> Result<Self> {
        Ok(match s.trim().to_ascii_lowercase().as_str() {
            "calibox" | "calibox-core" => Self::Calibox,
            "clash" | "mihomo" | "clash-meta" => Self::Clash,
            "xray" | "v2ray" => Self::Xray,
            "sing-box" | "singbox" => Self::SingBox,
            other => bail!("unknown format {other:?}: expected clash, xray, sing-box or calibox"),
        })
    }
}

/// How the result will be used.
#[derive(Clone, Debug)]
pub struct Options {
    /// Unprivileged use behind an Android VPN: no ports below 1024, no TPROXY, DNS required.
    pub vpn: bool,
    /// Fill in a controller, DNS servers, a selector group and an inbound when missing.
    pub defaults: bool,
    pub dns_hijack: bool,
    pub ipv6: bool,
    /// The caller adds `proxy.tun` afterwards, so at least one inbound is needed.
    pub tun: bool,
    /// Where `RULE-SET` and `LUA` files are looked up; such rules are left out without it.
    pub work_dir: Option<PathBuf>,
}

impl Default for Options {
    fn default() -> Self {
        Self {
            vpn: false,
            defaults: true,
            dns_hijack: true,
            ipv6: true,
            tun: false,
            work_dir: None,
        }
    }
}

/// Collects what could not be converted.
#[derive(Debug, Default)]
pub struct Warnings(RefCell<Vec<String>>);

impl Warnings {
    pub(crate) fn push(&self, message: String) {
        let mut items = self.0.borrow_mut();
        if !items.contains(&message) {
            items.push(message);
        }
    }

    /// Returns the messages collected so far and clears them.
    pub fn take(&self) -> Vec<String> {
        self.0.take()
    }
}

#[derive(Debug)]
pub struct Conversion {
    /// The format of the input.
    pub format: Format,
    /// The calibox-core configuration.
    pub config: Map<String, Value>,
    /// What was left out or changed, in reading order.
    pub warnings: Vec<String>,
}

impl Conversion {
    /// Always writes version 1. `calibox_config::version` converts it to newer versions.
    pub fn to_yaml(&self) -> String {
        "version: 1\n".to_owned() + &yaml::to_yaml_string(&Value::Object(self.config.clone()))
    }
}

/// Parses YAML or JSON. JSON may contain comments and trailing commas, as Xray and sing-box allow.
pub fn parse_document(text: &str) -> Result<Value> {
    let text = text.trim_start_matches('\u{feff}');
    match json::parse(text) {
        None => yaml::parse_yaml_document(text),
        Some(Ok(doc)) => Ok(doc),
        // `{a: b}` is valid YAML but not JSON.
        Some(Err(json_error)) => yaml::parse_yaml_document(text)
            .map_err(|_| anyhow::Error::new(json_error).context("invalid JSON configuration")),
    }
}

/// Translates Xray and sing-box documents to a Clash profile. Clash and calibox-core documents
/// are returned unchanged.
pub fn normalize(doc: Value, warnings: &Warnings) -> Result<Map<String, Value>> {
    let format = Format::detect(&doc);
    normalize_as(doc, format, warnings)
}

fn normalize_as(doc: Value, format: Format, warnings: &Warnings) -> Result<Map<String, Value>> {
    let root = match format {
        Format::Xray => xray::to_clash(&doc, warnings)?,
        Format::SingBox => singbox::to_clash(
            doc.as_object().context("configuration must be a mapping")?,
            warnings,
        )?,
        Format::Clash | Format::Calibox => match doc {
            Value::Object(root) => root,
            _ => bail!("profile must be a nonempty YAML mapping"),
        },
    };
    ensure!(!root.is_empty(), "profile must be a nonempty YAML mapping");
    Ok(root)
}

/// Converts a configuration. `format` is detected when `None`.
pub fn convert(text: &str, format: Option<Format>, opts: &Options) -> Result<Conversion> {
    ensure!(!text.trim().is_empty(), "empty configuration");
    let doc = parse_document(text)?;
    let format = format.unwrap_or_else(|| Format::detect(&doc));
    let warnings = Warnings::default();
    let root = normalize_as(doc, format, &warnings)?;
    let config = match format {
        Format::Calibox => root,
        _ => convert_clash(&root, opts, &warnings)?,
    };
    Ok(Conversion {
        format,
        config,
        warnings: warnings.take(),
    })
}

#[doc(hidden)]
pub mod fuzz {
    use super::*;

    pub fn fuzz_convert(text: &str) {
        let _ = json::parse(text);
        if let Ok(val) = yaml::parse_yaml_document(text) {
            let _ = yaml::to_yaml_string(&val);
        }
        let opts = Options::default();
        let _ = convert(text, None, &opts);
        for fmt in [
            Format::Clash,
            Format::Xray,
            Format::SingBox,
            Format::Calibox,
        ] {
            let _ = convert(text, Some(fmt), &opts);
        }
        for kind in [
            "DOMAIN",
            "DOMAIN-SUFFIX",
            "DOMAIN-KEYWORD",
            "IP-CIDR",
            "DST-PORT",
            "NETWORK",
        ] {
            if let Some(expr) = rule::Expr::atom(kind, text) {
                let _ = expr.rules("DIRECT", false);
            }
        }
    }
}
