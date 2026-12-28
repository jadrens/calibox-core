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

fn rfc3986_percent_decode(s: &str) -> String {
    let mut out = Vec::with_capacity(s.len());
    let bytes = s.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let Ok(hex_str) = std::str::from_utf8(&bytes[i + 1..i + 3])
            && let Ok(b) = u8::from_str_radix(hex_str, 16)
        {
            out.push(b);
            i += 3;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn try_parse_sudoku_links(text: &str, warnings: &Warnings) -> Option<Result<Map<String, Value>>> {
    let lines: Vec<&str> = text
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .collect();
    if lines.is_empty()
        || !lines
            .iter()
            .all(|l| l.starts_with("sudoku://") || l.starts_with("tsudoku://"))
    {
        return None;
    }

    let mut proxies = Vec::new();
    for (idx, line) in lines.iter().enumerate() {
        let label = format!("sudoku-{}", idx + 1);
        let Ok(u) = url::Url::parse(line) else {
            warnings.push(format!("link #{}: skipped invalid Sudoku URL", idx + 1));
            continue;
        };
        let Some(pw) = u.password().filter(|s| !s.is_empty()) else {
            warnings.push(format!(
                "link #{}: skipped Sudoku link missing server-key or private-key",
                idx + 1
            ));
            continue;
        };
        let server_key = rfc3986_percent_decode(u.username());
        let private_key = rfc3986_percent_decode(pw);
        let Some(host) = u
            .host_str()
            .map(|h| h.trim_matches(['[', ']']))
            .filter(|h| !h.is_empty())
        else {
            warnings.push(format!(
                "link #{}: skipped Sudoku link missing host",
                idx + 1
            ));
            continue;
        };
        let Some(port) = u.port().filter(|&p| p > 0) else {
            warnings.push(format!(
                "link #{}: skipped Sudoku link missing port",
                idx + 1
            ));
            continue;
        };
        let name = u
            .fragment()
            .map(rfc3986_percent_decode)
            .filter(|s| !s.trim().is_empty())
            .unwrap_or(label);

        let mut proxy = Map::new();
        proxy.insert("name".to_owned(), Value::String(name.clone()));
        proxy.insert("type".to_owned(), Value::String("sudoku".to_owned()));
        proxy.insert("server".to_owned(), Value::String(host.to_owned()));
        proxy.insert("port".to_owned(), Value::from(port));
        proxy.insert("server-key".to_owned(), Value::String(server_key));
        proxy.insert("key".to_owned(), Value::String(private_key));

        let mut skip = false;
        for (k, v) in u.query_pairs() {
            let trimmed = v.trim().trim_matches('"');
            match k.as_ref() {
                "padding-rate" => {
                    proxy.insert("padding-rate".to_owned(), Value::String(trimmed.to_owned()));
                }
                "udp" | "udp-mode" => {
                    proxy.insert("udp-mode".to_owned(), Value::String(trimmed.to_owned()));
                }
                "low-entropy" => {
                    let tt = match trimmed {
                        "true" | "1" => "prefer-entropy",
                        "false" | "0" => "prefer-ascii",
                        _ => trimmed,
                    };
                    proxy.insert("table-type".to_owned(), Value::String(tt.to_owned()));
                }
                "table-type" => {
                    proxy.insert("table-type".to_owned(), Value::String(trimmed.to_owned()));
                }
                "conns" => match trimmed.parse::<u64>() {
                    Ok(c) if (1..=64).contains(&c) => {
                        proxy.insert("conns".to_owned(), Value::from(c));
                    }
                    _ => {
                        warnings.push(format!(
                            "proxy {name:?} skipped: invalid Sudoku conns {trimmed:?}"
                        ));
                        skip = true;
                        break;
                    }
                },
                "httpht" => {
                    let Ok(Value::Object(obj)) = serde_json::from_str::<Value>(&v) else {
                        warnings.push(format!(
                            "proxy {name:?} skipped: invalid Sudoku httpht JSON parameter"
                        ));
                        skip = true;
                        break;
                    };
                    let enable = obj.get("enable").and_then(Value::as_bool).unwrap_or(false);
                    if enable {
                        let mut hm = Map::new();
                        hm.insert("disable".to_owned(), Value::Bool(false));
                        if let Some(raw_h) = obj
                            .get("host")
                            .and_then(Value::as_str)
                            .map(str::trim)
                            .filter(|s| !s.is_empty())
                        {
                            if raw_h.contains("://") {
                                let Ok(hu) = url::Url::parse(raw_h) else {
                                    warnings.push(format!(
                                        "proxy {name:?} skipped: invalid Sudoku httpht.host URL"
                                    ));
                                    skip = true;
                                    break;
                                };
                                if !matches!(hu.scheme(), "http" | "https") {
                                    warnings.push(format!(
                                        "proxy {name:?} skipped: unsupported Sudoku httpht.host scheme"
                                    ));
                                    skip = true;
                                    break;
                                }
                                if hu.path() != "/" && !hu.path().is_empty() {
                                    warnings.push(format!(
                                        "proxy {name:?} skipped: non-root Sudoku httpht path is not supported"
                                    ));
                                    skip = true;
                                    break;
                                }
                                hm.insert("tls".to_owned(), Value::Bool(hu.scheme() == "https"));
                                let Some(hh) = hu.host_str() else {
                                    warnings.push(format!(
                                        "proxy {name:?} skipped: Sudoku httpht.host missing hostname"
                                    ));
                                    skip = true;
                                    break;
                                };
                                let hval = match hu.port() {
                                    Some(hp) => format!("{hh}:{hp}"),
                                    None => hh.to_owned(),
                                };
                                hm.insert("host".to_owned(), Value::String(hval));
                            } else {
                                hm.insert("host".to_owned(), Value::String(raw_h.to_owned()));
                            }
                        }
                        proxy.insert("httpmask".to_owned(), Value::Object(hm));
                    }
                }
                "expose" => {
                    warnings.push(format!(
                        "proxy {name:?} skipped: Sudoku reverse proxy expose is not supported"
                    ));
                    skip = true;
                    break;
                }
                "mode" | "rules" | "dns" | "listen" | "log" => {}
                other => {
                    warnings.push(format!(
                        "proxy {name:?} skipped: unknown Sudoku link parameter {other:?}"
                    ));
                    skip = true;
                    break;
                }
            }
        }
        if !skip {
            proxies.push(Value::Object(proxy));
        }
    }

    if proxies.is_empty() {
        return Some(Err(anyhow::anyhow!("no valid Sudoku v2 links found")));
    }
    let mut root = Map::new();
    root.insert("proxies".to_owned(), Value::Array(proxies));
    Some(Ok(root))
}

/// Converts a configuration. `format` is detected when `None`.
pub fn convert(text: &str, format: Option<Format>, opts: &Options) -> Result<Conversion> {
    ensure!(!text.trim().is_empty(), "empty configuration");
    let warnings = Warnings::default();
    if matches!(format, None | Some(Format::Clash))
        && let Some(res) = try_parse_sudoku_links(text, &warnings)
    {
        let root = res?;
        let config = convert_clash(&root, opts, &warnings)?;
        return Ok(Conversion {
            format: Format::Clash,
            config,
            warnings: warnings.take(),
        });
    }
    let doc = parse_document(text)?;
    let format = format.unwrap_or_else(|| Format::detect(&doc));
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
