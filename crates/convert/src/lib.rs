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
mod sanitize;
mod singbox;
pub mod util;
mod xray;
pub mod yaml;

use std::{cell::RefCell, fmt, path::PathBuf, str::FromStr};

use anyhow::{Context, Result, bail, ensure};
use serde_json::{Map, Value};

pub use clash::{convert_clash, convert_nameservers};
pub use sanitize::sanitize_native_subscription;

pub(crate) const TLS_FILE_KEYS: &[&str] = &[
    "ca-file",
    "client-ca-file",
    "client-cert-file",
    "client-key-file",
    "cert-file",
    "key-file",
    "certificate-path",
    "client-certificate-path",
    "client-key-path",
];

pub(crate) fn canon_key(k: &str) -> String {
    k.trim().to_ascii_lowercase().replace('_', "-")
}

pub(crate) fn get_canon<'a>(map: &'a Map<String, Value>, target: &str) -> Option<&'a Value> {
    map.iter()
        .find(|(k, _)| canon_key(k) == target)
        .map(|(_, v)| v)
}

pub(crate) fn remove_canon_keys(map: &mut Map<String, Value>, targets: &[&str]) -> Vec<String> {
    let matched: Vec<String> = map
        .keys()
        .filter(|k| targets.contains(&canon_key(k).as_str()))
        .cloned()
        .collect();
    for k in &matched {
        map.remove(k);
    }
    matched
}

fn has_nonempty_inline_pem_or_lines(v: &Value) -> bool {
    match v {
        Value::String(s) => !s.trim().is_empty(),
        Value::Array(items) => items
            .iter()
            .any(|item| item.as_str().is_some_and(|s| !s.trim().is_empty())),
        _ => false,
    }
}

pub(crate) fn strip_dns_url_ca_file(url: &mut url::Url) -> bool {
    if url.query().is_none() {
        return false;
    }
    let pairs: Vec<(String, String)> = url
        .query_pairs()
        .map(|(k, v)| (k.into_owned(), v.into_owned()))
        .collect();
    if !pairs.iter().any(|(k, _)| canon_key(k) == "ca-file") {
        return false;
    }
    let kept: Vec<(String, String)> = pairs
        .into_iter()
        .filter(|(k, _)| canon_key(k) != "ca-file")
        .collect();
    if kept.is_empty() {
        url.set_query(None);
    } else {
        let mut qp = url.query_pairs_mut();
        qp.clear();
        for (k, v) in kept {
            qp.append_pair(&k, &v);
        }
    }
    true
}

pub(crate) fn sanitize_tls_map(
    tls: &mut Map<String, Value>,
    is_inbound: bool,
    section: &str,
    label: &str,
    prefix: &str,
    warnings: &Warnings,
) -> (bool, bool) {
    let mut changed = false;
    let mut had_server_cert_paths = false;
    for k in remove_canon_keys(tls, TLS_FILE_KEYS) {
        if matches!(
            canon_key(&k).as_str(),
            "cert-file" | "key-file" | "certificate-path"
        ) {
            had_server_cert_paths = true;
        }
        warnings.push(format!(
            "subscription: {section} {label:?}: removed {prefix}.{k}"
        ));
        changed = true;
    }

    let has_client_cert =
        get_canon(tls, "client-cert").is_some_and(has_nonempty_inline_pem_or_lines);
    let has_client_key = get_canon(tls, "client-key").is_some_and(has_nonempty_inline_pem_or_lines);
    if has_client_cert != has_client_key {
        for k in remove_canon_keys(tls, &["client-cert", "client-key"]) {
            warnings.push(format!(
                "subscription: {section} {label:?}: removed unpaired {prefix}.{k}"
            ));
            changed = true;
        }
    }

    let mut saw_certs_field = false;
    let mut has_surviving_inline_cert = false;
    for (k, v) in tls.iter_mut() {
        if canon_key(k) != "certs" {
            continue;
        }
        saw_certs_field = true;
        if let Some(arr) = v.as_array_mut() {
            let before = arr.len();
            arr.retain_mut(|entry| {
                let Some(cert_obj) = entry.as_object_mut() else {
                    return false;
                };
                for ck in remove_canon_keys(
                    cert_obj,
                    &["cert-file", "key-file", "certificate-path", "key-path"],
                ) {
                    had_server_cert_paths = true;
                    warnings.push(format!(
                        "subscription: {section} {label:?}: removed {prefix}.certs.{ck}"
                    ));
                    changed = true;
                }
                let ok_cert =
                    get_canon(cert_obj, "cert").is_some_and(has_nonempty_inline_pem_or_lines);
                let ok_key =
                    get_canon(cert_obj, "key").is_some_and(has_nonempty_inline_pem_or_lines);
                ok_cert && ok_key
            });
            if arr.len() != before {
                changed = true;
            }
            if !arr.is_empty() {
                has_surviving_inline_cert = true;
            }
        }
    }

    let inbound_certs_depleted =
        is_inbound && !has_surviving_inline_cert && (saw_certs_field || had_server_cert_paths);
    (changed, inbound_certs_depleted)
}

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
        let has_root = |target: &str| root.keys().any(|k| canon_key(k) == target);
        if ["proxies", "proxy-groups", "proxy-providers", "rules"]
            .iter()
            .any(|key| has_root(key))
        {
            return Self::Clash;
        }
        let entry_has = |key: &str| {
            ["outbounds", "inbounds", "endpoints"]
                .iter()
                .any(|section| {
                    root.iter()
                        .filter(|(k, _)| canon_key(k) == *section)
                        .filter_map(|(_, v)| v.as_array())
                        .flatten()
                        .any(|item| {
                            item.as_object()
                                .is_some_and(|obj| obj.keys().any(|k| canon_key(k) == key))
                        })
                })
        };
        if root
            .iter()
            .any(|(k, v)| canon_key(k) == "routing" && v.is_object())
            || entry_has("protocol")
        {
            Self::Xray
        } else if root
            .iter()
            .any(|(k, v)| canon_key(k) == "route" && v.is_object())
            || has_root("endpoints")
            || (entry_has("type") && !entry_has("name"))
        {
            Self::SingBox
        } else if has_root("inbounds") || has_root("route") {
            Self::Calibox
        } else {
            Self::Clash
        }
    }

    /// Whether a mapping is already a calibox-core configuration.
    pub fn is_native(root: &Map<String, Value>) -> bool {
        let has_root = |target: &str| root.keys().any(|k| canon_key(k) == target);
        (has_root("inbounds") || has_root("route"))
            && !["proxies", "proxy-groups", "proxy-providers", "rules"]
                .iter()
                .any(|key| has_root(key))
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
    /// Whether subscription-only filtering altered a native configuration.
    pub sanitized: bool,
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

fn try_parse_naive_links(text: &str, warnings: &Warnings) -> Option<Result<Map<String, Value>>> {
    let lines: Vec<&str> = text
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .collect();
    if lines.is_empty()
        || !lines
            .iter()
            .all(|l| l.starts_with("naive+https://") || l.starts_with("naive+quic://"))
    {
        return None;
    }

    let mut proxies = Vec::new();
    for (idx, line) in lines.iter().enumerate() {
        let label = format!("naive-{}", idx + 1);
        let Ok(u) = url::Url::parse(line) else {
            warnings.push(format!("link #{}: skipped invalid NaiveProxy URL", idx + 1));
            continue;
        };
        let is_quic = u.scheme() == "naive+quic";
        let Some(host) = u
            .host_str()
            .map(|h| h.trim_matches(['[', ']']))
            .filter(|h| !h.is_empty())
        else {
            warnings.push(format!(
                "link #{}: skipped NaiveProxy link missing host",
                idx + 1
            ));
            continue;
        };
        let port = u.port().unwrap_or(443);
        if port == 0 {
            warnings.push(format!(
                "link #{}: skipped NaiveProxy link with invalid port 0",
                idx + 1
            ));
            continue;
        }
        let name = u
            .fragment()
            .map(rfc3986_percent_decode)
            .filter(|s| !s.trim().is_empty())
            .unwrap_or(label);

        let username = rfc3986_percent_decode(u.username());
        let password = u.password().map(rfc3986_percent_decode).unwrap_or_default();
        if username.is_empty() && !password.is_empty() {
            warnings.push(format!(
                "proxy {name:?} skipped: naive password requires username"
            ));
            continue;
        }
        if username.contains(':') {
            warnings.push(format!(
                "proxy {name:?} skipped: naive username cannot contain ':'"
            ));
            continue;
        }

        let mut proxy = Map::new();
        proxy.insert("name".to_owned(), Value::String(name.clone()));
        proxy.insert("type".to_owned(), Value::String("naive".to_owned()));
        proxy.insert("server".to_owned(), Value::String(host.to_owned()));
        proxy.insert("port".to_owned(), Value::from(port));
        if is_quic {
            proxy.insert("quic".to_owned(), Value::Bool(true));
        }
        if !username.is_empty() {
            proxy.insert("username".to_owned(), Value::String(username));
            if !password.is_empty() {
                proxy.insert("password".to_owned(), Value::String(password));
            }
        }

        let mut skip = false;
        for (k, v) in u.query_pairs() {
            let trimmed = v.trim();
            match k.as_ref() {
                "padding" => {
                    let b = match trimmed.to_ascii_lowercase().as_str() {
                        "true" | "1" => true,
                        "false" | "0" => false,
                        _ => {
                            warnings.push(format!(
                                "proxy {name:?} skipped: invalid naive padding {trimmed:?}"
                            ));
                            skip = true;
                            break;
                        }
                    };
                    proxy.insert("padding".to_owned(), Value::Bool(b));
                }
                "sni" | "peer" | "server-name" => {
                    if !trimmed.is_empty() {
                        proxy.insert("sni".to_owned(), Value::String(trimmed.to_owned()));
                    }
                }
                "insecure" | "allowInsecure" | "skip-cert-verify" => {
                    let b = matches!(trimmed.to_ascii_lowercase().as_str(), "1" | "true");
                    proxy.insert("skip-cert-verify".to_owned(), Value::Bool(b));
                }
                "insecure-concurrency" | "concurrency" => match trimmed.parse::<u64>() {
                    Ok(c) if c <= 64 => {
                        if c > 0 {
                            proxy.insert("insecure-concurrency".to_owned(), Value::from(c));
                        }
                    }
                    _ => {
                        warnings.push(format!(
                            "proxy {name:?} skipped: invalid naive insecure-concurrency {trimmed:?}"
                        ));
                        skip = true;
                        break;
                    }
                },
                "congestion-control" | "quic-congestion-control" => {
                    if !trimmed.is_empty() {
                        proxy.insert(
                            "quic-congestion-control".to_owned(),
                            Value::String(trimmed.to_owned()),
                        );
                    }
                }
                "uot" | "udp-over-tcp" => {
                    let b = !matches!(trimmed.to_ascii_lowercase().as_str(), "0" | "false");
                    proxy.insert("udp-over-tcp".to_owned(), Value::Bool(b));
                }
                "extra-headers" => {
                    if trimmed.starts_with('{') {
                        if let Ok(Value::Object(hdrs)) = serde_json::from_str::<Value>(trimmed) {
                            proxy.insert("extra-headers".to_owned(), Value::Object(hdrs));
                        }
                    } else {
                        let mut hdrs = Map::new();
                        for hdr_line in trimmed.lines() {
                            if let Some((hk, hv)) = hdr_line.split_once(':') {
                                let hk = hk.trim();
                                if !hk.is_empty() && !hk.starts_with(':') {
                                    hdrs.insert(hk.to_owned(), Value::String(hv.trim().to_owned()));
                                }
                            }
                        }
                        if !hdrs.is_empty() {
                            proxy.insert("extra-headers".to_owned(), Value::Object(hdrs));
                        }
                    }
                }
                "pin-sha256" => {
                    if !trimmed.is_empty() {
                        proxy.insert("pin-sha256".to_owned(), Value::String(trimmed.to_owned()));
                    }
                }
                "ech-config" => {
                    if !trimmed.is_empty() {
                        proxy.insert("ech-config".to_owned(), Value::String(trimmed.to_owned()));
                    }
                }
                _ => {}
            }
        }
        if !skip {
            proxies.push(Value::Object(proxy));
        }
    }

    if proxies.is_empty() {
        return Some(Err(anyhow::anyhow!("no valid NaiveProxy links found")));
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
            .or_else(|| try_parse_naive_links(text, &warnings))
    {
        let root = res?;
        let config = convert_clash(&root, opts, &warnings)?;
        return Ok(Conversion {
            format: Format::Clash,
            config,
            warnings: warnings.take(),
            sanitized: false,
        });
    }
    let doc = parse_document(text)?;
    let format = format.unwrap_or_else(|| Format::detect(&doc));
    let root = normalize_as(doc, format, &warnings)?;
    let (config, sanitized) = match format {
        Format::Calibox => {
            let mut root = root;
            if let Some(ver) = get_canon(&root, "version") {
                if ver.as_u64() == Some(1) {
                    remove_canon_keys(&mut root, &["version"]);
                } else if let Some(n) = ver.as_u64() {
                    bail!("unsupported configuration version {n}: expected version 1");
                }
            }
            let sanitized = sanitize_native_subscription(&mut root, &warnings);
            (root, sanitized)
        }
        _ => (convert_clash(&root, opts, &warnings)?, false),
    };
    Ok(Conversion {
        format,
        config,
        warnings: warnings.take(),
        sanitized,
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
