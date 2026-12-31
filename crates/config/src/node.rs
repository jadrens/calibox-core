use std::{
    borrow::Cow,
    net::SocketAddr,
    path::{Path, PathBuf},
};

use anyhow::{Context, Result, ensure};
use calibox_transport::ftcp::{FtcpMode, FtcpModes};
use serde::{Deserialize, de::DeserializeOwned};
use serde_json::{Map, Value};

use crate::{AdtpTransport, BindAddresses, Level, Network, Protocol, Role};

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
    pub(crate) options: Map<String, Value>,
}

// An explicit null must never widen the API allowlist or turn a proxy into a direct dial.
fn present<'de, D: serde::Deserializer<'de>, T: Deserialize<'de>>(
    d: D,
) -> std::result::Result<Option<T>, D::Error> {
    T::deserialize(d).map(Some)
}

fn value_enables_tls_or_reality(v: &Value) -> bool {
    match v {
        Value::Bool(b) => *b,
        Value::Object(map) => map
            .get("enable")
            .or_else(|| map.get("enabled"))
            .and_then(Value::as_bool)
            .unwrap_or(true),
        _ => false,
    }
}

fn is_tls_or_reality_name(name: &str) -> bool {
    matches!(
        name.trim().to_ascii_lowercase().as_str(),
        "tls" | "wss" | "reality" | "xtls"
    )
}

fn security_value_is_tls_or_reality(v: &Value) -> bool {
    match v {
        Value::String(s) => is_tls_or_reality_name(s),
        Value::Object(map) => map
            .get("type")
            .and_then(Value::as_str)
            .is_some_and(is_tls_or_reality_name),
        _ => false,
    }
}

fn tcp_congestion_value_active(v: &Value) -> bool {
    match v {
        Value::String(s) => {
            let norm = s.trim().to_ascii_lowercase();
            !norm.is_empty() && !matches!(norm.as_str(), "system" | "default" | "none")
        }
        Value::Object(map) => match map.get("algorithm").and_then(Value::as_str) {
            Some(alg) => {
                let norm = alg.trim().to_ascii_lowercase();
                !norm.is_empty() && !matches!(norm.as_str(), "system" | "default" | "none")
            }
            // In `crates/dirtls/src/config.rs`, `TcpCongestionConfig::default()` defaults to `bbr`.
            None => true,
        },
        _ => false,
    }
}

fn tcp_congestion_value_requires_ebpf(v: &Value) -> bool {
    if !tcp_congestion_value_active(v) {
        return false;
    }
    match v {
        Value::String(s) => {
            let norm = s.trim().to_ascii_lowercase();
            matches!(norm.as_str(), "bbr" | "brutal")
                || norm.starts_with("cb_")
                || norm.contains("ebpf")
        }
        Value::Object(map) => {
            let alg = map
                .get("algorithm")
                .and_then(Value::as_str)
                .map(|s| s.trim().to_ascii_lowercase());
            let prefer = map
                .get("prefer")
                .and_then(Value::as_str)
                .map(|s| s.trim().to_ascii_lowercase());
            match prefer.as_deref() {
                Some("kernel") => false,
                Some("ebpf") => true,
                // Default `prefer` in `crates/dirtls/src/config.rs` is `ebpf`, and default `algorithm` is `bbr`.
                _ => match alg.as_deref() {
                    None | Some("bbr" | "brutal") => true,
                    Some(other) => other.starts_with("cb_") || other.contains("ebpf"),
                },
            }
        }
        _ => false,
    }
}

/// The settings in `transport.config` that belong to one mode of `adtp-ftcp`.
const FTCP_MODE_KEYS: &[(&str, FtcpMode)] = &[
    ("driver-type", FtcpMode::Driver),
    ("driver-iface", FtcpMode::Driver),
    ("ebpf-object", FtcpMode::Driver),
    ("tun-name", FtcpMode::Tun),
    ("tun-ip", FtcpMode::Tun),
];

const HTTP_TARGET_KEYS: &[&str] = &[
    "dest",
    "host",
    "cert-file",
    "key-file",
    "cert",
    "key",
    "alpn",
];

fn validate_http_target_value(raw: &Value, label: &str) -> Result<()> {
    let obj = raw
        .as_object()
        .with_context(|| format!("{label} must be a mapping"))?;
    for key in obj.keys() {
        ensure!(
            HTTP_TARGET_KEYS.contains(&key.as_str()),
            "unknown field '{key}' in {label}"
        );
    }
    let dest_val = obj
        .get("dest")
        .filter(|v| !v.is_null())
        .with_context(|| format!("{label} requires dest"))?;
    let dest_owned;
    let dest = match dest_val {
        Value::String(s) => s.trim(),
        Value::Number(n) => {
            let port = n
                .as_u64()
                .and_then(|v| u16::try_from(v).ok())
                .with_context(|| format!("invalid {label}.dest port '{n}'"))?;
            dest_owned = port.to_string();
            dest_owned.as_str()
        }
        _ => anyhow::bail!("{label}.dest must be a string or port number"),
    };
    ensure!(!dest.is_empty(), "{label} requires dest");
    let valid_dest = if cfg!(unix) && dest.starts_with('/') {
        true
    } else if let Ok(port) = dest.parse::<u16>() {
        port > 0
    } else if let Some((host, port)) = dest.rsplit_once(':') {
        let host_ok = match host.strip_prefix('[').and_then(|h| h.strip_suffix(']')) {
            Some(v6) => v6.parse::<std::net::Ipv6Addr>().is_ok(),
            None => !host.is_empty() && !host.contains([':', '[', ']', ' ']),
        };
        host_ok && port.parse::<u16>().is_ok_and(|p| p > 0)
    } else {
        false
    };
    ensure!(valid_dest, "invalid {label}.dest '{dest}'");

    if let Some(host_val) = obj.get("host").filter(|v| !v.is_null()) {
        let host = host_val
            .as_str()
            .with_context(|| format!("{label}.host must be a string"))?;
        ensure!(!host.trim().is_empty(), "{label} host cannot be empty");
    }

    let check_pem_source = |file_key: &str, inline_key: &str, kind: &str| -> Result<()> {
        let file = obj.get(file_key).filter(|v| !v.is_null());
        let inline = obj.get(inline_key).filter(|v| !v.is_null());
        match (file, inline) {
            (Some(f), None) => {
                let path = f
                    .as_str()
                    .with_context(|| format!("{label}.{file_key} must be a string"))?;
                ensure!(
                    !path.trim().is_empty(),
                    "{label}.{file_key} cannot be empty"
                );
                Ok(())
            }
            (None, Some(lines)) => {
                let arr = lines
                    .as_array()
                    .with_context(|| format!("{label}.{inline_key} must be a list of PEM lines"))?;
                ensure!(
                    !arr.is_empty() && arr.iter().all(|l| l.is_string()),
                    "{label}.{inline_key} must be a non-empty list of PEM lines"
                );
                Ok(())
            }
            _ => anyhow::bail!(
                "expected exactly one {label} {kind} source ({file_key} or {inline_key})"
            ),
        }
    };
    check_pem_source("cert-file", "cert", "certificate")?;
    check_pem_source("key-file", "key", "private key")?;

    if let Some(alpn_val) = obj.get("alpn").filter(|v| !v.is_null()) {
        let list = alpn_val
            .as_array()
            .with_context(|| format!("{label}.alpn must be a list"))?;
        ensure!(!list.is_empty(), "{label}.alpn cannot be empty");
        for item in list {
            let proto = item
                .as_str()
                .with_context(|| format!("{label}.alpn entries must be strings"))?;
            ensure!(
                matches!(proto, "h2" | "http/1.1"),
                "http-target alpn supports only h2 and http/1.1"
            );
        }
    }
    Ok(())
}

impl Node {
    pub fn protocol(&self) -> Option<&'static Protocol> {
        Protocol::find(&self.kind)
    }

    pub fn role(&self) -> Role {
        self.protocol().map_or(Role::Proxy, |p| p.role)
    }

    /// Whether the protocol itself runs over UDP, so that a dialer must support it.
    pub fn runs_over_udp(&self) -> bool {
        if self.kind == "sudoku" {
            return self
                .options
                .get("udp-mode")
                .and_then(Value::as_str)
                .is_some_and(|m| m.trim().eq_ignore_ascii_case("force"));
        }
        if self.kind == "naive" {
            return self
                .options
                .get("quic")
                .and_then(Value::as_bool)
                .unwrap_or(false);
        }
        self.protocol().is_some_and(|p| p.network == Network::Udp)
    }

    /// Whether a listener of this node occupies TCP and UDP ports.
    pub fn listen_networks(&self) -> (bool, bool) {
        if let Some(adtp) = self.adtp_transport() {
            // The driver needs the UDP port too. `auto` goes without it if that port is taken.
            let driver = !adtp.tls
                && matches!(
                    self.ftcp_modes(),
                    Ok(Some(FtcpModes::List(modes))) if modes.contains(&FtcpMode::Driver)
                );
            return (adtp.fake_tcp, !adtp.fake_tcp || driver);
        }
        if self.kind == "tsubasa" {
            return match self.tsubasa_transport().ok().flatten() {
                Some("faketcp") => (true, false),
                Some("auto") => (true, true),
                _ => (false, true),
            };
        }
        if self.kind == "sudoku" {
            return match self
                .options
                .get("udp-mode")
                .and_then(Value::as_str)
                .map(str::trim)
            {
                Some(m) if m.eq_ignore_ascii_case("off") => (true, false),
                Some(m) if m.eq_ignore_ascii_case("force") => (false, true),
                _ => (true, true),
            };
        }
        if self.kind == "naive" {
            return match self.options.get("network") {
                Some(Value::String(s)) => {
                    let norm = s.trim();
                    (
                        norm.eq_ignore_ascii_case("tcp"),
                        norm.eq_ignore_ascii_case("udp"),
                    )
                }
                Some(Value::Array(items)) => {
                    let mut tcp = false;
                    let mut udp = false;
                    for item in items.iter().filter_map(Value::as_str) {
                        let norm = item.trim();
                        if norm.eq_ignore_ascii_case("tcp") {
                            tcp = true;
                        } else if norm.eq_ignore_ascii_case("udp") {
                            udp = true;
                        }
                    }
                    (tcp, udp)
                }
                _ if self.options.get("tls").is_some_and(|v| !v.is_null()) => (true, true),
                _ => (true, false),
            };
        }
        match self.protocol().map_or(Network::Tcp, |p| p.network) {
            Network::Tcp => (true, false),
            Network::Udp => (false, true),
            Network::Both => (self.enabled("allow-tcp"), self.enabled("allow-udp")),
        }
    }

    fn enabled(&self, key: &str) -> bool {
        let value = self.options.get(key).and_then(Value::as_bool);
        value.unwrap_or(true)
    }

    /// Returns where a Tailscale outbound keeps its identity, by default a folder with its name.
    pub fn resolve_state_dir(&mut self, data_dir: Option<&Path>) -> Result<PathBuf> {
        if let Some(dir) = self.options.get("state-dir") {
            return Ok(dir.as_str().context("state-dir must be a path")?.into());
        }
        // Names may have characters that a path cannot have.
        let name: String = (self.name.chars())
            .map(|c| {
                if c.is_alphanumeric() || "-_".contains(c) {
                    c
                } else {
                    '_'
                }
            })
            .collect();
        let dir = data_dir
            .unwrap_or(Path::new("."))
            .join("tailscale")
            .join(name);
        let text = dir.to_str().context("invalid data-dir")?;
        self.options.insert("state-dir".into(), text.into());
        Ok(dir)
    }

    /// The traffic that this node can carry as an outbound.
    pub fn level(&self) -> Level {
        if self.kind == "naive" {
            let uot_off = match self.options.get("udp-over-tcp") {
                Some(Value::Bool(false)) => true,
                Some(Value::Object(map)) => {
                    map.get("enabled")
                        .or_else(|| map.get("enable"))
                        .and_then(Value::as_bool)
                        == Some(false)
                }
                _ => false,
            };
            if uot_off {
                return Level::L4T;
            }
        }
        match self.protocol() {
            Some(p) if !p.optional_udp || self.enabled("allow-udp") => p.level,
            _ => Level::L4T,
        }
    }

    pub fn udp_enabled(&self) -> bool {
        self.level() >= Level::L4UT
    }

    pub fn option(&self, key: &str) -> Option<&Value> {
        self.options.get(key)
    }

    /// The ports a Hysteria 2 node hops between.
    pub fn hop_ports(&self) -> Option<&str> {
        self.options.get("ext")?.get("hop-ports")?.as_str()
    }

    pub fn transport_type(&self) -> Option<&str> {
        self.options
            .get("transport")
            .and_then(Value::as_object)
            .and_then(|t| t.get("type"))
            .and_then(Value::as_str)
    }

    /// What the protocol runs over, for the dashboard. `None` if the protocol leaves no choice.
    pub fn transport_name(&self) -> Option<Cow<'_, str>> {
        let quic = self.option("quic").and_then(Value::as_bool) == Some(true);
        match self.kind.as_str() {
            // Its label is the same as that of `http`.
            "https" => Some("tls".into()),
            "naive" if quic => Some("quic".into()),
            "tsubasa" => {
                let transport = self.tsubasa_transport().ok()??;
                Some(match self.tsubasa_look() {
                    None | Some("none") => transport.into(),
                    Some(look) => format!("{transport}-{look}").into(),
                })
            }
            _ if self.uses_dirtls() => Some("dirtls".into()),
            _ if self.protocol().is_some_and(|p| p.adtp) => {
                Some(self.transport_type().unwrap_or("tcp").into())
            }
            _ => None,
        }
    }

    pub fn adtp_transport(&self) -> Option<&'static AdtpTransport> {
        self.protocol().filter(|p| p.adtp)?;
        AdtpTransport::find(self.transport_type()?)
    }

    pub fn uses_adtp_transport(&self) -> bool {
        self.adtp_transport().is_some()
    }

    /// Returns the configured `transport` string (`"udp"`, `"faketcp"`, or `"auto"`) for a
    /// `tsubasa` node, or `Ok(None)` for all other protocols.
    pub fn tsubasa_transport(&self) -> Result<Option<&str>> {
        if self.kind != "tsubasa" {
            return Ok(None);
        }
        match self.options.get("transport") {
            None => Ok(Some("udp")),
            Some(Value::String(s)) if matches!(s.as_str(), "udp" | "faketcp" | "auto") => {
                Ok(Some(s.as_str()))
            }
            Some(_) => anyhow::bail!(
                "tsubasa '{}' transport must be 'udp', 'faketcp', or 'auto'",
                self.name
            ),
        }
    }

    pub fn tsubasa_look(&self) -> Option<&str> {
        if self.kind != "tsubasa" {
            return None;
        }
        self.options.get("look").and_then(Value::as_str)
    }

    pub(crate) fn validate_tsubasa(&self, inbound: bool) -> Result<()> {
        let Some(transport) = self.tsubasa_transport()? else {
            return Ok(());
        };
        if self.tsubasa_look() == Some("tls") {
            if inbound {
                ensure!(
                    transport != "udp",
                    "tsubasa inbound '{}' look 'tls' requires transport 'faketcp' or 'auto'",
                    self.name
                );
            } else {
                ensure!(
                    transport == "faketcp",
                    "tsubasa outbound '{}' look 'tls' requires transport 'faketcp'",
                    self.name
                );
            }
        }
        let has_http_target = self
            .options
            .get("http-target")
            .is_some_and(|v| !v.is_null());
        if inbound {
            if let Some(http) = self.options.get("http-target").filter(|v| !v.is_null()) {
                let has_look_site = self.options.get("look-site").is_some_and(|v| !v.is_null());
                ensure!(
                    !has_look_site,
                    "tsubasa inbound '{}' look-site and http-target are mutually exclusive",
                    self.name
                );
                let look = self.tsubasa_look().unwrap_or("none");
                ensure!(
                    matches!(look, "quic" | "tls"),
                    "tsubasa inbound '{}' http-target requires look 'quic' or 'tls'",
                    self.name
                );
                validate_http_target_value(http, "http-target")?;
            }
            #[cfg(not(target_os = "linux"))]
            ensure!(
                transport == "udp",
                "tsubasa inbound '{}' transport '{}' is only supported on Linux",
                self.name,
                transport
            );
        } else {
            ensure!(
                !has_http_target,
                "tsubasa outbound '{}' cannot set server-only field 'http-target'",
                self.name
            );
            ensure!(
                self.dialer_proxy.is_none(),
                "tsubasa outbound '{}' does not support dialer-proxy",
                self.name
            );
            #[cfg(not(any(target_os = "linux", all(windows, target_arch = "x86_64"))))]
            ensure!(
                transport != "faketcp",
                "tsubasa outbound '{}' transport 'faketcp' is only supported on Linux and Windows x86_64",
                self.name
            );
        }
        let _ = transport;
        Ok(())
    }

    pub fn set_tsubasa_transport_udp(&mut self) -> bool {
        if self.kind != "tsubasa" {
            return false;
        }
        self.options
            .insert("transport".into(), Value::String("udp".into()));
        if self.tsubasa_look() == Some("tls") {
            self.options
                .insert("look".into(), Value::String("quic".into()));
        }
        true
    }

    fn transport_config(&self) -> Option<&Map<String, Value>> {
        self.options.get("transport")?.get("config")?.as_object()
    }

    /// How `adtp-ftcp` or `adtp-ftcp-tls` may make its Fake-TCP. `None` for all other transports.
    pub fn ftcp_modes(&self) -> Result<Option<FtcpModes>> {
        if self.adtp_transport().is_none_or(|t| !t.fake_tcp) {
            return Ok(None);
        }
        match self.transport_config().and_then(|c| c.get("ftcp-mode")) {
            None => Ok(Some(FtcpModes::Auto)),
            Some(modes) => Ok(Some(FtcpModes::deserialize(modes)?)),
        }
    }

    pub fn is_adtp_ftcp_tls(&self) -> bool {
        self.adtp_transport().is_some_and(|t| t.tls)
    }

    /// Leaves only `modes`, and drops the settings of those that it takes away.
    pub(crate) fn keep_ftcp_modes(&mut self, modes: &[FtcpMode]) {
        let Some(Value::Object(transport)) = self.options.get_mut("transport") else {
            return;
        };
        let config = transport
            .entry("config")
            .or_insert_with(|| Value::Object(Map::new()));
        if let Value::Object(config) = config {
            for &(key, mode) in FTCP_MODE_KEYS {
                if !modes.contains(&mode) {
                    config.remove(key);
                }
            }
            let names = modes.iter().map(|m| m.name().into()).collect();
            config.insert("ftcp-mode".into(), Value::Array(names));
        }
    }

    /// Settings of a mode that will never be used are mistakes.
    pub(crate) fn validate_ftcp_modes(&self, inbound: bool) -> Result<()> {
        if let Some(adtp) = self.adtp_transport()
            && let Some(config) = self.transport_config()
        {
            if config.contains_key("look") {
                anyhow::bail!(
                    "{} '{}' unknown field 'look' in transport.config; use transport.type 'adtp-ftcp-tls' instead",
                    adtp.name,
                    self.name
                );
            }
            let set = |key: &str| config.get(key).is_some_and(|v| !v.is_null());
            if inbound {
                if let Some(http) = config.get("http-target").filter(|v| !v.is_null()) {
                    ensure!(
                        matches!(adtp.name, "adtp-udp-quic" | "adtp-ftcp-tls"),
                        "{} '{}' does not accept 'http-target' (use 'adtp-ftcp-tls' or 'adtp-udp-quic')",
                        adtp.name,
                        self.name
                    );
                    ensure!(
                        !set("target"),
                        "transport.config.target and transport.config.http-target are mutually exclusive"
                    );
                    validate_http_target_value(http, "transport.config.http-target")?;
                }
            } else {
                ensure!(
                    !set("http-target"),
                    "{} outbound '{}' cannot set server-only field 'http-target'",
                    adtp.name,
                    self.name
                );
                if adtp.name == "adtp-udp-quic" {
                    ensure!(
                        !set("target"),
                        "adtp-udp-quic outbound '{}' cannot set server-only field 'target'",
                        self.name
                    );
                }
            }
        }
        let Some(modes) = self.ftcp_modes()? else {
            return Ok(());
        };
        let is_tls = self.is_adtp_ftcp_tls();
        let Some(config) = self.transport_config() else {
            ensure!(
                !is_tls,
                "adtp-ftcp-tls '{}' requires encrypted cipher and {}",
                self.name,
                if inbound {
                    "target or http-target"
                } else {
                    "sni"
                }
            );
            return Ok(());
        };
        let set = |key: &str| config.get(key).is_some_and(|v| !v.is_null());
        for &(key, mode) in FTCP_MODE_KEYS {
            ensure!(
                !set(key) || modes.contains(mode),
                "{key} needs an ftcp-mode that can be {mode}"
            );
        }
        if is_tls {
            let cipher = config.get("cipher").and_then(Value::as_str);
            ensure!(
                cipher.is_some_and(|c| !c.trim().eq_ignore_ascii_case("none")),
                "adtp-ftcp-tls '{}' requires an encrypted cipher (not 'none')",
                self.name
            );
            let tfo_on = match config.get("tfo") {
                Some(Value::Bool(b)) => *b,
                Some(Value::String(s)) => s.trim().eq_ignore_ascii_case("auto"),
                _ => false,
            };
            ensure!(
                !tfo_on,
                "adtp-ftcp-tls '{}' does not support tfo",
                self.name
            );
            ensure!(
                config.get("allow-udp-fallback") != Some(&Value::Bool(true)),
                "adtp-ftcp-tls '{}' does not support allow-udp-fallback",
                self.name
            );
            if inbound {
                ensure!(
                    modes == FtcpModes::Auto || modes.is_only(FtcpMode::Raw),
                    "adtp-ftcp-tls inbound '{}' only supports ftcp-mode 'raw'",
                    self.name
                );
                for &(key, _) in FTCP_MODE_KEYS {
                    ensure!(
                        !set(key),
                        "adtp-ftcp-tls inbound '{}' does not support {key} (only ftcp-mode 'raw')",
                        self.name
                    );
                }
                ensure!(
                    !set("sni"),
                    "adtp-ftcp-tls inbound '{}' cannot set client-only field 'sni'",
                    self.name
                );
                let target_ok = config
                    .get("target")
                    .and_then(Value::as_str)
                    .is_some_and(|s| !s.trim().is_empty());
                let http_target_ok = set("http-target");
                ensure!(
                    target_ok || http_target_ok,
                    "adtp-ftcp-tls inbound '{}' requires 'target' or 'http-target'",
                    self.name
                );
            } else {
                ensure!(
                    !set("target"),
                    "adtp-ftcp-tls outbound '{}' cannot set server-only field 'target'",
                    self.name
                );
                let sni_ok = config
                    .get("sni")
                    .and_then(Value::as_str)
                    .is_some_and(|s| !s.trim().is_empty());
                ensure!(
                    sni_ok,
                    "adtp-ftcp-tls outbound '{}' requires 'sni'",
                    self.name
                );
            }
        } else {
            ensure!(
                config.get("allow-udp-fallback") != Some(&Value::Bool(true))
                    || modes.is_only(FtcpMode::Driver),
                "allow-udp-fallback needs ftcp-mode: driver"
            );
            ensure!(
                !set("sni"),
                "adtp-ftcp '{}' does not accept 'sni' (use 'adtp-ftcp-tls' or 'adtp-udp-quic')",
                self.name
            );
            ensure!(
                !set("target"),
                "adtp-ftcp '{}' does not accept 'target' (use 'adtp-ftcp-tls' or 'adtp-udp-quic')",
                self.name
            );
        }
        Ok(())
    }

    pub fn uses_external_sip003_transport(&self) -> bool {
        self.transport_type() == Some("tcp-plug-sip003")
    }

    pub fn set_transport_adtp_udp(&mut self) -> bool {
        let Some(Value::Object(transport)) = self.options.get_mut("transport") else {
            return false;
        };
        transport.insert("type".into(), Value::String("adtp-udp".into()));
        if let Some(Value::Object(cfg)) = transport.get_mut("config") {
            for (key, _) in FTCP_MODE_KEYS {
                cfg.remove(*key);
            }
            for key in [
                "ftcp-mode",
                "tfo",
                "allow-udp-fallback",
                "sni",
                "fingerprint",
                "fill-holes",
                "target",
                "http-target",
            ] {
                cfg.remove(key);
            }
        }
        true
    }

    pub fn set_transport_tcp(&mut self) -> bool {
        if self.adtp_transport().is_none() {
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
        self.options.insert("port".into(), Value::from(port));
        true
    }

    pub fn set_server_host_if_missing(&mut self, host: &str) -> bool {
        let trimmed = host.trim();
        if trimmed.is_empty() {
            return false;
        }
        let has_server = self
            .options
            .get("server")
            .and_then(Value::as_str)
            .is_some_and(|s| !s.trim().is_empty());
        if has_server {
            return false;
        }
        self.options
            .insert("server".into(), Value::String(trimmed.to_owned()));
        true
    }

    /// Returns `true` if the node has outer TLS or REALITY protection that does
    /// not depend on ADTP's `transport.config` (which `set_transport_tcp()` drops).
    pub fn has_outer_tls_or_reality(&self) -> bool {
        if self
            .options
            .get("tls")
            .is_some_and(value_enables_tls_or_reality)
        {
            return true;
        }
        if self
            .options
            .get("reality")
            .or_else(|| self.options.get("reality-opts"))
            .is_some_and(value_enables_tls_or_reality)
        {
            return true;
        }
        if self
            .options
            .get("security")
            .is_some_and(security_value_is_tls_or_reality)
        {
            return true;
        }
        if let Some(transport) = self.options.get("transport").and_then(Value::as_object) {
            let ttype = transport
                .get("type")
                .and_then(Value::as_str)
                .map(|s| s.trim().to_ascii_lowercase());
            if ttype.as_deref().and_then(AdtpTransport::find).is_some() {
                return false;
            }
            if ttype.as_deref().is_some_and(is_tls_or_reality_name) {
                return true;
            }
            if let Some(cfg) = transport.get("config").and_then(Value::as_object) {
                if cfg.get("tls").is_some_and(value_enables_tls_or_reality) {
                    return true;
                }
                if cfg
                    .get("reality")
                    .or_else(|| cfg.get("reality-opts"))
                    .is_some_and(value_enables_tls_or_reality)
                {
                    return true;
                }
                if cfg
                    .get("security")
                    .is_some_and(security_value_is_tls_or_reality)
                {
                    return true;
                }
            }
        }
        false
    }

    /// Returns `true` if the node has transport-layer (outer TLS/REALITY) or
    /// protocol-layer encryption that remains active after dropping ADTP.
    pub fn has_transport_or_protocol_encryption(&self) -> bool {
        let encrypts = self.protocol().map(|p| p.encrypts);
        self.has_outer_tls_or_reality() || encrypts.is_some_and(|f| f(&self.options))
    }

    /// Returns `true` if a non-system TCP congestion control configuration is
    /// active at top-level `tcp-congestion` or `transport.config.tcp-congestion`
    /// (including DirTLS's built-in BBR default when omitted).
    pub fn has_tcp_congestion(&self) -> bool {
        if self
            .options
            .get("tcp-congestion")
            .is_some_and(tcp_congestion_value_active)
        {
            return true;
        }
        match self.transport_tcp_congestion() {
            Some(v) => tcp_congestion_value_active(v),
            None => self.uses_dirtls(),
        }
    }

    /// Returns `true` if top-level `tcp-congestion` or `transport.config.tcp-congestion`
    /// selects an eBPF-backed congestion control implementation (including by default).
    pub fn tcp_congestion_requires_ebpf(&self) -> bool {
        if self
            .options
            .get("tcp-congestion")
            .is_some_and(tcp_congestion_value_requires_ebpf)
        {
            return true;
        }
        match self.transport_tcp_congestion() {
            Some(v) => tcp_congestion_value_requires_ebpf(v),
            None => self.uses_dirtls(),
        }
    }

    /// Whether connections of this node ask for eBPF congestion control first, also by default.
    pub fn uses_ebpf_congestion(&self) -> bool {
        self.tcp_congestion_requires_ebpf()
    }

    /// Whether this node is a DirTLS node whose `tcp-congestion` equals the built-in DirTLS
    /// default (whether omitted or explicitly written out with those default values).
    pub fn has_default_dirtls_tcp_congestion(&self) -> bool {
        if !self.uses_dirtls()
            || self
                .options
                .get("tcp-congestion")
                .is_some_and(|v| !v.is_null())
        {
            return false;
        }
        let Some(val) = self.transport_tcp_congestion() else {
            return true;
        };
        let default_cc = calibox_transport::net::TcpCongestionConfig::default()
            .resolve()
            .ok()
            .flatten();
        serde_json::from_value::<calibox_transport::net::TcpCongestionConfig>(val.clone())
            .ok()
            .and_then(|cfg| cfg.resolve().ok().flatten())
            .is_some_and(|cc| Some(cc) == default_cc)
    }

    fn transport_tcp_congestion(&self) -> Option<&Value> {
        self.options
            .get("transport")?
            .get("config")?
            .get("tcp-congestion")
            .filter(|v| !v.is_null())
    }

    /// Whether VLESS REALITY has the DirTLS extension enabled.
    fn uses_dirtls(&self) -> bool {
        self.kind == "vless"
            && self.transport_type() == Some("reality")
            && self
                .options
                .get("transport")
                .and_then(|t| t.get("config")?.get("ext")?.get("dirtls")?.get("enable"))
                .and_then(Value::as_bool)
                == Some(true)
    }

    /// Clears active TCP congestion control configuration at top-level
    /// `tcp-congestion` and/or `transport.config.tcp-congestion`, returning `true`
    /// if any active configuration was cleared.
    pub fn clear_tcp_congestion(&mut self) -> bool {
        let mut cleared = false;
        if self
            .options
            .get("tcp-congestion")
            .is_some_and(tcp_congestion_value_active)
        {
            self.options.remove("tcp-congestion");
            cleared = true;
        }
        let is_dirtls_splice = self.uses_dirtls();
        if let Some(cfg) = self
            .options
            .get_mut("transport")
            .and_then(Value::as_object_mut)
            .and_then(|t| t.get_mut("config"))
            .and_then(Value::as_object_mut)
        {
            let active = match cfg.get("tcp-congestion").filter(|v| !v.is_null()) {
                Some(v) => tcp_congestion_value_active(v),
                None => is_dirtls_splice,
            };
            if active {
                if is_dirtls_splice {
                    // DirTLS defaults `None` to BBR eBPF; override explicitly to `system`.
                    cfg.insert(
                        "tcp-congestion".into(),
                        serde_json::json!({ "algorithm": "system" }),
                    );
                } else {
                    cfg.remove("tcp-congestion");
                }
                cleared = true;
            }
        }
        cleared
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
        if self.protocol().is_some_and(|p| p.local_proxy) {
            fields.insert("type".into(), Value::String(self.kind.clone()));
        }
        serde_json::from_value(Value::Object(fields)).map_err(|error| {
            let field = wrong_field(&error.to_string()).unwrap_or_default();
            anyhow::anyhow!("invalid {} settings for {}{field}", self.kind, self.name)
        })
    }

    /// Decodes and strips one top-level option before decoding the remaining node fields.
    pub fn decode_with_option<T: DeserializeOwned, U: DeserializeOwned>(
        &self,
        key: &str,
    ) -> Result<(T, Option<U>)> {
        let mut copy = self.clone();
        let extra = copy
            .options
            .remove(key)
            .filter(|v| !v.is_null())
            .map(serde_json::from_value::<U>)
            .transpose()
            .map_err(|error| {
                let field = wrong_field(&error.to_string()).unwrap_or_default();
                anyhow::anyhow!(
                    "invalid {} {key} settings for {}{field}",
                    self.kind,
                    self.name
                )
            })?;
        Ok((copy.decode()?, extra))
    }
}

/// Names the field that is unknown or missing. The rest of the message can contain a password.
fn wrong_field(error: &str) -> Option<String> {
    ["unknown field", "missing field"].iter().find_map(|kind| {
        let rest = error.strip_prefix(kind)?.strip_prefix(" `")?;
        Some(format!(": {kind} {}", rest.split_once('`')?.0))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_wrong_fields_but_no_values() {
        #[derive(Debug, serde::Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Settings {
            #[allow(dead_code)]
            port: u16,
        }
        for (settings, message) in [
            (r#"{"port":1,"prot":2}"#, Some(": unknown field prot")),
            ("{}", Some(": missing field port")),
            (r#"{"port":"secret"}"#, None),
        ] {
            let error = serde_json::from_str::<Value>(settings)
                .and_then(serde_json::from_value::<Settings>)
                .unwrap_err();
            assert_eq!(wrong_field(&error.to_string()).as_deref(), message);
        }
    }
}
