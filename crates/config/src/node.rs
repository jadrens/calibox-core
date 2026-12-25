use std::{
    net::SocketAddr,
    path::{Path, PathBuf},
};

use anyhow::{Context, Result};
use serde::{Deserialize, de::DeserializeOwned};
use serde_json::{Map, Value};

use crate::BindAddresses;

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
        "tls" | "wss" | "reality" | "reality-vision" | "dirtls-reality-vision" | "xtls"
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

impl Node {
    /// Whether the protocol itself runs over UDP, so that a dialer must support it.
    pub fn runs_over_udp(&self) -> bool {
        matches!(self.kind.as_str(), "hy2" | "wireguard")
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

    pub fn udp_enabled(&self) -> bool {
        match self.kind.as_str() {
            "direct" | "direct-lab" | "socks5" | "mixed" => true,
            "tproxy" | "vless" | "hy2" | "wireguard" | "tailscale" | "ss" | "ss2022" => self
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

    /// The ports a Hysteria 2 node hops between.
    pub fn hop_ports(&self) -> Option<&str> {
        let quic = self.options.get("quic").filter(|_| self.kind == "hy2")?;
        quic.get("hop-ports").and_then(Value::as_str)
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
            Some(
                t @ ("adtp-udp" | "adtp-udp-obfs" | "adtp-udp-quic" | "adtp-ftcp-driver"
                | "adtp-ftcp-tun" | "adtp-ftcp-raw"),
            ) => Some(t),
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
                "driver-type",
                "driver-iface",
                "ebpf-object",
                "tun-name",
                "tun-ip",
                "enable-tfo",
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
            if matches!(
                ttype.as_deref(),
                Some(
                    "adtp-udp"
                        | "adtp-udp-obfs"
                        | "adtp-udp-quic"
                        | "adtp-ftcp-driver"
                        | "adtp-ftcp-tun"
                        | "adtp-ftcp-raw"
                )
            ) {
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
        if self.has_outer_tls_or_reality() {
            return true;
        }
        match self.kind.trim().to_ascii_lowercase().as_str() {
            "ss" | "shadowsocks" | "ss2022" => self
                .options
                .get("cipher")
                .or_else(|| self.options.get("method"))
                .and_then(Value::as_str)
                .is_some_and(|c| {
                    let norm = c.trim().to_ascii_lowercase();
                    !norm.is_empty()
                        && !matches!(norm.as_str(), "none" | "plain" | "2022-blake3-none")
                }),
            "trojan" | "anytls" | "hy2" | "hysteria2" | "wireguard" | "tailscale" => true,
            "vmess" => match self
                .options
                .get("cipher")
                .or_else(|| self.options.get("security"))
                .and_then(Value::as_str)
            {
                Some(c) => {
                    let norm = c.trim().to_ascii_lowercase();
                    !norm.is_empty() && !matches!(norm.as_str(), "none" | "zero")
                }
                None => true,
            },
            "vless" => self
                .options
                .get("encryption")
                .and_then(Value::as_str)
                .is_some_and(|enc| {
                    let norm = enc.trim();
                    !norm.is_empty() && !norm.eq_ignore_ascii_case("none")
                }),
            _ => false,
        }
    }

    /// Returns `true` if a non-system TCP congestion control configuration is
    /// present at top-level `tcp-congestion` or `transport.config.tcp-congestion`.
    pub fn has_tcp_congestion(&self) -> bool {
        if self
            .options
            .get("tcp-congestion")
            .is_some_and(tcp_congestion_value_active)
        {
            return true;
        }
        self.options
            .get("transport")
            .and_then(Value::as_object)
            .and_then(|t| t.get("config"))
            .and_then(Value::as_object)
            .and_then(|c| c.get("tcp-congestion"))
            .is_some_and(tcp_congestion_value_active)
    }

    /// Returns `true` if top-level `tcp-congestion` or `transport.config.tcp-congestion`
    /// selects an eBPF-backed congestion control implementation.
    pub fn tcp_congestion_requires_ebpf(&self) -> bool {
        if self
            .options
            .get("tcp-congestion")
            .is_some_and(tcp_congestion_value_requires_ebpf)
        {
            return true;
        }
        self.options
            .get("transport")
            .and_then(Value::as_object)
            .and_then(|t| t.get("config"))
            .and_then(Value::as_object)
            .and_then(|c| c.get("tcp-congestion"))
            .is_some_and(tcp_congestion_value_requires_ebpf)
    }

    /// Whether connections of this node ask for eBPF congestion control first, also by default.
    pub fn uses_ebpf_congestion(&self) -> bool {
        let transport = self.options.get("transport");
        self.tcp_congestion_requires_ebpf()
            || transport
                .and_then(|t| t.get("type"))
                .and_then(Value::as_str)
                == Some("dirtls-reality-vision")
                && transport
                    .and_then(|t| t.get("config"))
                    .and_then(|c| c.get("tcp-congestion"))
                    .is_none_or(Value::is_null)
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
        let is_dirtls_splice = self.transport_type() == Some("dirtls-reality-vision");
        if let Some(cfg) = self
            .options
            .get_mut("transport")
            .and_then(Value::as_object_mut)
            .and_then(|t| t.get_mut("config"))
            .and_then(Value::as_object_mut)
            && cfg
                .get("tcp-congestion")
                .is_some_and(tcp_congestion_value_active)
        {
            if is_dirtls_splice {
                // `dirtls-reality-vision` defaults `None` to BBR eBPF; override explicitly to `system`.
                cfg.insert(
                    "tcp-congestion".into(),
                    serde_json::json!({ "algorithm": "system" }),
                );
            } else {
                cfg.remove("tcp-congestion");
            }
            cleared = true;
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
        if matches!(self.kind.as_str(), "http" | "https" | "socks5" | "mixed") {
            fields.insert("type".into(), Value::String(self.kind.clone()));
        }
        serde_json::from_value(Value::Object(fields))
            .map_err(|_| anyhow::anyhow!("invalid {} settings for {}", self.kind, self.name))
    }
}
