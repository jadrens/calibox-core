//! Makes the file paths in the settings of a node relative to the folder of the config.
use std::path::Path;

use anyhow::{Context, Result};
use serde_json::{Map, Value};

type Options = Map<String, Value>;

fn relative_paths(base: &Path, options: &mut Options, keys: &[&str]) -> Result<()> {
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

pub(crate) fn resolve_tls_paths(base: &Path, tls: &mut Options) -> Result<()> {
    relative_paths(
        base,
        tls,
        &[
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

/// `transport.type` and `transport.config`.
fn transport(options: &mut Options) -> Option<(String, &mut Value)> {
    let transport = options.get_mut("transport")?.as_object_mut()?;
    let kind = transport.get("type")?.as_str()?.to_owned();
    Some((kind, transport.get_mut("config")?))
}

/// `transport.config.ext.http-target` of REALITY, whatever the protocol.
pub(crate) fn reality(base: &Path, options: &mut Options) -> Result<()> {
    let Some((kind, Value::Object(config))) = transport(options) else {
        return Ok(());
    };
    if kind != "reality" {
        return Ok(());
    }
    let http = config
        .get_mut("ext")
        .and_then(Value::as_object_mut)
        .and_then(|ext| ext.get_mut("http-target"))
        .and_then(Value::as_object_mut);
    match http {
        Some(http) => relative_paths(base, http, &["cert-file", "key-file"]),
        None => Ok(()),
    }
}

/// `transport.config.http-target` of any ADTP transport, whatever the protocol.
pub(crate) fn adtp_http_target(base: &Path, options: &mut Options) -> Result<()> {
    let Some((kind, Value::Object(config))) = transport(options) else {
        return Ok(());
    };
    if !kind.starts_with("adtp-") {
        return Ok(());
    }
    match config.get_mut("http-target").and_then(Value::as_object_mut) {
        Some(http) => relative_paths(base, http, &["cert-file", "key-file"]),
        None => Ok(()),
    }
}

/// Top-level `http-target` of a `tsubasa` node.
pub(crate) fn tsubasa(base: &Path, options: &mut Options) -> Result<()> {
    match options
        .get_mut("http-target")
        .and_then(Value::as_object_mut)
    {
        Some(http) => relative_paths(base, http, &["cert-file", "key-file"]),
        None => Ok(()),
    }
}

fn driver(base: &Path, config: &mut Options) -> Result<()> {
    let object = config.get("ebpf-object").and_then(Value::as_str);
    if object.is_some_and(|o| o.trim() == "built-in") {
        return Ok(());
    }
    relative_paths(base, config, &["ebpf-object"])
}

pub(crate) fn vless(base: &Path, options: &mut Options) -> Result<()> {
    let Some((kind, Value::Object(config))) = transport(options) else {
        return Ok(());
    };
    match kind.as_str() {
        "tls" => resolve_tls_paths(base, config),
        "wss" => match config.get_mut("tls").and_then(Value::as_object_mut) {
            Some(tls) => resolve_tls_paths(base, tls),
            None => Ok(()),
        },
        "adtp-ftcp" | "adtp-ftcp-tls" => driver(base, config),
        _ => Ok(()),
    }
}

pub(crate) fn shadowsocks(base: &Path, options: &mut Options) -> Result<()> {
    let Some((kind, config)) = transport(options) else {
        return Ok(());
    };
    match (kind.as_str(), config) {
        ("adtp-ftcp" | "adtp-ftcp-tls", Value::Object(config)) => driver(base, config)?,
        ("ws-plug-v2ray", Value::Object(config)) => {
            for key in ["certificate", "cert", "private-key", "key"] {
                let value = config.get(key).and_then(Value::as_str);
                if value.is_some_and(|v| !v.trim_start().starts_with("-----BEGIN")) {
                    relative_paths(base, config, &[key])?;
                }
            }
        }
        ("ws-plug-v2ray", Value::String(raw)) => {
            *raw = resolve_sip003_plugin_opts_paths(base, raw)?;
        }
        ("tcp-plug-sip003", Value::Object(config)) => {
            if let Some(Value::String(raw)) = config.get_mut("opts") {
                *raw = resolve_sip003_plugin_opts_paths(base, raw)?;
            }
        }
        _ => {}
    }
    Ok(())
}

pub(crate) fn hy2(base: &Path, options: &mut Options) -> Result<()> {
    if let Some(security) = options.get_mut("security").and_then(Value::as_object_mut)
        && security.get("type").and_then(Value::as_str) == Some("masque")
        && let Some(masque) = security.get_mut("config").and_then(Value::as_object_mut)
    {
        relative_paths(base, masque, &["dir"])?;
    }
    Ok(())
}

pub(crate) fn tls_node(base: &Path, options: &mut Options) -> Result<()> {
    if let Some(tls) = options.get_mut("tls").and_then(Value::as_object_mut) {
        resolve_tls_paths(base, tls)?;
    }
    Ok(())
}

pub(crate) fn naive(base: &Path, options: &mut Options) -> Result<()> {
    tls_node(base, options)?;
    if let Some(masq) = options.get_mut("masquerade").and_then(Value::as_object_mut)
        && masq
            .get("type")
            .and_then(Value::as_str)
            .is_some_and(|t| t.trim().eq_ignore_ascii_case("file"))
    {
        relative_paths(base, masq, &["dir"])?;
    }
    Ok(())
}

pub(crate) fn dns(base: &Path, options: &mut Options) -> Result<()> {
    if let Some(servers) = options.get_mut("dns").and_then(Value::as_array_mut) {
        for server in servers {
            if let Value::String(raw) = server {
                *raw = calibox_dns::resolve_ca_in_spec(raw, base);
            }
        }
    }
    Ok(())
}

pub(crate) fn tailscale(base: &Path, options: &mut Options) -> Result<()> {
    relative_paths(base, options, &["state-dir", "ca-file"])?;
    dns(base, options)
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
