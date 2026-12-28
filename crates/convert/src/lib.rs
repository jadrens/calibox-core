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

use std::{
    cell::RefCell,
    collections::{HashMap, HashSet},
    fmt,
    path::PathBuf,
    str::FromStr,
};

use anyhow::{Context, Result, bail, ensure};
use serde_json::{Map, Value, json};

pub use clash::{convert_clash, convert_nameservers};

const TLS_FILE_KEYS: &[&str] = &[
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

const NODE_PATH_KEYS: &[&str] = &[
    "ca-file",
    "client-ca-file",
    "client-cert-file",
    "client-key-file",
    "cert-file",
    "key-file",
    "certificate-path",
    "client-certificate-path",
    "client-key-path",
    "ebpf-object",
    "state-dir",
];

pub(crate) fn canon_key(k: &str) -> String {
    k.trim().to_ascii_lowercase().replace('_', "-")
}

fn get_canon<'a>(map: &'a Map<String, Value>, target: &str) -> Option<&'a Value> {
    map.iter()
        .find(|(k, _)| canon_key(k) == target)
        .map(|(_, v)| v)
}

fn remove_canon_keys(map: &mut Map<String, Value>, targets: &[&str]) -> Vec<String> {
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

fn sanitize_dns_server_array(items: &mut [Value], scope: &str, warnings: &Warnings) -> bool {
    let mut changed = false;
    for item in items.iter_mut() {
        let Some(raw) = item.as_str() else {
            continue;
        };
        let trimmed = raw.trim();
        if trimmed.contains("://") {
            if let Ok(mut url) = url::Url::parse(trimmed)
                && strip_dns_url_ca_file(&mut url)
            {
                *item = Value::String(url.to_string());
                warnings.push(format!("subscription: {scope}: removed ca-file parameter"));
                changed = true;
                continue;
            }
        }
        if let Some((base, query_and_frag)) = trimmed.split_once('?') {
            let (query, frag) = match query_and_frag.split_once('#') {
                Some((q, f)) => (q, Some(f)),
                None => (query_and_frag, None),
            };
            let mut stripped_any = false;
            let kept: Vec<&str> = query
                .split('&')
                .filter(|part| {
                    let key = part.split('=').next().unwrap_or(part);
                    if canon_key(key) == "ca-file" {
                        stripped_any = true;
                        false
                    } else {
                        !part.is_empty()
                    }
                })
                .collect();
            if stripped_any {
                let mut rebuilt = base.to_owned();
                if !kept.is_empty() {
                    rebuilt.push('?');
                    rebuilt.push_str(&kept.join("&"));
                }
                if let Some(f) = frag {
                    rebuilt.push('#');
                    rebuilt.push_str(f);
                }
                *item = Value::String(rebuilt);
                warnings.push(format!("subscription: {scope}: removed ca-file parameter"));
                changed = true;
            }
        }
    }
    changed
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

fn parse_sip003_entries(raw: &str) -> Vec<(String, Option<String>)> {
    let mut entries = Vec::new();
    let mut key = String::new();
    let mut val = String::new();
    let mut in_val = false;
    let mut escaped = false;

    let flush =
        |out: &mut Vec<(String, Option<String>)>, k: &mut String, v: &mut String, has_v: bool| {
            if k.is_empty() {
                v.clear();
                return;
            }
            let k_owned = std::mem::take(k);
            let v_owned = std::mem::take(v);
            if has_v {
                out.push((k_owned, Some(v_owned)));
            } else {
                out.push((k_owned, None));
            }
        };

    for c in raw.chars() {
        if escaped {
            if in_val {
                val.push(c);
            } else {
                key.push(c);
            }
            escaped = false;
            continue;
        }
        match c {
            '\\' => escaped = true,
            ';' => {
                flush(&mut entries, &mut key, &mut val, in_val);
                in_val = false;
            }
            '=' if !in_val => in_val = true,
            _ => {
                if in_val {
                    val.push(c);
                } else {
                    key.push(c);
                }
            }
        }
    }
    flush(&mut entries, &mut key, &mut val, in_val);
    entries
}

fn escape_sip003_part(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        if matches!(c, '\\' | ';' | '=') {
            out.push('\\');
        }
        out.push(c);
    }
    out
}

fn encode_sip003_entries(entries: &[(String, Option<String>)]) -> String {
    entries
        .iter()
        .map(|(k, v)| match v {
            Some(val) => format!("{}={}", escape_sip003_part(k), escape_sip003_part(val)),
            None => escape_sip003_part(k),
        })
        .collect::<Vec<_>>()
        .join(";")
}

fn remove_non_builtin_ebpf(
    map: &mut Map<String, Value>,
    section: &str,
    label: &str,
    prefix: &str,
    warnings: &Warnings,
) -> bool {
    let keys: Vec<String> = map
        .iter()
        .filter(|(k, v)| {
            canon_key(k) == "ebpf-object"
                && !v
                    .as_str()
                    .is_some_and(|s| s.trim().eq_ignore_ascii_case("built-in"))
        })
        .map(|(k, _)| k.clone())
        .collect();
    let mut changed = false;
    for k in keys {
        map.remove(&k);
        warnings.push(format!(
            "subscription: {section} {label:?}: removed {prefix}.{k}"
        ));
        changed = true;
    }
    changed
}

fn is_unix_endpoint(raw: &str) -> bool {
    let t = raw.trim();
    t.starts_with('/') || t.to_ascii_lowercase().starts_with("unix:")
}

fn extract_balanced_rule_group(input: &str) -> Option<(&str, &str)> {
    let input = input.trim_start();
    if !input.starts_with('(') {
        return None;
    }
    let mut depth = 0usize;
    let mut escaped = false;
    let mut class = false;
    for (index, ch) in input.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        match ch {
            '\\' => escaped = true,
            '[' => class = true,
            ']' => class = false,
            '(' if !class => depth += 1,
            ')' if !class => {
                depth = depth.saturating_sub(1);
                if depth == 0 {
                    return Some((input[1..index].trim(), input[index + 1..].trim()));
                }
            }
            _ => {}
        }
    }
    None
}

fn condition_uses_local_rule_files(line: &str, depth: usize) -> bool {
    if depth > 64 {
        return true;
    }
    let Some((kind_raw, rest)) = line.split_once(',') else {
        return false;
    };
    let kind = canon_key(kind_raw).to_ascii_uppercase();
    if matches!(kind.as_str(), "LUA" | "RULE-SET" | "SUB-RULE") {
        return true;
    }
    if matches!(kind.as_str(), "AND" | "OR" | "NOT") {
        let mut rest = rest.trim();
        if kind == "NOT" && !rest.starts_with('(') {
            return condition_uses_local_rule_files(rest, depth + 1);
        }
        while let Some((child, tail)) = extract_balanced_rule_group(rest) {
            if condition_uses_local_rule_files(child, depth + 1) {
                return true;
            }
            if tail.is_empty() {
                break;
            }
            let Some(next) = tail.strip_prefix(',') else {
                break;
            };
            rest = next.trim();
        }
    }
    false
}

enum ParsedRuleTarget {
    LocalFileRule(String),
    Match {
        target: String,
        suffix: String,
    },
    Targeted {
        kind: String,
        value: String,
        target: String,
    },
    Other,
}

fn strip_trailing_qos(rest: &str) -> (&str, Option<&str>) {
    if let Some((before, last)) = rest.rsplit_once(',') {
        let trimmed = last.trim();
        if let Some((k, _)) = trimmed.split_once('=')
            && k.trim().eq_ignore_ascii_case("qos")
        {
            return (before, Some(trimmed));
        }
    }
    (rest, None)
}

fn parse_top_rule_target(line: &str) -> ParsedRuleTarget {
    let trimmed = line.trim();
    let Some((kind_raw, rest_raw)) = trimmed.split_once(',') else {
        return ParsedRuleTarget::Other;
    };
    let kind = canon_key(kind_raw).to_ascii_uppercase();
    let rest = rest_raw.trim();
    if matches!(kind.as_str(), "LUA" | "RULE-SET" | "SUB-RULE") {
        return ParsedRuleTarget::LocalFileRule(kind);
    }
    if kind == "MATCH" {
        let mut parts = rest.split(',');
        let target = parts.next().unwrap_or_default().trim().to_owned();
        let tail: Vec<&str> = parts.map(str::trim).filter(|s| !s.is_empty()).collect();
        let suffix = if tail.is_empty() {
            String::new()
        } else {
            format!(",{}", tail.join(","))
        };
        return ParsedRuleTarget::Match { target, suffix };
    }
    if matches!(kind.as_str(), "AND" | "OR" | "NOT") {
        let Some((inner, after_group)) = extract_balanced_rule_group(rest) else {
            return ParsedRuleTarget::Other;
        };
        if condition_uses_local_rule_files(&format!("{kind},({inner})"), 0) {
            return ParsedRuleTarget::LocalFileRule(kind);
        }
        let tail = after_group.strip_prefix(',').unwrap_or(after_group).trim();
        let target = tail.split(',').next().unwrap_or_default().trim().to_owned();
        return ParsedRuleTarget::Targeted {
            kind,
            value: inner.to_owned(),
            target,
        };
    }
    if matches!(
        kind.as_str(),
        "DOMAIN-REGEX" | "PROCESS-NAME-REGEX" | "PROCESS-PATH-REGEX"
    ) {
        let (without_qos, _) = strip_trailing_qos(rest);
        let Some((val, target)) = without_qos.rsplit_once(',') else {
            return ParsedRuleTarget::Other;
        };
        return ParsedRuleTarget::Targeted {
            kind,
            value: val.trim().to_owned(),
            target: target.trim().to_owned(),
        };
    }
    let Some((val, tail)) = rest.split_once(',') else {
        return ParsedRuleTarget::Other;
    };
    let target = tail.split(',').next().unwrap_or_default().trim().to_owned();
    ParsedRuleTarget::Targeted {
        kind,
        value: val.trim().to_owned(),
        target,
    }
}

fn sanitize_node_section(
    items: &mut Vec<Value>,
    is_inbound: bool,
    warnings: &Warnings,
    dropped_names: &mut HashSet<String>,
) -> bool {
    let section = if is_inbound { "inbounds" } else { "outbounds" };
    let mut changed = false;
    let before = items.len();
    items.retain_mut(|item| {
        let Some(obj) = item.as_object_mut() else {
            return true;
        };
        let label = get_canon(obj, "name")
            .or_else(|| get_canon(obj, "tag"))
            .and_then(Value::as_str)
            .unwrap_or("<unnamed>")
            .to_owned();
        let node_kind = get_canon(obj, "type")
            .and_then(Value::as_str)
            .map(canon_key)
            .unwrap_or_default();

        let mut drop_node = |reason: String| -> bool {
            warnings.push(reason);
            if label != "<unnamed>" {
                dropped_names.insert(label.clone());
            }
            false
        };

        if let Some(plugin) = get_canon(obj, "plugin")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            if !matches!(
                canon_key(plugin).as_str(),
                "obfs" | "simple-obfs" | "obfs-local" | "v2ray-plugin"
            ) {
                return drop_node(format!(
                    "subscription: {section} {label:?}: dropped external plugin {plugin}"
                ));
            }
        }

        for k in remove_canon_keys(obj, NODE_PATH_KEYS) {
            warnings.push(format!("subscription: {section} {label:?}: removed {k}"));
            changed = true;
        }

        for (k, v) in obj.iter_mut() {
            let ck = canon_key(k);
            if ck == "dns"
                && let Some(arr) = v.as_array_mut()
                && sanitize_dns_server_array(arr, &format!("{section} {label:?} dns"), warnings)
            {
                changed = true;
            } else if ck == "syn-bait"
                && let Some(sb) = v.as_object_mut()
                && remove_non_builtin_ebpf(sb, section, &label, "syn-bait", warnings)
            {
                changed = true;
            }
        }

        if matches!(node_kind.as_str(), "hy2" | "hysteria2") {
            let remove_masque = get_canon(obj, "security")
                .and_then(Value::as_object)
                .and_then(|sec| get_canon(sec, "type"))
                .and_then(Value::as_str)
                .is_some_and(|t| canon_key(t) == "masque");
            if remove_masque {
                for k in remove_canon_keys(obj, &["security"]) {
                    warnings.push(format!(
                        "subscription: {section} {label:?}: removed {k} (masque)"
                    ));
                    changed = true;
                }
            }
        }

        let mut tls_depleted = false;
        for (k, v) in obj.iter_mut() {
            if canon_key(k) == "tls"
                && let Some(tls_obj) = v.as_object_mut()
            {
                let (c, depleted) =
                    sanitize_tls_map(tls_obj, is_inbound, section, &label, "tls", warnings);
                changed |= c;
                tls_depleted |= depleted;
            }
        }
        if tls_depleted {
            return drop_node(format!(
                "subscription: {section} {label:?}: dropped inbound without inline TLS certificate"
            ));
        }

        let mut drop_reason: Option<String> = None;
        for (k, v) in obj.iter_mut() {
            if canon_key(k) != "transport" {
                continue;
            }
            let Some(tr) = v.as_object_mut() else {
                continue;
            };
            let tr_type = get_canon(tr, "type")
                .and_then(Value::as_str)
                .map(canon_key)
                .unwrap_or_default();
            if tr_type == "tcp-plug-sip003" {
                drop_reason = Some(format!(
                    "subscription: {section} {label:?}: dropped tcp-plug-sip003"
                ));
                break;
            }

            for (ck, cv) in tr.iter_mut() {
                if canon_key(ck) != "config" {
                    continue;
                }
                match cv {
                    Value::Object(cfg) => {
                        if remove_non_builtin_ebpf(
                            cfg,
                            section,
                            &label,
                            "transport.config",
                            warnings,
                        ) {
                            changed = true;
                        }
                        match tr_type.as_str() {
                            "tls" => {
                                let (c, depleted) = sanitize_tls_map(
                                    cfg,
                                    is_inbound,
                                    section,
                                    &label,
                                    "transport.config",
                                    warnings,
                                );
                                changed |= c;
                                if depleted {
                                    drop_reason = Some(format!(
                                        "subscription: {section} {label:?}: dropped inbound without inline TLS certificate"
                                    ));
                                }
                            }
                            "wss" | "xhttp" => {
                                for tk in remove_canon_keys(cfg, TLS_FILE_KEYS) {
                                    warnings.push(format!(
                                        "subscription: {section} {label:?}: removed transport.config.{tk}"
                                    ));
                                    changed = true;
                                }
                                for (tk, tv) in cfg.iter_mut() {
                                    let tck = canon_key(tk);
                                    if tck == "tls"
                                        && let Some(tls_obj) = tv.as_object_mut()
                                    {
                                        let (c, depleted) = sanitize_tls_map(
                                            tls_obj,
                                            is_inbound,
                                            section,
                                            &label,
                                            "transport.config.tls",
                                            warnings,
                                        );
                                        changed |= c;
                                        if depleted {
                                            drop_reason = Some(format!(
                                                "subscription: {section} {label:?}: dropped inbound without inline TLS certificate"
                                            ));
                                        }
                                    } else if tck == "download-settings"
                                        && let Some(dl) = tv.as_object_mut()
                                    {
                                        for dk in remove_canon_keys(dl, TLS_FILE_KEYS) {
                                            warnings.push(format!(
                                                "subscription: {section} {label:?}: removed download-settings.{dk}"
                                            ));
                                            changed = true;
                                        }
                                        for (dk, dv) in dl.iter_mut() {
                                            let dck = canon_key(dk);
                                            if dck == "tls"
                                                && let Some(dl_tls) = dv.as_object_mut()
                                            {
                                                let (c, _) = sanitize_tls_map(
                                                    dl_tls,
                                                    false,
                                                    section,
                                                    &label,
                                                    "download-settings.tls",
                                                    warnings,
                                                );
                                                changed |= c;
                                            } else if dck == "config"
                                                && let Some(dl_cfg) = dv.as_object_mut()
                                            {
                                                let (c, _) = sanitize_tls_map(
                                                    dl_cfg,
                                                    false,
                                                    section,
                                                    &label,
                                                    "download-settings.config",
                                                    warnings,
                                                );
                                                changed |= c;
                                                for (xk, xv) in dl_cfg.iter_mut() {
                                                    if canon_key(xk) == "tls"
                                                        && let Some(dl_cfg_tls) = xv.as_object_mut()
                                                    {
                                                        let (c2, _) = sanitize_tls_map(
                                                            dl_cfg_tls,
                                                            false,
                                                            section,
                                                            &label,
                                                            "download-settings.config.tls",
                                                            warnings,
                                                        );
                                                        changed |= c2;
                                                    }
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                            "ws-plug-v2ray" => {
                                let non_inline_keys: Vec<String> = cfg
                                    .iter()
                                    .filter(|(pk, pv)| {
                                        matches!(
                                            canon_key(pk).as_str(),
                                            "certificate" | "cert" | "private-key" | "key"
                                        ) && !pv
                                            .as_str()
                                            .is_some_and(|s| s.contains("-----BEGIN "))
                                    })
                                    .map(|(pk, _)| pk.clone())
                                    .collect();
                                for pk in non_inline_keys {
                                    cfg.remove(&pk);
                                    warnings.push(format!(
                                        "subscription: {section} {label:?}: removed transport.config.{pk}"
                                    ));
                                    changed = true;
                                }
                                let tls_on = get_canon(cfg, "tls").is_some_and(|v| {
                                    v.as_bool() == Some(true)
                                        || v.as_str().is_some_and(|s| {
                                            matches!(
                                                s.trim().to_ascii_lowercase().as_str(),
                                                "true" | "1"
                                            )
                                        })
                                });
                                if is_inbound && tls_on {
                                    let has_cert = ["certificate", "cert"].iter().any(|k| {
                                        get_canon(cfg, k)
                                            .and_then(Value::as_str)
                                            .is_some_and(|s| s.contains("-----BEGIN "))
                                    });
                                    let has_key = ["private-key", "key"].iter().any(|k| {
                                        get_canon(cfg, k)
                                            .and_then(Value::as_str)
                                            .is_some_and(|s| s.contains("-----BEGIN "))
                                    });
                                    if !(has_cert && has_key) {
                                        drop_reason = Some(format!(
                                            "subscription: {section} {label:?}: dropped ws-plug-v2ray inbound without inline TLS certificate"
                                        ));
                                    }
                                }
                            }
                            "reality" => {
                                if is_inbound {
                                    if get_canon(cfg, "target")
                                        .and_then(Value::as_str)
                                        .is_some_and(is_unix_endpoint)
                                    {
                                        drop_reason = Some(format!(
                                            "subscription: {section} {label:?}: dropped REALITY inbound with local socket target"
                                        ));
                                    }
                                    for (fk, fv) in cfg.iter_mut() {
                                        if canon_key(fk) == "fallbacks"
                                            && let Some(arr) = fv.as_array_mut()
                                        {
                                            let before_fb = arr.len();
                                            arr.retain(|fb| {
                                                !fb.as_object()
                                                    .and_then(|o| get_canon(o, "dest"))
                                                    .and_then(Value::as_str)
                                                    .is_some_and(is_unix_endpoint)
                                            });
                                            if arr.len() != before_fb {
                                                warnings.push(format!(
                                                    "subscription: {section} {label:?}: removed local socket REALITY fallback"
                                                ));
                                                changed = true;
                                            }
                                        }
                                    }
                                }
                            }
                            _ => {
                                for tk in remove_canon_keys(cfg, TLS_FILE_KEYS) {
                                    warnings.push(format!(
                                        "subscription: {section} {label:?}: removed transport.config.{tk}"
                                    ));
                                    changed = true;
                                }
                            }
                        }
                    }
                    Value::String(raw_opts) if tr_type == "ws-plug-v2ray" => {
                        let mut entries = parse_sip003_entries(raw_opts);
                        let before_entries = entries.len();
                        entries.retain(|(ek, ev)| {
                            if matches!(
                                canon_key(ek).as_str(),
                                "certificate" | "cert" | "private-key" | "key"
                            ) {
                                let inline = ev
                                    .as_deref()
                                    .is_some_and(|s| s.contains("-----BEGIN "));
                                if !inline {
                                    warnings.push(format!(
                                        "subscription: {section} {label:?}: removed transport.config.{ek}"
                                    ));
                                }
                                inline
                            } else {
                                true
                            }
                        });
                        if entries.len() != before_entries {
                            *raw_opts = encode_sip003_entries(&entries);
                            changed = true;
                        }
                        let tls_on = entries.iter().any(|(ek, ev)| {
                            canon_key(ek) == "tls"
                                && match ev.as_deref() {
                                    None => true,
                                    Some(s) => matches!(
                                        s.trim().to_ascii_lowercase().as_str(),
                                        "true" | "1"
                                    ),
                                }
                        });
                        if is_inbound && tls_on {
                            let has_cert = entries.iter().any(|(ek, ev)| {
                                matches!(canon_key(ek).as_str(), "certificate" | "cert")
                                    && ev
                                        .as_deref()
                                        .is_some_and(|s| s.contains("-----BEGIN "))
                            });
                            let has_key = entries.iter().any(|(ek, ev)| {
                                matches!(canon_key(ek).as_str(), "private-key" | "key")
                                    && ev
                                        .as_deref()
                                        .is_some_and(|s| s.contains("-----BEGIN "))
                            });
                            if !(has_cert && has_key) {
                                drop_reason = Some(format!(
                                    "subscription: {section} {label:?}: dropped ws-plug-v2ray inbound without inline TLS certificate"
                                ));
                            }
                        }
                    }
                    _ => {}
                }
            }
            if drop_reason.is_some() {
                break;
            }
        }

        if let Some(reason) = drop_reason {
            return drop_node(reason);
        }
        true
    });
    if items.len() != before {
        changed = true;
    }
    changed
}

fn cleanup_references_after_sanitization(
    root: &mut Map<String, Value>,
    initial_inbounds_non_empty: bool,
    dropped_inbounds: &HashSet<String>,
    warnings: &Warnings,
) -> bool {
    const MAX_DIALER_DEPTH: usize = 16;
    let mut changed = false;

    loop {
        let mut step_changed = false;

        let mut direct_names = HashSet::from(["DIRECT".to_owned()]);
        let mut reject_names = HashSet::from(["REJECT".to_owned()]);
        let mut proxy_names = HashSet::new();
        let mut node_dialers: HashMap<String, String> = HashMap::new();

        for (k, v) in root.iter() {
            if canon_key(k) != "outbounds" {
                continue;
            }
            if let Some(arr) = v.as_array() {
                for item in arr {
                    let Some(obj) = item.as_object() else {
                        continue;
                    };
                    let Some(name) = get_canon(obj, "name").and_then(Value::as_str) else {
                        continue;
                    };
                    let kind = get_canon(obj, "type")
                        .and_then(Value::as_str)
                        .map(canon_key)
                        .unwrap_or_default();
                    match kind.as_str() {
                        "direct" | "direct-lab" => {
                            direct_names.insert(name.to_owned());
                            reject_names.remove(name);
                            proxy_names.remove(name);
                        }
                        "reject" => {
                            reject_names.insert(name.to_owned());
                            direct_names.remove(name);
                            proxy_names.remove(name);
                        }
                        _ => {
                            proxy_names.insert(name.to_owned());
                            direct_names.remove(name);
                            reject_names.remove(name);
                            if let Some(dp) = get_canon(obj, "dialer-proxy")
                                .and_then(Value::as_str)
                                .map(str::trim)
                                .filter(|s| !s.is_empty())
                            {
                                node_dialers.insert(name.to_owned(), dp.to_owned());
                            }
                        }
                    }
                }
            }
        }

        let mut dialer_groups = HashSet::new();
        let mut routeable_groups = HashSet::new();
        for (k, v) in root.iter() {
            if canon_key(k) != "groups" {
                continue;
            }
            if let Some(arr) = v.as_array() {
                for item in arr {
                    let Some(obj) = item.as_object() else {
                        continue;
                    };
                    let Some(name) = get_canon(obj, "name").and_then(Value::as_str) else {
                        continue;
                    };
                    let kind = get_canon(obj, "type")
                        .and_then(Value::as_str)
                        .map(canon_key)
                        .unwrap_or_default();
                    if kind == "dialer" {
                        dialer_groups.insert(name.to_owned());
                        if get_canon(obj, "hide-and-seek").and_then(Value::as_bool) == Some(false) {
                            routeable_groups.insert(name.to_owned());
                        }
                    } else {
                        routeable_groups.insert(name.to_owned());
                    }
                }
            }
        }

        let valid_dialer_nodes: HashSet<String> =
            direct_names.union(&proxy_names).cloned().collect();

        for (k, v) in root.iter_mut() {
            if canon_key(k) != "outbounds" {
                continue;
            }
            let Some(arr) = v.as_array_mut() else {
                continue;
            };
            let before = arr.len();
            arr.retain(|item| {
                let Some(obj) = item.as_object() else {
                    return true;
                };
                let Some(dp) = get_canon(obj, "dialer-proxy")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                else {
                    return true;
                };
                let name = get_canon(obj, "name")
                    .and_then(Value::as_str)
                    .unwrap_or("<unnamed>");
                if dp == name
                    || (!valid_dialer_nodes.contains(dp) && !dialer_groups.contains(dp))
                {
                    warnings.push(format!(
                        "subscription: outbounds {name:?}: dropped because dialer-proxy {dp:?} is unavailable"
                    ));
                    return false;
                }
                let mut cur = dp;
                let mut depth = 1usize;
                let mut seen = HashSet::from([name]);
                while seen.insert(cur) {
                    let Some(next) = node_dialers.get(cur).map(String::as_str) else {
                        break;
                    };
                    depth += 1;
                    if depth > MAX_DIALER_DEPTH {
                        warnings.push(format!(
                            "subscription: outbounds {name:?}: dropped because dialer-proxy chain exceeds {MAX_DIALER_DEPTH} hops"
                        ));
                        return false;
                    }
                    cur = next;
                }
                if !seen.contains(cur) {
                    true
                } else if node_dialers.contains_key(cur) {
                    warnings.push(format!(
                        "subscription: outbounds {name:?}: dropped because dialer-proxy forms a cycle"
                    ));
                    false
                } else {
                    true
                }
            });
            if arr.len() != before {
                step_changed = true;
            }
        }

        if step_changed {
            changed = true;
            continue;
        }

        let all_concrete_outbounds: HashSet<String> =
            valid_dialer_nodes.union(&reject_names).cloned().collect();

        for (k, v) in root.iter_mut() {
            if canon_key(k) != "groups" {
                continue;
            }
            let Some(arr) = v.as_array_mut() else {
                continue;
            };
            let before_groups = arr.len();
            arr.retain_mut(|item| {
                let Some(obj) = item.as_object_mut() else {
                    return true;
                };
                let gname = get_canon(obj, "name")
                    .and_then(Value::as_str)
                    .unwrap_or("<unnamed>")
                    .to_owned();
                let gkind = get_canon(obj, "type")
                    .and_then(Value::as_str)
                    .map(canon_key)
                    .unwrap_or_default();
                let mut empty = false;
                for (pk, pv) in obj.iter_mut() {
                    if canon_key(pk) != "proxies" {
                        continue;
                    }
                    if let Some(members) = pv.as_array_mut() {
                        let before_m = members.len();
                        members.retain(|m| {
                            let Some(m_str) = m.as_str() else {
                                return false;
                            };
                            if gkind == "dialer" {
                                valid_dialer_nodes.contains(m_str)
                            } else {
                                all_concrete_outbounds.contains(m_str)
                                    || (routeable_groups.contains(m_str) && m_str != gname)
                            }
                        });
                        if members.len() != before_m {
                            step_changed = true;
                        }
                        if members.is_empty() {
                            empty = true;
                        }
                    }
                }
                if empty {
                    warnings.push(format!(
                        "subscription: groups {gname:?}: removed empty group"
                    ));
                    false
                } else {
                    true
                }
            });
            if arr.len() != before_groups {
                step_changed = true;
            }
        }

        if step_changed {
            changed = true;
        } else {
            break;
        }
    }

    let mut surviving_dialer_groups = HashSet::new();
    let mut surviving_route_groups_ordered = Vec::new();
    let mut surviving_route_groups_set = HashSet::new();
    for (k, v) in root.iter() {
        if canon_key(k) != "groups" {
            continue;
        }
        if let Some(arr) = v.as_array() {
            for item in arr {
                let Some(obj) = item.as_object() else {
                    continue;
                };
                let Some(name) = get_canon(obj, "name").and_then(Value::as_str) else {
                    continue;
                };
                let kind = get_canon(obj, "type")
                    .and_then(Value::as_str)
                    .map(canon_key)
                    .unwrap_or_default();
                if kind == "dialer" {
                    surviving_dialer_groups.insert(name.to_owned());
                    if get_canon(obj, "hide-and-seek").and_then(Value::as_bool) == Some(false)
                        && surviving_route_groups_set.insert(name.to_owned())
                    {
                        surviving_route_groups_ordered.push(name.to_owned());
                    }
                } else if surviving_route_groups_set.insert(name.to_owned()) {
                    surviving_route_groups_ordered.push(name.to_owned());
                }
            }
        }
    }

    let mut surviving_outbounds_set = HashSet::from(["DIRECT".to_owned(), "REJECT".to_owned()]);
    let mut surviving_non_reject_outbounds_ordered = Vec::new();
    for (k, v) in root.iter_mut() {
        if canon_key(k) != "outbounds" {
            continue;
        }
        if let Some(arr) = v.as_array_mut() {
            for item in arr {
                let Some(obj) = item.as_object_mut() else {
                    continue;
                };
                if let Some(name) = get_canon(obj, "name")
                    .and_then(Value::as_str)
                    .map(str::to_owned)
                {
                    let kind = get_canon(obj, "type")
                        .and_then(Value::as_str)
                        .map(canon_key)
                        .unwrap_or_default();
                    surviving_outbounds_set.insert(name.clone());
                    if kind != "reject" {
                        surviving_non_reject_outbounds_ordered.push(name);
                    }
                }
                for (ak, av) in obj.iter_mut() {
                    if canon_key(ak) == "allowed-dialer-group"
                        && let Some(list) = av.as_array_mut()
                    {
                        let before_a = list.len();
                        list.retain(|g| {
                            g.as_str()
                                .is_some_and(|s| surviving_dialer_groups.contains(s))
                        });
                        if list.len() != before_a {
                            changed = true;
                        }
                    }
                }
            }
        }
    }

    let mut surviving_inbounds: Vec<(String, String)> = Vec::new();
    let mut used_ports = HashSet::from([1053u16, 19090u16]);
    for (k, v) in root.iter() {
        if canon_key(k) == "dns" || canon_key(k) == "api" {
            if let Some(listen) = v
                .as_object()
                .and_then(|o| get_canon(o, "listen"))
                .and_then(Value::as_str)
                && let Some((_, port_s)) = listen.rsplit_once(':')
                && let Ok(p) = port_s.trim().parse::<u16>()
            {
                used_ports.insert(p);
            }
        } else if canon_key(k) == "inbounds"
            && let Some(arr) = v.as_array()
        {
            for item in arr {
                if let Some(obj) = item.as_object()
                    && let Some(name) = get_canon(obj, "name").and_then(Value::as_str)
                {
                    let kind = get_canon(obj, "type")
                        .and_then(Value::as_str)
                        .map(canon_key)
                        .unwrap_or_default();
                    surviving_inbounds.push((name.to_owned(), kind));
                }
            }
        }
    }

    if initial_inbounds_non_empty && surviving_inbounds.is_empty() {
        let fallback_port = (17890u16..=27890)
            .find(|p| !used_ports.contains(p))
            .unwrap_or(17890);
        for (k, v) in root.iter_mut() {
            if canon_key(k) == "inbounds"
                && let Some(arr) = v.as_array_mut()
            {
                arr.push(json!({
                    "name": "mixed-in",
                    "type": "mixed",
                    "listen": format!("127.0.0.1:{fallback_port}"),
                }));
                surviving_inbounds.push(("mixed-in".to_owned(), "mixed".to_owned()));
                warnings.push(format!(
                    "subscription: added fallback loopback inbound \"mixed-in\" on 127.0.0.1:{fallback_port}"
                ));
                changed = true;
                break;
            }
        }
    }

    let surviving_inbound_names: HashSet<String> =
        surviving_inbounds.iter().map(|(n, _)| n.clone()).collect();
    let surviving_local_proxy_inbounds: HashSet<String> = surviving_inbounds
        .iter()
        .filter(|(_, k)| matches!(k.as_str(), "http" | "socks5" | "mixed"))
        .map(|(n, _)| n.clone())
        .collect();

    for (k, v) in root.iter_mut() {
        if canon_key(k) != "proxy" {
            continue;
        }
        let Some(proxy_obj) = v.as_object_mut() else {
            continue;
        };
        let bad_tun = get_canon(proxy_obj, "tun")
            .and_then(Value::as_object)
            .and_then(|t| get_canon(t, "inbound"))
            .and_then(Value::as_str)
            .is_some_and(|inb| !surviving_inbound_names.contains(inb));
        if bad_tun {
            if let Some((fallback_inb, _)) = surviving_inbounds.first() {
                for (tk, tv) in proxy_obj.iter_mut() {
                    if canon_key(tk) == "tun"
                        && let Some(tun_obj) = tv.as_object_mut()
                    {
                        remove_canon_keys(tun_obj, &["inbound"]);
                        tun_obj.insert("inbound".to_owned(), json!(fallback_inb));
                        warnings.push(format!(
                            "subscription: rebound proxy.tun.inbound to {fallback_inb:?}"
                        ));
                        changed = true;
                    }
                }
            } else {
                remove_canon_keys(proxy_obj, &["tun"]);
                warnings.push("subscription: removed proxy.tun with missing inbound".to_owned());
                changed = true;
            }
        }
        let bad_sys = get_canon(proxy_obj, "system-proxy")
            .and_then(Value::as_object)
            .and_then(|s| get_canon(s, "inbound"))
            .and_then(Value::as_str)
            .is_some_and(|inb| !surviving_local_proxy_inbounds.contains(inb));
        if bad_sys {
            remove_canon_keys(proxy_obj, &["system-proxy"]);
            warnings.push(
                "subscription: removed proxy.system-proxy referencing unavailable inbound"
                    .to_owned(),
            );
            changed = true;
        }
    }

    let valid_route_targets: HashSet<String> = surviving_outbounds_set
        .union(&surviving_route_groups_set)
        .cloned()
        .collect();
    let fallback_target = surviving_route_groups_ordered
        .first()
        .or_else(|| surviving_non_reject_outbounds_ordered.first())
        .map(String::as_str)
        .unwrap_or("DIRECT")
        .to_owned();

    for (k, v) in root.iter_mut() {
        let ck = canon_key(k);
        if ck == "dns"
            && let Some(dns_obj) = v.as_object_mut()
        {
            for (dk, dv) in dns_obj.iter_mut() {
                if canon_key(dk) == "dns-route"
                    && let Some(arr) = dv.as_array_mut()
                {
                    let before_dr = arr.len();
                    arr.retain(|item| {
                        let Some(line) = item.as_str() else {
                            return false;
                        };
                        match parse_top_rule_target(line) {
                            ParsedRuleTarget::LocalFileRule(rkind) => {
                                warnings.push(format!(
                                    "subscription: dns.dns-route: removed {rkind} rule"
                                ));
                                false
                            }
                            ParsedRuleTarget::Match { target, .. }
                            | ParsedRuleTarget::Targeted { target, .. } => {
                                let ok = valid_route_targets.contains(&target);
                                if !ok {
                                    warnings.push(format!(
                                        "subscription: dns.dns-route: removed rule targeting unavailable {target:?}"
                                    ));
                                }
                                ok
                            }
                            ParsedRuleTarget::Other => true,
                        }
                    });
                    if arr.len() != before_dr {
                        changed = true;
                    }
                }
            }
        } else if ck == "route"
            && let Some(arr) = v.as_array_mut()
        {
            let had_rules = !arr.is_empty();
            let mut has_match = false;
            let mut out_rules = Vec::with_capacity(arr.len());
            for item in arr.drain(..) {
                let Some(line) = item.as_str() else {
                    out_rules.push(item);
                    continue;
                };
                match parse_top_rule_target(line) {
                    ParsedRuleTarget::LocalFileRule(rkind) => {
                        warnings.push(format!("subscription: route: removed {rkind} rule"));
                        changed = true;
                    }
                    ParsedRuleTarget::Match { target, suffix } => {
                        has_match = true;
                        if valid_route_targets.contains(&target) {
                            out_rules.push(Value::String(line.to_owned()));
                        } else {
                            let rewritten = format!("MATCH,{fallback_target}{suffix}");
                            warnings.push(format!(
                                "subscription: route: rewrote MATCH,{target} to MATCH,{fallback_target}"
                            ));
                            out_rules.push(Value::String(rewritten));
                            changed = true;
                        }
                    }
                    ParsedRuleTarget::Targeted {
                        kind,
                        value,
                        target,
                    } => {
                        if kind == "IN-NAME" && !dropped_inbounds.is_empty() {
                            let all_dropped = value
                                .split('/')
                                .map(str::trim)
                                .filter(|s| !s.is_empty())
                                .all(|inb| {
                                    dropped_inbounds.contains(inb)
                                        && !surviving_inbound_names.contains(inb)
                                });
                            if all_dropped {
                                warnings.push(format!(
                                    "subscription: route: removed IN-NAME rule for dropped inbound {value:?}"
                                ));
                                changed = true;
                                continue;
                            }
                        }
                        if valid_route_targets.contains(&target) {
                            out_rules.push(Value::String(line.to_owned()));
                        } else {
                            warnings.push(format!(
                                "subscription: route: removed rule targeting unavailable {target:?}"
                            ));
                            changed = true;
                        }
                    }
                    ParsedRuleTarget::Other => {
                        out_rules.push(Value::String(line.to_owned()));
                    }
                }
            }
            if had_rules && !has_match {
                warnings.push(format!(
                    "subscription: route: added fallback MATCH,{fallback_target}"
                ));
                out_rules.push(Value::String(format!("MATCH,{fallback_target}")));
                changed = true;
            }
            *arr = out_rules;
        }
    }

    changed
}

pub fn sanitize_native_subscription(root: &mut Map<String, Value>, warnings: &Warnings) -> bool {
    let mut changed = false;

    for k in remove_canon_keys(
        root,
        &[
            "mitm",
            "capture",
            "providers",
            "proxy-providers",
            "rule-providers",
        ],
    ) {
        warnings.push(format!("subscription: removed {k}"));
        changed = true;
    }

    for (k, v) in root.iter_mut() {
        let ck = canon_key(k);
        if ck == "config"
            && let Some(cfg) = v.as_object_mut()
        {
            for rk in remove_canon_keys(cfg, &["updates", "data-dir"]) {
                warnings.push(format!("subscription: removed config.{rk}"));
                changed = true;
            }
        } else if ck == "api"
            && let Some(api) = v.as_object_mut()
        {
            for rk in remove_canon_keys(api, &["ui"]) {
                warnings.push(format!("subscription: removed api.{rk}"));
                changed = true;
            }
        } else if ck == "dns"
            && let Some(dns) = v.as_object_mut()
        {
            for (dk, dv) in dns.iter_mut() {
                let dck = canon_key(dk);
                match dck.as_str() {
                    "cache" => {
                        if let Some(cache) = dv.as_object_mut() {
                            for rk in remove_canon_keys(cache, &["database"]) {
                                warnings.push(format!("subscription: removed dns.cache.{rk}"));
                                changed = true;
                            }
                        }
                    }
                    "hosts" => {
                        if let Some(hosts) = dv.as_object_mut() {
                            let has_truthy_system = get_canon(hosts, "use-system")
                                .is_some_and(|val| val != &Value::Bool(false));
                            if has_truthy_system {
                                for rk in remove_canon_keys(hosts, &["use-system"]) {
                                    warnings.push(format!("subscription: removed dns.hosts.{rk}"));
                                    changed = true;
                                }
                            }
                        }
                    }
                    "ns" | "base-ns" | "proxy-ns" | "update-ns" => {
                        if let Some(arr) = dv.as_array_mut()
                            && sanitize_dns_server_array(arr, &format!("dns.{dck}"), warnings)
                        {
                            changed = true;
                        }
                    }
                    "fake-ip-filter" | "dns-filter" => {
                        if let Some(arr) = dv.as_array_mut() {
                            let before_f = arr.len();
                            arr.retain(|entry| {
                                let uses_file = entry
                                    .as_str()
                                    .is_some_and(|s| condition_uses_local_rule_files(s, 0));
                                if uses_file {
                                    warnings.push(format!(
                                        "subscription: removed local-file rule from dns.{dck}"
                                    ));
                                }
                                !uses_file
                            });
                            if arr.len() != before_f {
                                changed = true;
                            }
                        }
                    }
                    _ => {}
                }
            }
        }
    }

    let mut initial_inbounds_non_empty = false;
    let mut dropped_inbounds = HashSet::new();
    let mut dropped_outbounds = HashSet::new();

    for (k, v) in root.iter_mut() {
        let ck = canon_key(k);
        if ck == "inbounds"
            && let Some(items) = v.as_array_mut()
        {
            initial_inbounds_non_empty |= !items.is_empty();
            changed |= sanitize_node_section(items, true, warnings, &mut dropped_inbounds);
        } else if ck == "outbounds"
            && let Some(items) = v.as_array_mut()
        {
            changed |= sanitize_node_section(items, false, warnings, &mut dropped_outbounds);
        }
    }

    let has_local_route_rules = root.iter().any(|(k, v)| {
        let ck = canon_key(k);
        if ck == "route" {
            v.as_array().is_some_and(|arr| {
                arr.iter().any(|item| {
                    item.as_str().is_some_and(|s| {
                        matches!(parse_top_rule_target(s), ParsedRuleTarget::LocalFileRule(_))
                    })
                })
            })
        } else if ck == "dns" {
            v.as_object()
                .and_then(|d| get_canon(d, "dns-route"))
                .and_then(Value::as_array)
                .is_some_and(|arr| {
                    arr.iter().any(|item| {
                        item.as_str().is_some_and(|s| {
                            matches!(parse_top_rule_target(s), ParsedRuleTarget::LocalFileRule(_))
                        })
                    })
                })
        } else {
            false
        }
    });

    if !dropped_inbounds.is_empty() || !dropped_outbounds.is_empty() || has_local_route_rules {
        changed |= cleanup_references_after_sanitization(
            root,
            initial_inbounds_non_empty,
            &dropped_inbounds,
            warnings,
        );
    }

    changed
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

#[cfg(test)]
mod subscription_sanitization_tests {
    use super::*;

    #[test]
    fn strips_local_paths_and_prunes_dependent_references() {
        let raw = r#"
version: 1
config:
  data_dir: /var/lib/calibox
  updates:
    core:
      url: https://updates.example.com/calibox-core
api:
  enable: true
  listen: 127.0.0.1:19090
  ui: /var/www/dashboard
mitm:
  enable: false
  ca-cert: /etc/calibox/mitm.crt
capture:
  enable: true
dns:
  cache:
    database: /tmp/custom-fakeip.db
  hosts:
    enable: true
    USE_SYSTEM: true
    entries:
      router.home: 192.0.2.10
  ns:
    - "https://1.1.1.1/dns-query?ca_file=/etc/ssl/dns.pem&ecs=198.51.100.0/24"
  dns-filter:
    - "RULE-SET,local_block"
inbounds:
  - name: mixed-in
    type: mixed
    listen: 127.0.0.1:7890
  - name: reality-in
    type: vless
    listen: 127.0.0.1:8443
    users:
      - uuid: 11111111-1111-1111-1111-111111111111
    transport:
      type: reality
      config:
        target: example.com:443
        server-names: [example.com]
        private-key: "inline-x25519-private-key"
        short-ids: ["01ab"]
        fallbacks:
          - dest: /var/run/local.sock
          - dest: 127.0.0.1:8080
outbounds:
  - name: ext-sip003
    type: ss
    server: 192.0.2.1
    port: 8388
    cipher: aes-128-gcm
    password: secret
    transport:
      type: TCP_PLUG_SIP003
      config:
        plugin: custom-helper
  - name: chained-over-dropped
    type: socks5
    server: 192.0.2.2
    port: 1080
    dialer-proxy: ext-sip003
  - name: wg-out
    type: wireguard
    server: 192.0.2.3
    port: 51820
    ip: 10.0.0.2/32
    private-key: "inline-wg-private-key"
    peer-public-key: "inline-wg-peer-key"
    dns:
      - "tls://1.1.1.1:853?CA-FILE=/etc/ssl/wg.pem"
  - name: tls-out
    type: https
    server: 192.0.2.4
    port: 443
    tls: &shared_tls
      sni: proxy.example.com
      CA_FILE: /etc/ssl/ca.pem
      ca:
        - "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----"
  - name: v2ray-inline-out
    type: ss
    server: 192.0.2.5
    port: 443
    cipher: aes-128-gcm
    password: secret
    tls:
      <<: *shared_tls
    transport:
      type: ws-plug-v2ray
      config:
        tls: true
        host: ws.example.com
        cert: "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----"
        key: /etc/ssl/local.key
groups:
  - name: EmptyAfterPrune
    type: select
    proxies: [ext-sip003, chained-over-dropped]
  - name: ActiveGroup
    type: select
    proxies: [chained-over-dropped, tls-out]
route:
  - "LUA,local.lua,DIRECT"
  - "RULE-SET,local_rules,ActiveGroup"
  - "DOMAIN,dropped.example.com,EmptyAfterPrune"
  - "MATCH,EmptyAfterPrune"
"#;
        let converted = convert(raw, None, &Options::default()).unwrap();
        assert_eq!(converted.format, Format::Calibox);
        assert!(converted.sanitized);

        let root = &converted.config;
        assert!(root.get("mitm").is_none());
        assert!(root.get("capture").is_none());
        assert!(root["config"].get("updates").is_none());
        assert!(root["config"].get("data_dir").is_none());
        assert!(root["api"].get("ui").is_none());
        assert!(root["dns"]["cache"].get("database").is_none());
        assert!(root["dns"]["hosts"].get("USE_SYSTEM").is_none());
        assert_eq!(
            root["dns"]["ns"][0].as_str().unwrap(),
            "https://1.1.1.1/dns-query?ecs=198.51.100.0%2F24"
        );
        assert!(root["dns"]["dns-filter"].as_array().unwrap().is_empty());

        let inbounds = root["inbounds"].as_array().unwrap();
        let reality_in = inbounds.iter().find(|i| i["name"] == "reality-in").unwrap();
        assert_eq!(
            reality_in["transport"]["config"]["private-key"],
            json!("inline-x25519-private-key")
        );
        assert_eq!(
            reality_in["transport"]["config"]["fallbacks"]
                .as_array()
                .unwrap()
                .len(),
            1
        );

        let outbounds = root["outbounds"].as_array().unwrap();
        let names: Vec<&str> = outbounds
            .iter()
            .filter_map(|o| o["name"].as_str())
            .collect();
        assert_eq!(names, vec!["wg-out", "tls-out", "v2ray-inline-out"]);

        let wg = outbounds.iter().find(|o| o["name"] == "wg-out").unwrap();
        assert_eq!(wg["private-key"], json!("inline-wg-private-key"));
        assert_eq!(wg["dns"][0], json!("tls://1.1.1.1:853"));

        let tls_out = outbounds.iter().find(|o| o["name"] == "tls-out").unwrap();
        assert!(tls_out["tls"].get("CA_FILE").is_none());
        assert!(tls_out["tls"].get("ca").is_some());

        let v2ray_out = outbounds
            .iter()
            .find(|o| o["name"] == "v2ray-inline-out")
            .unwrap();
        assert!(v2ray_out["tls"].get("CA_FILE").is_none());
        assert!(v2ray_out["transport"]["config"].get("cert").is_some());
        assert!(v2ray_out["transport"]["config"].get("key").is_none());

        let groups = root["groups"].as_array().unwrap();
        assert_eq!(groups.len(), 1);
        assert_eq!(groups[0]["name"], json!("ActiveGroup"));
        assert_eq!(groups[0]["proxies"], json!(["tls-out"]));

        let route = root["route"].as_array().unwrap();
        assert_eq!(route, &[json!("MATCH,ActiveGroup")]);
    }
}
