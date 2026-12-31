//! sing-box configuration to Clash profile.

use std::collections::{HashMap, HashSet};

use anyhow::{Result, bail};
use serde_json::{Map, Value, json};

use crate::{
    Warnings,
    builder::Builder,
    rule::{self, Expr},
    util::{array, is_set, list, object, scalar_as_string, sorted, text, yaml_bool, yaml_u16},
};

type Object = Map<String, Value>;

pub fn to_clash(config: &Object, warnings: &Warnings) -> Result<Object> {
    let mut b = Builder::new(warnings);
    let mut dns_tags = HashSet::new();
    let mut first = None;
    for (position, outbound) in array(config, "outbounds").iter().enumerate() {
        let Some(outbound) = outbound.as_object() else {
            continue;
        };
        let kind = text(outbound, "type").unwrap_or_default();
        let fallback = format!("{kind}-{}", position + 1);
        let tag = text(outbound, "tag").unwrap_or(&fallback);
        first.get_or_insert_with(|| tag.to_owned());
        match kind {
            "direct" => {
                if text(outbound, "detour").is_some() {
                    b.warn(format!("outbound {tag:?} skipped: direct with a detour"));
                } else {
                    b.alias(tag, "DIRECT");
                }
            }
            "block" => b.alias(tag, "REJECT"),
            "dns" => {
                dns_tags.insert(tag.to_owned());
            }
            "selector" | "urltest" => {
                let mut members = list(outbound.get("outbounds"));
                // The core starts with the first member.
                if let Some(default) = text(outbound, "default")
                    && let Some(at) = members.iter().position(|m| m == default)
                {
                    members[..=at].rotate_right(1);
                }
                if kind == "urltest" {
                    let mut options = Object::new();
                    copy(outbound, "url", &mut options, "url");
                    if let Some(secs) = text(outbound, "interval").and_then(seconds) {
                        options.insert("interval".to_owned(), json!(secs));
                    }
                    if let Some(tol) = yaml_u16(outbound.get("tolerance")) {
                        options.insert("tolerance".to_owned(), json!(tol));
                    }
                    b.group_with(tag, tag, "url-test", members, options);
                } else {
                    b.group(tag, tag, members);
                }
            }
            _ => match convert_outbound(kind, outbound, tag, &b) {
                Ok(proxy) => b.proxy(tag, tag, proxy),
                Err(reason) => b.warn(format!("proxy {tag:?} skipped: {reason}")),
            },
        }
    }
    for endpoint in array(config, "endpoints")
        .iter()
        .filter_map(Value::as_object)
    {
        let kind = text(endpoint, "type").unwrap_or_default();
        let tag = text(endpoint, "tag").unwrap_or(kind);
        match kind {
            "wireguard" => match wireguard(endpoint) {
                Ok(proxy) => b.proxy(tag, tag, proxy),
                Err(reason) => b.warn(format!("proxy {tag:?} skipped: {reason}")),
            },
            _ => b.warn(format!("endpoint {tag:?} skipped: unsupported type {kind}")),
        }
    }
    b.link();
    if b.proxy_tags().is_empty() {
        bail!("configuration contains no supported proxies");
    }

    let mut state = Routing {
        resolve: false,
        sniff: None,
        sets: HashMap::new(),
    };
    convert_inbounds(config, &mut b, &mut state);

    let empty = Object::new();
    let route = object(config, "route").unwrap_or(&empty);
    for set in array(route, "rule_set").iter().filter_map(Value::as_object) {
        for tag in list(set.get("tag")) {
            state.sets.insert(tag, set);
        }
    }
    let mut complete = false;
    for (position, rule) in array(route, "rules").iter().enumerate() {
        let Some(rule) = rule.as_object() else {
            continue;
        };
        if convert_route_rule(rule, position + 1, &dns_tags, &mut state, &mut b) {
            complete = true;
            break;
        }
    }
    if !complete {
        let last = text(route, "final").map(str::to_owned).or(first);
        let target = last
            .as_deref()
            .and_then(|tag| b.name(tag))
            .map(str::to_owned);
        let target = match target {
            Some(name) => name,
            None => {
                // Sending the rest out directly would expose traffic meant for a proxy.
                b.warn("the default outbound is not available; unmatched traffic is rejected");
                "REJECT".to_owned()
            }
        };
        b.rules.push(format!("MATCH,{target}"));
    }

    if let Some(rewrite) = state.sniff {
        b.clash.insert(
            "sniffer".to_owned(),
            json!({ "enable": true, "override-destination": rewrite }),
        );
    }
    convert_dns(config, &mut b);
    convert_misc(config, &mut b);
    Ok(b.finish())
}

fn copy(src: &Object, from: &str, dst: &mut Object, to: &str) {
    if let Some(value) = src.get(from).filter(|v| is_set(v)) {
        dst.insert(to.to_owned(), value.clone());
    }
}

/// An endpoint, or an outbound as before sing-box 1.11.
fn wireguard(src: &Object) -> Result<Object, String> {
    let peers = array(src, "peers");
    if peers.len() > 1 {
        return Err("WireGuard with several peers is not supported".to_owned());
    }
    let peer = peers.first().and_then(Value::as_object).unwrap_or(src);
    let mut p = Object::new();
    p.insert("type".to_owned(), json!("wireguard"));
    let server = text(peer, "server")
        .or_else(|| peers.first().and_then(|_| text(peer, "address")))
        .ok_or("server is missing")?;
    p.insert("server".to_owned(), json!(server.trim_matches(['[', ']'])));
    copy(peer, "port", &mut p, "port");
    copy(peer, "server_port", &mut p, "port");
    copy(src, "private_key", &mut p, "private-key");
    copy(peer, "peer_public_key", &mut p, "public-key");
    copy(peer, "public_key", &mut p, "public-key");
    copy(peer, "pre_shared_key", &mut p, "pre-shared-key");
    copy(src, "reserved", &mut p, "reserved");
    copy(peer, "reserved", &mut p, "reserved");
    copy(peer, "allowed_ips", &mut p, "allowed-ips");
    copy(
        peer,
        "persistent_keepalive_interval",
        &mut p,
        "persistent-keepalive",
    );
    let addresses = if peers.is_empty() || src.contains_key("local_address") {
        "local_address"
    } else {
        "address"
    };
    copy(src, addresses, &mut p, "ip");
    copy(src, "mtu", &mut p, "mtu");
    if list(src.get("network")) == ["tcp"] {
        p.insert("udp".to_owned(), json!(false));
    }
    dial(src, &mut p);
    Ok(p)
}

fn convert_outbound(
    kind: &str,
    src: &Object,
    tag: &str,
    b: &Builder<'_>,
) -> Result<Object, String> {
    if kind == "wireguard" {
        return wireguard(src);
    }
    let clash_kind = match kind {
        "vless" => "vless",
        "shadowsocks" => "ss",
        "hysteria2" => "hysteria2",
        "tuic" => "tuic",
        "anytls" => "anytls",
        "naive" => "naive",
        "socks" => "socks5",
        "http" => "http",
        other => return Err(format!("unsupported type {other}")),
    };
    let mut p = Object::new();
    p.insert("type".to_owned(), json!(clash_kind));
    let server = text(src, "server").ok_or("server is missing")?;
    p.insert("server".to_owned(), json!(server.trim_matches(['[', ']'])));

    let hop_ports = list(src.get("server_ports"));
    let hop_ports = rule::ports(&hop_ports).map(|ports| ports.replace('/', ","));
    let port = yaml_u16(src.get("server_port"))
        .filter(|p| *p > 0)
        .or_else(|| {
            // Hysteria 2 may only have a hopping range; start with its first port.
            hop_ports.as_ref()?.split([',', '-']).next()?.parse().ok()
        });
    p.insert(
        "port".to_owned(),
        json!(port.ok_or("server port is missing")?),
    );

    let networks = list(src.get("network"));
    if networks.iter().any(|n| n == "udp") && !networks.iter().any(|n| n == "tcp") {
        return Err("UDP-only nodes are not supported".to_owned());
    }
    if matches!(
        kind,
        "vless" | "shadowsocks" | "hysteria2" | "anytls" | "tuic" | "naive"
    ) && networks == ["tcp"]
    {
        p.insert("udp".to_owned(), json!(false));
    }
    if matches!(kind, "vless" | "shadowsocks" | "anytls" | "naive") {
        copy(src, "tcp_fast_open", &mut p, "tfo");
    }
    if object(src, "multiplex").is_some_and(|m| {
        yaml_bool(m.get("enabled")) == Some(true) && yaml_bool(m.get("padding")) == Some(true)
    }) {
        b.warn(format!(
            "proxy {tag:?}: multiplex is not used; a server that requires padding will refuse it"
        ));
    }
    let tls = object(src, "tls").filter(|t| yaml_bool(t.get("enabled")) == Some(true));

    match kind {
        "vless" => {
            copy(src, "uuid", &mut p, "uuid");
            copy(src, "flow", &mut p, "flow");
            vless_transport(src, &mut p)?;
            if let Some(tls) = tls {
                p.insert("tls".to_owned(), json!(true));
                tls_options(tls, &mut p, tag, b);
                let reality =
                    object(tls, "reality").filter(|r| yaml_bool(r.get("enabled")) == Some(true));
                if let Some(reality) = reality {
                    let mut opts = Object::new();
                    copy(reality, "public_key", &mut opts, "public-key");
                    copy(reality, "short_id", &mut opts, "short-id");
                    p.insert("reality-opts".to_owned(), Value::Object(opts));
                }
            }
        }
        "shadowsocks" => {
            copy(src, "method", &mut p, "cipher");
            copy(src, "password", &mut p, "password");
            if let Some(plugin) = text(src, "plugin").map(str::trim).filter(|s| !s.is_empty()) {
                let builtin = matches!(
                    plugin.to_ascii_lowercase().as_str(),
                    "obfs" | "simple-obfs" | "obfs-local" | "v2ray-plugin"
                );
                if builtin {
                    p.insert("plugin".to_owned(), json!(plugin));
                    copy(src, "plugin_opts", &mut p, "plugin-opts");
                } else {
                    return Err(format!("unsupported external plugin {plugin}"));
                }
            }
            match src.get("udp_over_tcp") {
                Some(Value::Object(uot)) if yaml_bool(uot.get("enabled")) == Some(true) => {
                    p.insert("udp-over-tcp".to_owned(), json!(true));
                    copy(uot, "version", &mut p, "udp-over-tcp-version");
                }
                Some(Value::Bool(true)) => {
                    p.insert("udp-over-tcp".to_owned(), json!(true));
                }
                _ => {}
            }
        }
        "hysteria2" => {
            copy(src, "password", &mut p, "password");
            copy(src, "up_mbps", &mut p, "up");
            copy(src, "down_mbps", &mut p, "down");
            if let Some(ports) = hop_ports {
                p.insert("ports".to_owned(), json!(ports));
                if let Some(secs) = text(src, "hop_interval").and_then(seconds) {
                    p.insert("hop-interval".to_owned(), json!(secs));
                }
            }
            if let Some(obfs) = object(src, "obfs")
                && let Some(kind) = text(obfs, "type")
            {
                p.insert("obfs".to_owned(), json!(kind));
                copy(obfs, "password", &mut p, "obfs-password");
            }
            tls_options(tls.ok_or("TLS is not enabled")?, &mut p, tag, b);
        }
        "anytls" => {
            copy(src, "password", &mut p, "password");
            copy(src, "client_metadata", &mut p, "client-metadata");
            copy(src, "min_idle_session", &mut p, "min-idle-session");
            for (from, to) in [
                ("idle_session_check_interval", "idle-session-check-interval"),
                ("idle_session_timeout", "idle-session-timeout"),
            ] {
                if let Some(raw) = text(src, from) {
                    if let Some(secs) = seconds(raw) {
                        p.insert(to.to_owned(), json!(secs));
                    } else if !raw.trim().is_empty() {
                        p.insert(to.to_owned(), json!(raw.trim()));
                    }
                } else {
                    copy(src, from, &mut p, to);
                }
            }
            let tls_src = tls.ok_or("TLS is not enabled")?;
            tls_options(tls_src, &mut p, tag, b);
            copy(tls_src, "disable_sni", &mut p, "disable-sni");
        }
        "naive" => {
            copy(src, "username", &mut p, "username");
            copy(src, "password", &mut p, "password");
            copy(src, "insecure_concurrency", &mut p, "insecure-concurrency");
            copy(src, "quic", &mut p, "quic");
            copy(
                src,
                "quic_congestion_control",
                &mut p,
                "quic-congestion-control",
            );
            if let Some(extra) = object(src, "extra_headers") {
                let headers: Object = extra
                    .iter()
                    .filter_map(|(k, v)| Some((k.clone(), json!(list(Some(v)).first()?))))
                    .collect();
                if !headers.is_empty() {
                    p.insert("extra-headers".to_owned(), Value::Object(headers));
                }
            }
            match src.get("udp_over_tcp") {
                Some(Value::Object(uot)) => {
                    let enabled = yaml_bool(uot.get("enabled")).unwrap_or(true);
                    p.insert("udp-over-tcp".to_owned(), json!(enabled));
                    if enabled {
                        copy(uot, "version", &mut p, "udp-over-tcp-version");
                    }
                }
                Some(Value::Bool(enabled)) => {
                    p.insert("udp-over-tcp".to_owned(), json!(enabled));
                }
                _ => {}
            }
            let tls_src = tls.ok_or("TLS is not enabled")?;
            tls_options(tls_src, &mut p, tag, b);
            copy(tls_src, "disable_sni", &mut p, "disable-sni");
        }
        "tuic" => {
            if yaml_bool(src.get("udp_over_stream")) == Some(true)
                && text(src, "udp_relay_mode").is_some_and(|s| !s.is_empty())
            {
                return Err("udp_over_stream conflicts with udp_relay_mode".to_owned());
            }
            copy(src, "uuid", &mut p, "uuid");
            copy(src, "password", &mut p, "password");
            copy(src, "congestion_control", &mut p, "congestion-controller");
            copy(src, "udp_relay_mode", &mut p, "udp-relay-mode");
            copy(src, "udp_over_stream", &mut p, "udp-over-stream");
            copy(src, "zero_rtt_handshake", &mut p, "reduce-rtt");
            copy(src, "heartbeat", &mut p, "heartbeat");
            copy(src, "idle_timeout", &mut p, "idle-timeout");
            copy(src, "keep_alive_period", &mut p, "keep-alive-period");
            copy(
                src,
                "stream_receive_window",
                &mut p,
                "stream-receive-window",
            );
            copy(
                src,
                "connection_receive_window",
                &mut p,
                "connection-receive-window",
            );
            copy(
                src,
                "max_concurrent_streams",
                &mut p,
                "max-concurrent-streams",
            );
            copy(src, "initial_packet_size", &mut p, "initial-packet-size");
            copy(
                src,
                "disable_path_mtu_discovery",
                &mut p,
                "disable-mtu-discovery",
            );
            let tls_src = tls.ok_or("TLS is not enabled")?;
            tls_options(tls_src, &mut p, tag, b);
            if !p.contains_key("alpn") {
                p.insert("alpn".to_owned(), json!([]));
            }
            copy(tls_src, "disable_sni", &mut p, "disable-sni");
        }
        _ => {
            if kind == "socks" && text(src, "version").is_some_and(|v| v != "5") {
                return Err("only SOCKS5 is supported".to_owned());
            }
            copy(src, "username", &mut p, "username");
            copy(src, "password", &mut p, "password");
            if kind == "http" {
                if src.get("path").is_some_and(is_set) || src.get("headers").is_some_and(is_set) {
                    return Err("a custom HTTP path or headers are not supported".to_owned());
                }
                if let Some(tls) = tls {
                    p.insert("tls".to_owned(), json!(true));
                    tls_options(tls, &mut p, tag, b);
                }
            }
        }
    }
    dial(src, &mut p);
    Ok(p)
}

/// How the connection to the server is made.
fn dial(src: &Object, p: &mut Object) {
    copy(src, "detour", p, "dialer-proxy");
    copy(src, "bind_interface", p, "interface-name");
    let bind: Vec<String> = ["inet4_bind_address", "inet6_bind_address"]
        .iter()
        .filter_map(|key| text(src, key).map(str::to_owned))
        .collect();
    if !bind.is_empty() {
        p.insert("bind-address".to_owned(), json!(bind));
    }
}

fn tls_options(tls: &Object, p: &mut Object, tag: &str, b: &Builder<'_>) {
    copy(tls, "server_name", p, "servername");
    copy(tls, "server_name", p, "sni");
    copy(tls, "insecure", p, "skip-cert-verify");
    if tls.get("certificate_path").is_some_and(is_set) {
        b.warn(format!(
            "proxy {tag:?}: ignored certificate_path in subscription"
        ));
    }
    let alpn = list(tls.get("alpn"));
    if !alpn.is_empty() {
        p.insert("alpn".to_owned(), json!(alpn));
    }
    if let Some(ech) = object(tls, "ech").filter(|e| yaml_bool(e.get("enabled")) == Some(true)) {
        // PEM lines around one Base64 ECHConfigList.
        let config: String = list(ech.get("config"))
            .iter()
            .flat_map(|s| s.lines())
            .map(str::trim)
            .filter(|line| !line.starts_with("-----"))
            .collect();
        if config.is_empty() {
            b.warn(format!(
                "proxy {tag:?}: ignored ECH, which has no inline configuration"
            ));
        } else {
            p.insert("ech-config".to_owned(), json!(config));
        }
    }
    if let Some(inline_ca) = inline_pem_from_value(tls.get("certificate")) {
        p.insert("ca".to_owned(), json!(inline_ca));
    } else if tls.get("certificate").is_some_and(is_set) {
        b.warn(format!("proxy {tag:?}: ignored TLS option certificate"));
    }
    for key in [
        "certificate_sha256",
        "certificate_public_key_sha256",
        "client_certificate",
        "client_certificate_path",
        "client_key",
        "client_key_path",
        "disable_sni",
    ] {
        if key == "disable_sni" && matches!(text(p, "type"), Some("tuic" | "anytls" | "naive")) {
            continue;
        }
        if tls.get(key).is_some_and(is_set) {
            b.warn(format!("proxy {tag:?}: ignored TLS option {key}"));
        }
    }
}

fn inline_pem_from_value(val: Option<&Value>) -> Option<String> {
    let lines = list(val);
    if lines.is_empty() {
        return None;
    }
    let joined = lines.join("\n");
    joined
        .trim_start()
        .starts_with("-----BEGIN ")
        .then_some(joined)
}

fn vless_transport(src: &Object, p: &mut Object) -> Result<(), String> {
    let Some(transport) = object(src, "transport") else {
        return Ok(());
    };
    match text(transport, "type") {
        None => Ok(()),
        Some("ws") => {
            let mut opts = Object::new();
            copy(transport, "path", &mut opts, "path");
            copy(transport, "max_early_data", &mut opts, "max-early-data");
            copy(
                transport,
                "early_data_header_name",
                &mut opts,
                "early-data-header-name",
            );
            // sing-box puts early data in the path unless a header is named.
            if opts.contains_key("max-early-data") && !opts.contains_key("early-data-header-name") {
                opts.remove("max-early-data");
            }
            let headers: Object = object(transport, "headers")
                .into_iter()
                .flatten()
                .filter_map(|(k, v)| Some((k.clone(), json!(list(Some(v)).first()?))))
                .collect();
            if !headers.is_empty() {
                opts.insert("headers".to_owned(), Value::Object(headers));
            }
            p.insert("network".to_owned(), json!("ws"));
            p.insert("ws-opts".to_owned(), Value::Object(opts));
            Ok(())
        }
        Some(other) => Err(format!("unsupported transport {other}")),
    }
}

/// Whole seconds of a Go duration such as `1m30s`.
fn seconds(raw: &str) -> Option<u64> {
    let mut rest = raw;
    let mut total = 0.0;
    while !rest.is_empty() {
        let digits = rest.find(|c: char| !c.is_ascii_digit() && c != '.')?;
        let value: f64 = rest[..digits].parse().ok()?;
        rest = &rest[digits..];
        let unit = rest
            .find(|c: char| c.is_ascii_digit())
            .unwrap_or(rest.len());
        total += value
            * match &rest[..unit] {
                "ms" => 0.001,
                "s" => 1.0,
                "m" => 60.0,
                "h" => 3600.0,
                "d" => 86400.0,
                _ => return None,
            };
        rest = &rest[unit..];
    }
    (total >= 1.0).then_some(total as u64)
}

struct Routing<'a> {
    /// Whether an earlier step resolves domains, so that IP rules apply to them.
    resolve: bool,
    /// Whether sniffing is on, and if so whether it rewrites the destination.
    sniff: Option<bool>,
    sets: HashMap<String, &'a Object>,
}

fn convert_inbounds(config: &Object, b: &mut Builder<'_>, state: &mut Routing<'_>) {
    for (position, inbound) in array(config, "inbounds").iter().enumerate() {
        let Some(inbound) = inbound.as_object() else {
            continue;
        };
        if yaml_bool(inbound.get("sniff")) == Some(true) {
            let rewrite = yaml_bool(inbound.get("sniff_override_destination")).unwrap_or(false);
            state.sniff = Some(state.sniff.unwrap_or(false) || rewrite);
        }
        state.resolve |= text(inbound, "domain_strategy").is_some();
        let kind = text(inbound, "type").unwrap_or_default();
        let fallback = format!("{kind}-{}", position + 1);
        let tag = text(inbound, "tag").unwrap_or(&fallback);
        match kind {
            "mixed" | "socks" | "http" => {}
            // The caller decides how traffic is captured.
            "tun" | "redirect" | "tproxy" => continue,
            _ => {
                b.warn(format!("inbound {tag:?} skipped: unsupported type {kind}"));
                continue;
            }
        }
        if object(inbound, "tls").is_some_and(|t| yaml_bool(t.get("enabled")) == Some(true)) {
            b.warn(format!(
                "inbound {tag:?} skipped: TLS inbounds are not converted"
            ));
            continue;
        }
        let mut listener = Object::new();
        listener.insert("type".to_owned(), json!(kind));
        // sing-box listens on loopback unless told otherwise.
        let listen = text(inbound, "listen").unwrap_or("127.0.0.1");
        listener.insert("listen".to_owned(), json!(listen));
        copy(inbound, "listen_port", &mut listener, "port");
        copy(inbound, "users", &mut listener, "users");
        b.listener(tag, listener);
    }
}

/// Returns whether the rule matches everything, so that later ones are unreachable.
fn convert_route_rule(
    rule: &Object,
    position: usize,
    dns_tags: &HashSet<String>,
    state: &mut Routing<'_>,
    b: &mut Builder<'_>,
) -> bool {
    let outbound = text(rule, "outbound");
    let target = match text(rule, "action").unwrap_or("route") {
        "route" | "bypass" => match outbound {
            // The core answers DNS itself.
            Some(tag) if dns_tags.contains(tag) => return false,
            Some(tag) => b.name(tag).map(str::to_owned),
            None if text(rule, "action") == Some("bypass") => Some("DIRECT".to_owned()),
            None => None,
        },
        "reject" => Some("REJECT".to_owned()),
        "sniff" => {
            state.sniff.get_or_insert(false);
            return false;
        }
        "resolve" => {
            state.resolve = true;
            return false;
        }
        "hijack-dns" | "route-options" => return false,
        other => {
            b.warn(format!(
                "route rule {position} skipped: unsupported action {other}"
            ));
            return false;
        }
    };
    // `mode: global` and `mode: direct` are built into the core.
    if text(rule, "clash_mode")
        .is_some_and(|m| m.eq_ignore_ascii_case("global") || m.eq_ignore_ascii_case("direct"))
    {
        return false;
    }
    let Some(target) = target else {
        b.warn(format!(
            "route rule {position} skipped: its outbound is not available"
        ));
        return false;
    };
    match condition(rule, state, b, 0, &mut { MAX_RULE_NODES }) {
        Ok(expr) => {
            b.rules.extend(expr.rules(&target, state.resolve));
            expr == Expr::Any
        }
        Err(reason) => {
            b.warn(format!("route rule {position} skipped: {reason}"));
            false
        }
    }
}

const MAX_DEPTH: usize = 32;
const MAX_RULE_NODES: usize = 16_384;

fn condition(
    rule: &Object,
    state: &Routing<'_>,
    b: &Builder<'_>,
    depth: usize,
    budget: &mut usize,
) -> Result<Expr, String> {
    if depth > MAX_DEPTH {
        return Err("rules are nested too deeply".to_owned());
    }
    if *budget == 0 {
        return Err("rule expansion exceeds complexity limit".to_owned());
    }
    *budget -= 1;
    let expr = if text(rule, "type") == Some("logical") {
        let mut parts = Vec::new();
        for item in array(rule, "rules").iter().filter_map(Value::as_object) {
            parts.push(condition(item, state, b, depth + 1, budget)?);
        }
        if parts.is_empty() {
            return Err("logical rule without conditions".to_owned());
        }
        match text(rule, "mode") {
            Some("and") => Expr::all(parts),
            Some("or") => Expr::any_of(parts),
            _ => return Err("logical rule without a mode".to_owned()),
        }
    } else {
        default_condition(rule, state, b, depth, budget)?
    };
    if yaml_bool(rule.get("invert")) == Some(true) && expr != Expr::Any {
        return Ok(Expr::Not(Box::new(expr)));
    }
    Ok(expr)
}

/// Conditions on the destination address are alternatives, and so are those on the destination
/// port and on the source address and port. Everything else must hold at the same time.
fn default_condition(
    rule: &Object,
    state: &Routing<'_>,
    b: &Builder<'_>,
    depth: usize,
    budget: &mut usize,
) -> Result<Expr, String> {
    let mut destination = Vec::new();
    let mut source = Vec::new();
    let mut ports = Vec::new();
    let mut source_ports = Vec::new();
    let mut parts = Vec::new();
    for (key, value) in sorted(rule) {
        let items = list(Some(value));
        let each = |convert: &dyn Fn(&str) -> Option<Expr>| -> Result<Vec<Expr>, String> {
            items
                .iter()
                .map(|raw| convert(raw))
                .collect::<Option<Vec<_>>>()
                .filter(|list| !list.is_empty())
                .ok_or_else(|| format!("unsupported value in {key}"))
        };
        let joined = |kind| -> Result<Expr, String> {
            if items.iter().any(|s| s.contains('/')) {
                return Err(format!("unsupported value in {key}"));
            }
            Expr::atom(kind, items.join("/")).ok_or_else(|| format!("unsupported value in {key}"))
        };
        match key.as_str() {
            // Not conditions.
            "type"
            | "action"
            | "outbound"
            | "invert"
            | "method"
            | "no_drop"
            | "override_address"
            | "override_port"
            | "network_strategy"
            | "fallback_delay"
            | "udp_disable_domain_unmapping"
            | "udp_connect"
            | "udp_timeout"
            | "tls_fragment"
            | "tls_fragment_fallback_delay"
            | "tls_record_fragment"
            | "rule_set_ip_cidr_match_source"
            | "rule_set_ipcidr_match_source" => {}
            "domain" => destination.extend(each(&|v| Expr::atom("DOMAIN", v))?),
            "domain_suffix" => destination.extend(each(&|v| match v.strip_prefix('.') {
                // A leading dot excludes the domain itself.
                Some(rest) => Some(Expr::all(vec![
                    Expr::atom("DOMAIN-SUFFIX", rest)?,
                    Expr::Not(Box::new(Expr::atom("DOMAIN", rest)?)),
                ])),
                None => Expr::atom("DOMAIN-SUFFIX", v),
            })?),
            "domain_keyword" => destination.extend(each(&|v| Expr::atom("DOMAIN-KEYWORD", v))?),
            "domain_regex" => destination.extend(each(&|v| Expr::atom("DOMAIN-REGEX", v))?),
            "geosite" => destination.extend(each(&|v| Expr::atom("GEOSITE", v))?),
            "geoip" => destination.extend(each(&|v| Expr::ip("GEOIP", rule::geoip(v)))?),
            "ip_cidr" => destination.extend(each(&|v| Expr::ip("IP-CIDR", rule::cidr(v)?))?),
            "ip_is_private" => destination.extend(Expr::ip("GEOIP", "LAN")),
            "rule_set" => {
                if [
                    "rule_set_ip_cidr_match_source",
                    "rule_set_ipcidr_match_source",
                ]
                .iter()
                .any(|key| yaml_bool(rule.get(*key)) == Some(true))
                {
                    return Err("rule sets matching the source IP are not supported".to_owned());
                }
                for tag in &items {
                    destination.push(rule_set(tag, state, b, depth, budget)?);
                }
            }
            "source_geoip" => source.extend(each(&|v| Expr::atom("SRC-GEOIP", rule::geoip(v)))?),
            "source_ip_cidr" => {
                source.extend(each(&|v| Expr::atom("SRC-IP-CIDR", rule::cidr(v)?))?);
            }
            "source_ip_is_private" => source.extend(Expr::atom("SRC-GEOIP", "LAN")),
            "port" | "port_range" => ports.extend(items),
            "source_port" | "source_port_range" => source_ports.extend(items),
            "network" => parts.push(rule::network(&items).ok_or("invalid network")?),
            "inbound" => {
                let known: Vec<&str> = items.iter().filter_map(|tag| b.inbound_name(tag)).collect();
                if known.is_empty() {
                    return Err("its inbound was not converted".to_owned());
                }
                parts.push(Expr::atom("IN-NAME", known.join("/")).ok_or("invalid inbound")?);
            }
            "auth_user" => parts.push(joined("IN-USER")?),
            "user_id" => parts.push(joined("UID")?),
            // Android reports the package as the process name.
            "process_name" | "package_name" => {
                parts.push(Expr::any_of(each(&|v| Expr::atom("PROCESS-NAME", v))?));
            }
            "package_name_regex" => {
                parts.push(Expr::any_of(each(&|v| {
                    Expr::atom("PROCESS-NAME-REGEX", v)
                })?));
            }
            "process_path" => {
                parts.push(Expr::any_of(each(&|v| Expr::atom("PROCESS-PATH", v))?));
            }
            "process_path_regex" => {
                parts.push(Expr::any_of(each(&|v| {
                    Expr::atom("PROCESS-PATH-REGEX", v)
                })?));
            }
            other => return Err(format!("unsupported condition {other}")),
        }
    }
    for (kind, items) in [("DST-PORT", ports), ("SRC-PORT", source_ports)] {
        if !items.is_empty() {
            let atom = rule::ports(&items).and_then(|value| Expr::atom(kind, value));
            parts.push(atom.ok_or("invalid port")?);
        }
    }
    for list in [source, destination] {
        if !list.is_empty() {
            parts.push(Expr::any_of(list));
        }
    }
    Ok(Expr::all(parts))
}

fn rule_set(
    tag: &str,
    state: &Routing<'_>,
    b: &Builder<'_>,
    depth: usize,
    budget: &mut usize,
) -> Result<Expr, String> {
    let set = state
        .sets
        .get(tag)
        .ok_or_else(|| format!("rule set {tag:?} is not defined"))?;
    if text(set, "type").unwrap_or("inline") == "inline" {
        let mut parts = Vec::new();
        for rule in array(set, "rules").iter().filter_map(Value::as_object) {
            parts.push(condition(rule, state, b, depth + 1, budget)?);
        }
        if parts.is_empty() {
            return Err(format!("rule set {tag:?} is empty"));
        }
        return Ok(Expr::any_of(parts));
    }
    // The core cannot read sing-box rule sets. The common ones are built from the same GeoIP and
    // GeoSite data that the core has, so use that instead.
    let file = text(set, "url")
        .or_else(|| text(set, "path"))
        .unwrap_or(tag);
    let file = file.split(['?', '#']).next().unwrap_or(file);
    let stem = file.rsplit(['/', '\\']).next().unwrap_or(file);
    let stem = stem.trim_end_matches(".srs").trim_end_matches(".json");
    [stem, tag]
        .iter()
        .find_map(|name| {
            if let Some(code) = name.strip_prefix("geosite-") {
                Expr::atom("GEOSITE", code)
            } else {
                let code = name.strip_prefix("geoip-")?;
                Expr::ip("GEOIP", rule::geoip(code))
            }
        })
        .ok_or_else(|| format!("rule set {tag:?} is not a geosite or geoip set"))
}

fn convert_dns(config: &Object, b: &mut Builder<'_>) {
    let Some(dns) = object(config, "dns") else {
        return;
    };
    let mut out = Object::new();
    let mut direct = Vec::new();
    let mut proxied = Vec::new();
    let mut hosts = Object::new();
    for server in array(dns, "servers").iter().filter_map(Value::as_object) {
        if text(server, "type") == Some("fakeip") {
            copy(server, "inet4_range", &mut out, "fake-ip-range");
            continue;
        }
        if text(server, "type") == Some("hosts") {
            for (host, value) in object(server, "predefined").into_iter().flatten() {
                hosts.insert(host.clone(), json!(list(Some(value))));
            }
            continue;
        }
        let Some(address) = dns_address(server) else {
            if text(server, "address") != Some("fakeip") {
                let tag = text(server, "tag").unwrap_or("?");
                b.warn(format!("DNS server {tag:?} skipped: unsupported type"));
            }
            continue;
        };
        let through_proxy = text(server, "detour")
            .is_some_and(|tag| b.name(tag).is_none_or(|name| name != "DIRECT"));
        let list = if through_proxy {
            &mut proxied
        } else {
            &mut direct
        };
        if !list.contains(&address) {
            list.push(address);
        }
    }
    // The core only resolves what it dials directly, so servers behind a proxy are a last resort.
    let servers = if direct.is_empty() { proxied } else { direct };
    if !servers.is_empty() {
        let plain: Vec<&String> = servers
            .iter()
            .filter(|s| {
                let host = s.rsplit("://").next().unwrap_or(s);
                *s == "system"
                    || (!s.contains("://") || s.starts_with("udp://"))
                        && (host.parse::<std::net::IpAddr>().is_ok()
                            || host.parse::<std::net::SocketAddr>().is_ok())
            })
            .collect();
        out.insert("default-nameserver".to_owned(), json!(plain));
        out.insert("nameserver".to_owned(), json!(servers));
    }
    if let Some(fake) = object(dns, "fakeip") {
        copy(fake, "inet4_range", &mut out, "fake-ip-range");
    }
    if text(dns, "strategy") == Some("ipv4_only") {
        out.insert("ipv6".to_owned(), json!(false));
    }
    if !array(dns, "rules").is_empty() {
        b.warn("DNS rules are not converted; the core resolves proxied domains remotely");
    }
    if !hosts.is_empty() {
        b.clash.insert("hosts".to_owned(), Value::Object(hosts));
    }
    if !out.is_empty() {
        out.insert("enable".to_owned(), json!(true));
        b.clash.insert("dns".to_owned(), Value::Object(out));
    }
}

fn dns_address(server: &Object) -> Option<String> {
    // Before 1.12 a server was a single address.
    if let Some(address) = text(server, "address") {
        return match address {
            "local" => Some("system".to_owned()),
            _ if address.starts_with("dhcp://") => Some("system".to_owned()),
            _ => {
                let scheme = address.split_once("://").map(|(scheme, _)| scheme);
                matches!(
                    scheme,
                    None | Some("udp" | "tcp" | "tls" | "https" | "quic")
                )
                .then(|| address.to_owned())
                .filter(|a| a != "fakeip")
            }
        };
    }
    let kind = text(server, "type")?;
    if matches!(kind, "local" | "dhcp") {
        return Some("system".to_owned());
    }
    if !matches!(kind, "udp" | "tcp" | "tls" | "https" | "quic") {
        return None;
    }
    let host = text(server, "server")?;
    let port = yaml_u16(server.get("server_port"));
    let mut address = if host.contains(':') {
        format!("[{}]", host.trim_matches(['[', ']']))
    } else {
        host.to_owned()
    };
    if let Some(port) = port {
        address.push_str(&format!(":{port}"));
    }
    if kind == "udp" {
        // Plain `IP[:port]` also works as a bootstrap server.
        return Some(if port.is_none() {
            host.to_owned()
        } else {
            address
        });
    }
    let path = match kind {
        "https" => text(server, "path").unwrap_or("/dns-query"),
        _ => "",
    };
    Some(format!("{kind}://{address}{path}"))
}

fn convert_misc(config: &Object, b: &mut Builder<'_>) {
    if let Some(log) = object(config, "log") {
        let level = match text(log, "level") {
            _ if yaml_bool(log.get("disabled")) == Some(true) => Some("silent"),
            Some("trace" | "debug") => Some("debug"),
            Some("error" | "fatal" | "panic") => Some("error"),
            other => other,
        };
        if let Some(level) = level {
            b.clash.insert("log-level".to_owned(), json!(level));
        }
    }
    let api = object(config, "experimental").and_then(|e| object(e, "clash_api"));
    if let Some(api) = api {
        copy(
            api,
            "external_controller",
            &mut b.clash,
            "external-controller",
        );
        if let Some(secret) = api.get("secret").and_then(scalar_as_string) {
            b.clash.insert("secret".to_owned(), json!(secret));
        }
        if let Some(mode) = text(api, "default_mode") {
            b.clash.insert("mode".to_owned(), json!(mode));
        }
    }
    let find_process = object(config, "route").and_then(|r| yaml_bool(r.get("find_process")));
    if find_process == Some(true) {
        b.clash
            .insert("find-process-mode".to_owned(), json!("always"));
    }
}

#[cfg(test)]
mod fuzz_regression_tests {
    use crate::{Format, Options, convert};

    #[test]
    fn exponential_inline_rule_set_dag_is_bounded() {
        let mut rule_sets = Vec::new();
        for i in 0..20 {
            let next = format!("s{}", i + 1);
            rule_sets.push(serde_json::json!({
                "tag": format!("s{i}"),
                "type": "inline",
                "rules": [
                    { "rule_set": [next.clone(), next.clone(), next.clone(), next] }
                ]
            }));
        }
        rule_sets.push(serde_json::json!({
            "tag": "s20",
            "type": "inline",
            "rules": [{ "domain": ["example.com"] }]
        }));
        let doc = serde_json::json!({
            "outbounds": [{
                "type": "shadowsocks",
                "tag": "hk",
                "server": "192.0.2.1",
                "server_port": 8388,
                "method": "aes-128-gcm",
                "password": "secret"
            }],
            "route": {
                "rule_set": rule_sets,
                "rules": [{ "rule_set": "s0", "outbound": "hk" }]
            }
        });
        let raw = serde_json::to_string(&doc).unwrap();
        let converted = convert(&raw, Some(Format::SingBox), &Options::default()).unwrap();
        assert!(!converted.warnings.is_empty());
    }
}
