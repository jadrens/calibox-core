//! Xray and V2Ray configuration to Clash profile.

use std::collections::HashSet;

use anyhow::{Result, bail};
use serde_json::{Map, Value, json};

use crate::{
    Warnings,
    builder::Builder,
    rule::{self, Expr},
    util::{array, is_set, list, object, scalar_as_string, sorted, text, yaml_bool, yaml_u16},
};

type Object = Map<String, Value>;

/// Tags are only unique within one configuration of a subscription list.
fn scoped(index: usize, tag: &str) -> String {
    format!("{index}/{tag}")
}

pub fn to_clash(doc: &Value, warnings: &Warnings) -> Result<Object> {
    let configs: Vec<&Object> = match doc {
        Value::Object(root) => vec![root],
        Value::Array(items) => items.iter().filter_map(Value::as_object).collect(),
        _ => Vec::new(),
    };
    let Some(&main) = configs.first() else {
        bail!("no Xray configuration found");
    };
    let mut b = Builder::new(warnings);

    // Xray sends unmatched traffic to the first outbound. In a subscription list every
    // configuration is one server, so the first outbounds become the choices.
    let mut choices = Vec::new();
    let mut default_direct = None;
    let mut dns_tags = HashSet::new();
    for (index, config) in configs.iter().enumerate() {
        let remarks = text(config, "remarks");
        for (position, outbound) in array(config, "outbounds").iter().enumerate() {
            let Some(outbound) = outbound.as_object() else {
                continue;
            };
            let protocol = text(outbound, "protocol")
                .unwrap_or_default()
                .to_lowercase();
            let fallback = format!("{protocol}-{}", position + 1);
            let raw_tag = text(outbound, "tag").unwrap_or(&fallback);
            let tag = scoped(index, raw_tag);
            let display = match remarks {
                Some(remarks) if configs.len() > 1 && position == 0 => remarks.to_owned(),
                Some(remarks) if configs.len() > 1 => format!("{remarks} {raw_tag}"),
                _ => raw_tag.to_owned(),
            };
            let builtin = match protocol.as_str() {
                "freedom" | "direct" => Some("DIRECT"),
                "blackhole" | "block" => Some("REJECT"),
                "dns" => {
                    dns_tags.insert(tag.clone());
                    continue;
                }
                _ => None,
            };
            if let Some(builtin) = builtin {
                b.alias(&tag, builtin);
                if index == 0 && position == 0 {
                    default_direct = Some(builtin);
                }
                continue;
            }
            match convert_outbound(&protocol, outbound, &display, &b) {
                Ok(mut proxy) => {
                    if let Some(Value::String(detour)) = proxy.get_mut("dialer-proxy") {
                        *detour = scoped(index, detour);
                    }
                    b.proxy(&tag, &display, proxy);
                    if position == 0 {
                        choices.push(tag);
                    }
                }
                Err(reason) => b.warn(format!("proxy {display:?} skipped: {reason}")),
            }
        }
    }
    if configs.len() == 1 {
        for tag in b.proxy_tags() {
            if !choices.contains(&tag) {
                choices.push(tag);
            }
        }
    }

    let routing = object(main, "routing");
    let all_tags = b.proxy_tags();
    for balancer in routing
        .map(|r| array(r, "balancers"))
        .unwrap_or_default()
        .iter()
        .filter_map(Value::as_object)
    {
        let Some(tag) = text(balancer, "tag") else {
            continue;
        };
        let selectors = list(balancer.get("selector"));
        let mut members: Vec<String> = all_tags
            .iter()
            .filter(|t| selectors.iter().any(|s| t.starts_with(&scoped(0, s))))
            .cloned()
            .collect();
        let strategy = object(balancer, "strategy").and_then(|s| text(s, "type"));
        let (kind, options) = match strategy {
            Some("leastPing" | "leastLoad") => ("url-test", Object::new()),
            _ => {
                let mut opts = Object::new();
                opts.insert("strategy".to_owned(), json!("round-robin"));
                ("load-balance", opts)
            }
        };
        if let Some(fallback) = text(balancer, "fallbackTag") {
            let scoped_fb = scoped(0, fallback);
            if !members.contains(&scoped_fb) {
                members.push(scoped_fb);
            }
            b.warn(format!(
                "balancer {tag:?}: fallbackTag {fallback:?} added as a group member"
            ));
        }
        b.group_with(&balancer_tag(tag), tag, kind, members, options);
    }
    // The first outbound is the default even when a rule names it explicitly, so both follow
    // the same group.
    let first_tag = array(main, "outbounds")
        .first()
        .and_then(|o| o.get("tag"))
        .and_then(Value::as_str)
        .map(|t| scoped(0, t.trim()));
    const DEFAULT_GROUP: &str = "default";
    if default_direct.is_none() {
        if choices.is_empty() {
            bail!("configuration contains no supported proxies");
        }
        b.group(DEFAULT_GROUP, "Proxy", choices);
    }
    b.link();
    if default_direct.is_none() && b.name(DEFAULT_GROUP).is_none() {
        bail!("configuration contains no supported proxies");
    }
    let default_name = default_direct
        .or_else(|| b.name(DEFAULT_GROUP))
        .unwrap_or("DIRECT")
        .to_owned();

    convert_inbounds(main, &mut b);

    let api_tag = object(main, "api").and_then(|a| text(a, "tag"));
    let strategy = routing
        .and_then(|r| text(r, "domainStrategy"))
        .unwrap_or("AsIs")
        .to_ascii_lowercase();
    let mut second_pass = Vec::new();
    let rules = routing.map(|r| array(r, "rules")).unwrap_or_default();
    for (position, rule) in rules.iter().enumerate() {
        let Some(rule) = rule.as_object() else {
            continue;
        };
        let label = match text(rule, "ruleTag") {
            Some(tag) => format!("routing rule {tag:?}"),
            None => format!("routing rule {}", position + 1),
        };
        if yaml_bool(rule.get("enabled")) == Some(false) {
            continue;
        }
        let target = if let Some(tag) = text(rule, "outboundTag") {
            let scoped_tag = scoped(0, tag);
            // The core answers DNS itself, and its API is not reached through an outbound.
            if dns_tags.contains(&scoped_tag) || api_tag == Some(tag) {
                continue;
            }
            if default_direct.is_none() && first_tag.as_ref() == Some(&scoped_tag) {
                Some(default_name.clone())
            } else {
                b.name(&scoped_tag).map(str::to_owned)
            }
        } else {
            text(rule, "balancerTag")
                .and_then(|tag| b.name(&balancer_tag(tag)))
                .map(str::to_owned)
        };
        let Some(target) = target else {
            b.warn(format!("{label} skipped: its outbound is not available"));
            continue;
        };
        let expr = match convert_rule(rule, &b) {
            Ok(expr) => expr,
            Err(reason) => {
                b.warn(format!("{label} skipped: {reason}"));
                continue;
            }
        };
        b.rules
            .extend(expr.rules(&target, strategy == "ipondemand"));
        if strategy == "ipifnonmatch" && expr.needs_ip() {
            second_pass.extend(expr.rules(&target, true));
        }
        if expr == Expr::Any {
            break;
        }
    }
    if !b.rules.last().is_some_and(|r| r.starts_with("MATCH,")) {
        // IPIfNonMatch: only when nothing matched is the domain resolved and tried again.
        b.rules.extend(second_pass);
        b.rules.push(format!("MATCH,{default_name}"));
    }

    convert_dns(main, &mut b);
    if let Some(level) = object(main, "log").and_then(|l| text(l, "loglevel")) {
        let level = if level.eq_ignore_ascii_case("none") {
            "silent"
        } else {
            level
        };
        b.clash.insert("log-level".to_owned(), json!(level));
    }
    Ok(b.finish())
}

/// Balancers have their own namespace in Xray.
fn balancer_tag(tag: &str) -> String {
    format!("balancer/{tag}")
}

/// The server entry of an outbound: `settings.vnext[0]`, `settings.servers[0]` or, in the
/// simplified form, `settings` itself.
fn endpoint<'a>(settings: &'a Object, key: &str) -> Result<&'a Object, String> {
    match array(settings, key) {
        [] => Ok(settings),
        [one] => one
            .as_object()
            .ok_or_else(|| "invalid server entry".to_owned()),
        _ => Err("several servers in one outbound are not supported".to_owned()),
    }
}

fn first_user(server: &Object) -> &Object {
    array(server, "users")
        .first()
        .and_then(Value::as_object)
        .unwrap_or(server)
}

fn copy(src: &Object, from: &str, dst: &mut Object, to: &str) {
    if let Some(value) = src.get(from).filter(|v| is_set(v)) {
        dst.insert(to.to_owned(), value.clone());
    }
}

fn convert_outbound(
    protocol: &str,
    outbound: &Object,
    display: &str,
    b: &Builder<'_>,
) -> Result<Object, String> {
    let empty = Object::new();
    let settings = object(outbound, "settings").unwrap_or(&empty);
    let stream = object(outbound, "streamSettings").unwrap_or(&empty);
    let mut p = Object::new();

    if protocol == "wireguard" {
        wireguard(settings, &mut p)?;
        common(outbound, stream, protocol, &mut p, display, b);
        return Ok(p);
    }
    let server = match protocol {
        "vless" => endpoint(settings, "vnext")?,
        "shadowsocks" | "socks" | "http" => endpoint(settings, "servers")?,
        "hysteria" => settings,
        other => return Err(format!("unsupported protocol {other}")),
    };
    let address = text(server, "address").ok_or("server address is missing")?;
    let port = yaml_u16(server.get("port"))
        .filter(|p| *p > 0)
        .ok_or("server port is missing")?;
    p.insert("server".to_owned(), json!(address.trim_matches(['[', ']'])));
    p.insert("port".to_owned(), json!(port));

    match protocol {
        "vless" => {
            let user = first_user(server);
            p.insert("type".to_owned(), json!("vless"));
            let id = text(user, "id").ok_or("user id is missing")?;
            p.insert("uuid".to_owned(), json!(id));
            copy(user, "encryption", &mut p, "encryption");
            copy(user, "flow", &mut p, "flow");
            vless_stream(stream, &mut p, display, b)?;
        }
        "shadowsocks" => {
            plain_stream(stream)?;
            p.insert("type".to_owned(), json!("ss"));
            copy(server, "method", &mut p, "cipher");
            copy(server, "password", &mut p, "password");
            if yaml_bool(server.get("uot")) == Some(true) {
                p.insert("udp-over-tcp".to_owned(), json!(true));
                copy(server, "UoTVersion", &mut p, "udp-over-tcp-version");
            }
        }
        "socks" | "http" => {
            let user = first_user(server);
            copy(user, "user", &mut p, "username");
            copy(user, "pass", &mut p, "password");
            if protocol == "socks" {
                plain_stream(stream)?;
                p.insert("type".to_owned(), json!("socks5"));
            } else {
                p.insert("type".to_owned(), json!("http"));
                if text(stream, "security") == Some("tls") {
                    p.insert("tls".to_owned(), json!(true));
                    tls_settings(stream, &mut p, display, b);
                } else {
                    plain_stream(stream)?;
                }
            }
        }
        _ => hysteria(settings, stream, &mut p, display, b)?,
    }
    common(outbound, stream, protocol, &mut p, display, b);
    Ok(p)
}

fn wireguard(settings: &Object, p: &mut Object) -> Result<(), String> {
    let [peer] = array(settings, "peers") else {
        return Err("WireGuard needs exactly one peer".to_owned());
    };
    let peer = peer.as_object().ok_or("invalid WireGuard peer")?;
    let (host, port) = text(peer, "endpoint")
        .and_then(|endpoint| endpoint.rsplit_once(':'))
        .ok_or("server address is missing")?;
    p.insert("type".to_owned(), json!("wireguard"));
    p.insert("server".to_owned(), json!(host.trim_matches(['[', ']'])));
    p.insert("port".to_owned(), json!(port));
    copy(settings, "secretKey", p, "private-key");
    copy(settings, "address", p, "ip");
    copy(settings, "reserved", p, "reserved");
    copy(settings, "mtu", p, "mtu");
    copy(peer, "publicKey", p, "public-key");
    copy(peer, "preSharedKey", p, "pre-shared-key");
    copy(peer, "keepAlive", p, "persistent-keepalive");
    copy(peer, "allowedIPs", p, "allowed-ips");
    Ok(())
}

/// How the connection to the server is made.
fn common(
    outbound: &Object,
    stream: &Object,
    protocol: &str,
    p: &mut Object,
    display: &str,
    b: &Builder<'_>,
) {
    if let Some(sockopt) = object(stream, "sockopt") {
        copy(sockopt, "dialerProxy", p, "dialer-proxy");
        copy(sockopt, "interface", p, "interface-name");
        if matches!(protocol, "vless" | "shadowsocks")
            && sockopt.get("tcpFastOpen").is_some_and(is_set)
        {
            p.insert("tfo".to_owned(), json!(true));
        }
        if sockopt.get("mark").is_some_and(is_set) {
            b.warn(format!(
                "proxy {display:?}: ignored sockopt mark; the core sets its own routing mark"
            ));
        }
    }
    if let Some(tag) = object(outbound, "proxySettings").and_then(|s| text(s, "tag")) {
        p.insert("dialer-proxy".to_owned(), json!(tag));
    }
    if let Some(ip) = text(outbound, "sendThrough")
        && ip.parse::<std::net::IpAddr>().is_ok()
    {
        p.insert("bind-address".to_owned(), json!(ip));
    }
}

fn network_of(stream: &Object) -> String {
    text(stream, "network")
        .or_else(|| text(stream, "method"))
        .unwrap_or("raw")
        .to_ascii_lowercase()
}

/// Rejects disguises that would make the connection unreadable for a plain client.
fn check_masks(stream: &Object) -> Result<(), String> {
    let masked = object(stream, "finalmask")
        .is_some_and(|m| !array(m, "tcp").is_empty() || !array(m, "udp").is_empty());
    let header = ["rawSettings", "tcpSettings"]
        .iter()
        .filter_map(|key| object(stream, key))
        .filter_map(|s| object(s, "header"))
        .filter_map(|h| text(h, "type"))
        .any(|kind| kind != "none");
    if masked || header {
        return Err("traffic masks and fake headers are not supported".to_owned());
    }
    Ok(())
}

fn plain_stream(stream: &Object) -> Result<(), String> {
    check_masks(stream)?;
    let network = network_of(stream);
    let security = text(stream, "security").unwrap_or("none");
    if !matches!(network.as_str(), "raw" | "tcp") || security != "none" {
        return Err(format!(
            "unsupported transport {network} with security {security}"
        ));
    }
    Ok(())
}

fn tls_settings(stream: &Object, p: &mut Object, display: &str, b: &Builder<'_>) {
    let Some(tls) = object(stream, "tlsSettings") else {
        return;
    };
    copy(tls, "serverName", p, "servername");
    copy(tls, "serverName", p, "sni");
    copy(tls, "allowInsecure", p, "skip-cert-verify");
    let alpn = list(tls.get("alpn"));
    if !alpn.is_empty() {
        p.insert("alpn".to_owned(), json!(alpn));
    }
    if let Some(ech) = text(tls, "echConfigList") {
        if ech.contains("://") {
            b.warn(format!(
                "proxy {display:?}: ignored ECH, which is looked up over DNS"
            ));
        } else {
            p.insert("ech-config".to_owned(), json!(ech));
        }
    }
    if text(tls, "verifyPeerCertByName").is_some() {
        b.warn(format!("proxy {display:?}: ignored verifyPeerCertByName"));
    }
}

fn vless_stream(
    stream: &Object,
    p: &mut Object,
    display: &str,
    b: &Builder<'_>,
) -> Result<(), String> {
    check_masks(stream)?;
    let network = match network_of(stream).as_str() {
        "raw" | "tcp" => "tcp",
        "ws" | "websocket" => "ws",
        "xhttp" | "splithttp" => "xhttp",
        other => return Err(format!("unsupported transport {other}")),
    };
    p.insert("network".to_owned(), json!(network));
    match text(stream, "security").unwrap_or("none") {
        "none" => {}
        "tls" => {
            p.insert("tls".to_owned(), json!(true));
            tls_settings(stream, p, display, b);
            if object(stream, "tlsSettings")
                .is_some_and(|t| text(t, "pinnedPeerCertSha256").is_some())
            {
                b.warn(format!(
                    "proxy {display:?}: ignored the certificate pin; a self-signed certificate will be rejected"
                ));
            }
        }
        "reality" => {
            let empty = Object::new();
            let src = object(stream, "realitySettings").unwrap_or(&empty);
            let mut reality = Object::new();
            copy(src, "publicKey", &mut reality, "public-key");
            // Newer releases call the public key a password.
            copy(src, "password", &mut reality, "public-key");
            copy(src, "shortId", &mut reality, "short-id");
            copy(src, "mldsa65Verify", &mut reality, "mldsa65-verify");
            let splice = ["enable-ech-splice", "enableEchSplice"]
                .iter()
                .any(|key| yaml_bool(src.get(*key)) == Some(true));
            if splice {
                copy(src, "spliceSecret", &mut reality, "ech-splice-secret");
            }
            copy(src, "serverName", p, "servername");
            p.insert("tls".to_owned(), json!(true));
            p.insert("reality-opts".to_owned(), Value::Object(reality));
        }
        other => return Err(format!("unsupported security {other}")),
    }

    if network == "ws" {
        let empty = Object::new();
        let ws = object(stream, "wsSettings").unwrap_or(&empty);
        let mut opts = Object::new();
        if let Some(path) = text(ws, "path") {
            let (path, early_data) = split_early_data(path);
            opts.insert("path".to_owned(), json!(path));
            if let Some(size) = early_data {
                opts.insert("max-early-data".to_owned(), json!(size));
            }
        }
        let mut headers = object(ws, "headers").cloned().unwrap_or_default();
        if let Some(host) = text(ws, "host") {
            headers.retain(|k, _| !k.eq_ignore_ascii_case("host"));
            headers.insert("Host".to_owned(), json!(host));
        }
        if !headers.is_empty() {
            opts.insert("headers".to_owned(), Value::Object(headers));
        }
        p.insert("ws-opts".to_owned(), Value::Object(opts));
    } else if network == "xhttp" {
        let settings =
            object(stream, "xhttpSettings").or_else(|| object(stream, "splithttpSettings"));
        let mut opts = Object::new();
        if let Some(settings) = settings {
            xhttp_options(settings, &mut opts);
            // `extra` replaces everything except these three.
            if let Some(extra) = object(settings, "extra") {
                opts.retain(|k, _| matches!(k.as_str(), "host" | "path" | "mode"));
                let mut more = Object::new();
                xhttp_options(extra, &mut more);
                more.retain(|k, _| !matches!(k.as_str(), "host" | "path" | "mode"));
                opts.extend(more);
            }
        }
        p.insert("xhttp-opts".to_owned(), Value::Object(opts));
    }
    Ok(())
}

/// Xray keeps the early data size in the path, as `?ed=2048`.
pub(crate) fn split_early_data(path: &str) -> (String, Option<u64>) {
    let Some((base, query)) = path.split_once('?') else {
        return (path.to_owned(), None);
    };
    let mut size = None;
    let rest: Vec<&str> = query
        .split('&')
        .filter(|part| match part.strip_prefix("ed=").map(str::parse) {
            Some(Ok(n)) => {
                size = Some(n);
                false
            }
            _ => true,
        })
        .collect();
    let path = if rest.is_empty() {
        base.to_owned()
    } else {
        format!("{base}?{}", rest.join("&"))
    };
    (path, size.filter(|n| *n > 0).map(|n: u64| n.min(65536)))
}

pub(crate) fn xhttp_options(src: &Object, dst: &mut Object) {
    for (key, value) in src.iter().filter(|(_, v)| is_set(v)) {
        let name = match key.as_str() {
            "extra" => continue,
            // Server-side options.
            "noSSEHeader"
            | "scMaxBufferedPosts"
            | "scStreamUpServerSecs"
            | "serverMaxHeaderBytes" => continue,
            "xmux" => {
                let xmux: Object = value
                    .as_object()
                    .into_iter()
                    .flatten()
                    .filter(|(_, v)| is_set(v))
                    .map(|(k, v)| (kebab(k), v.clone()))
                    .collect();
                dst.insert("reuse-settings".to_owned(), Value::Object(xmux));
                continue;
            }
            "uplinkHTTPMethod" => "uplink-http-method".to_owned(),
            "noGRPCHeader" => "no-grpc-header".to_owned(),
            "sessionIDPlacement" => "session-id-placement".to_owned(),
            "sessionIDKey" => "session-id-key".to_owned(),
            "sessionIDTable" => "session-id-table".to_owned(),
            "sessionIDLength" => "session-id-length".to_owned(),
            other => kebab(other),
        };
        dst.insert(name, value.clone());
    }
}

fn kebab(camel: &str) -> String {
    let mut out = String::new();
    for ch in camel.chars() {
        if ch.is_ascii_uppercase() {
            out.push('-');
        }
        out.push(ch.to_ascii_lowercase());
    }
    out
}

/// `finalmask.udp`, which goes from the mask next to QUIC to the one next to the network.
fn udp_mask(masks: &[Value]) -> Result<Option<Value>, String> {
    let unsupported = || Err("unsupported traffic mask".to_owned());
    let header = |mask: &Value| {
        let mask = mask.as_object()?;
        (text(mask, "type")? == "mkcp-legacy").then_some(())?;
        let header = text(object(mask, "settings")?, "header")?.to_ascii_lowercase();
        ["srtp", "wechat", "dtls", "utp", "wireguard"]
            .contains(&header.as_str())
            .then_some(header)
    };
    let (salamander, header) = match masks {
        [] => return Ok(None),
        [one] => match header(one) {
            Some(header) => return Ok(Some(json!({ "type": "header", "header": header }))),
            None => (one, None),
        },
        [first, second] => match header(second) {
            Some(header) => (first, Some(header)),
            None => return unsupported(),
        },
        _ => return unsupported(),
    };
    let Some(mask) = salamander
        .as_object()
        .filter(|mask| text(mask, "type") == Some("salamander"))
    else {
        return unsupported();
    };
    let empty = Object::new();
    let settings = object(mask, "settings").unwrap_or(&empty);
    if settings.contains_key("packetSize") {
        return unsupported();
    }
    let Some(password) = text(settings, "password").filter(|p| !p.is_empty()) else {
        return Err("obfs password is missing".to_owned());
    };
    let mut obfs = json!({ "type": "salamander", "password": password });
    if let Some(header) = header {
        obfs["header"] = json!(header);
    }
    Ok(Some(obfs))
}

fn hysteria(
    settings: &Object,
    stream: &Object,
    p: &mut Object,
    display: &str,
    b: &Builder<'_>,
) -> Result<(), String> {
    let empty = Object::new();
    let hysteria = object(stream, "hysteriaSettings").unwrap_or(&empty);
    let version = settings.get("version").or_else(|| hysteria.get("version"));
    if version.and_then(Value::as_u64).is_some_and(|v| v != 2) {
        return Err("only Hysteria 2 is supported".to_owned());
    }
    p.insert("type".to_owned(), json!("hysteria2"));
    copy(hysteria, "auth", p, "password");
    if !p.contains_key("password") {
        return Err("auth is missing".to_owned());
    }
    tls_settings(stream, p, display, b);
    if let Some(tls) = object(stream, "tlsSettings") {
        copy(tls, "pinnedPeerCertSha256", p, "pin-sha256");
    }

    let mask = object(stream, "finalmask").unwrap_or(&empty);
    if let Some(obfs) = udp_mask(array(mask, "udp"))? {
        p.insert("obfs".to_owned(), obfs);
    }
    let quic = object(mask, "quicParams").unwrap_or(&empty);
    match text(quic, "congestion") {
        Some("brutal" | "force-brutal") => {
            copy(quic, "brutalUp", p, "up");
            copy(quic, "brutalDown", p, "down");
        }
        Some("bbr") => {
            let mut options = json!({ "congestion": "bbr" });
            if let Some(profile) = text(quic, "bbrProfile") {
                options["bbr-profile"] = json!(profile);
            }
            p.insert("quic".to_owned(), options);
        }
        _ => {
            copy(hysteria, "up", p, "up");
            copy(hysteria, "down", p, "down");
        }
    }
    let hop = object(quic, "udpHop").or_else(|| object(hysteria, "udphop"));
    if let Some(hop) = hop {
        let ports = list(hop.get("ports").or_else(|| hop.get("port"))).join(",");
        if !ports.is_empty() {
            p.insert("ports".to_owned(), json!(ports));
            copy(hop, "interval", p, "hop-interval");
        }
    }
    Ok(())
}

fn convert_inbounds(config: &Object, b: &mut Builder<'_>) {
    let mut sniffing = None;
    for (position, inbound) in array(config, "inbounds").iter().enumerate() {
        let Some(inbound) = inbound.as_object() else {
            continue;
        };
        let protocol = text(inbound, "protocol").unwrap_or_default().to_lowercase();
        if matches!(
            protocol.as_str(),
            "socks" | "http" | "mixed" | "tun" | "dokodemo-door" | "tunnel"
        ) && let Some(options) = object(inbound, "sniffing")
            && yaml_bool(options.get("enabled")) == Some(true)
        {
            let route_only = yaml_bool(options.get("routeOnly")).unwrap_or(false);
            // One inbound that rewrites the destination is enough to need it globally.
            sniffing = Some(sniffing.unwrap_or(false) || !route_only);
        }
        let fallback = format!("{protocol}-{}", position + 1);
        let tag = text(inbound, "tag").unwrap_or(&fallback);
        let kind = match protocol.as_str() {
            // Xray's SOCKS inbound also accepts HTTP requests.
            "socks" | "mixed" => "mixed",
            "http" => "http",
            // The caller decides how traffic is captured.
            "tun" | "dokodemo-door" | "tunnel" => continue,
            other => {
                b.warn(format!(
                    "inbound {tag:?} skipped: unsupported protocol {other}"
                ));
                continue;
            }
        };
        let empty = Object::new();
        let settings = object(inbound, "settings").unwrap_or(&empty);
        let accounts = [array(settings, "users"), array(settings, "accounts")].concat();
        // Accounts of a SOCKS inbound only apply with password authentication.
        let ignored = protocol != "http" && text(settings, "auth").unwrap_or("noauth") == "noauth";
        let users: Vec<Value> = accounts
            .iter()
            .filter(|_| !ignored)
            .map(|a| json!({ "username": a.get("user"), "password": a.get("pass") }))
            .collect();
        if !ignored && protocol != "http" && users.is_empty() {
            b.warn(format!(
                "inbound {tag:?} skipped: it needs a password but has no accounts"
            ));
            continue;
        }
        let secured = object(inbound, "streamSettings")
            .and_then(|s| text(s, "security"))
            .is_some_and(|s| s != "none");
        if secured {
            b.warn(format!(
                "inbound {tag:?} skipped: TLS inbounds are not converted"
            ));
            continue;
        }
        let mut listener = Object::new();
        listener.insert("type".to_owned(), json!(kind));
        copy(inbound, "listen", &mut listener, "listen");
        copy(inbound, "port", &mut listener, "port");
        if !users.is_empty() {
            listener.insert("users".to_owned(), Value::Array(users));
        }
        b.listener(tag, listener);
    }
    if let Some(rewrite) = sniffing {
        b.clash.insert(
            "sniffer".to_owned(),
            json!({ "enable": true, "override-destination": rewrite }),
        );
    }
}

fn convert_rule(rule: &Object, b: &Builder<'_>) -> Result<Expr, String> {
    let mut parts = Vec::new();
    for (key, value) in sorted(rule) {
        let items = list(Some(value));
        let part = match key.as_str() {
            "type" | "ruleTag" | "outboundTag" | "balancerTag" | "domainMatcher" | "enabled"
            | "webhook" | "remarks" | "id" => continue,
            "domain" | "domains" => {
                if key == "domain" && rule.get("domains").is_some_and(is_set) {
                    continue;
                }
                any_of(&items, key, domain)?
            }
            "ip" => ips(&items, false)?,
            "sourceIP" => ips(&items, true)?,
            "source" if rule.get("sourceIP").is_some_and(is_set) => continue,
            "source" => ips(&items, true)?,
            "port" => ports("DST-PORT", &items)?,
            "sourcePort" => ports("SRC-PORT", &items)?,
            "network" => rule::network(&items).ok_or("invalid network")?,
            "user" => names("IN-USER", &items)?,
            "inboundTag" => {
                // Other inbounds, such as TUN, have no counterpart that could match.
                let known: Vec<String> = items
                    .iter()
                    .filter_map(|tag| b.inbound_name(tag).map(str::to_owned))
                    .collect();
                if known.is_empty() {
                    return Err("its inbound was not converted".to_owned());
                }
                names("IN-NAME", &known)?
            }
            "process" => any_of(&items, key, |raw| {
                if !raw.contains(['/', '\\']) {
                    Expr::atom("PROCESS-NAME", raw)
                } else if raw.ends_with('/') || raw == "self/" || raw == "xray/" {
                    None
                } else {
                    Expr::atom("PROCESS-PATH", raw)
                }
            })?,
            other => return Err(format!("unsupported condition {other}")),
        };
        parts.push(part);
    }
    Ok(Expr::all(parts))
}

fn any_of(
    items: &[String],
    key: &str,
    convert: impl Fn(&str) -> Option<Expr>,
) -> Result<Expr, String> {
    let parts: Option<Vec<Expr>> = items.iter().map(|raw| convert(raw)).collect();
    match parts {
        Some(parts) if !parts.is_empty() => Ok(Expr::any_of(parts)),
        _ => Err(format!("unsupported value in {key}")),
    }
}

fn ports(kind: &'static str, items: &[String]) -> Result<Expr, String> {
    rule::ports(items)
        .and_then(|value| Expr::atom(kind, value))
        .ok_or_else(|| "invalid port list".to_owned())
}

fn names(kind: &'static str, items: &[String]) -> Result<Expr, String> {
    if items.iter().any(|s| s.contains('/')) {
        return Err(format!("unsupported value for {kind}"));
    }
    Expr::atom(kind, items.join("/")).ok_or_else(|| format!("unsupported value for {kind}"))
}

fn domain(raw: &str) -> Option<Expr> {
    let (prefix, value) = raw.split_once(':').unwrap_or(("", raw));
    match prefix {
        "" | "keyword" => Expr::atom("DOMAIN-KEYWORD", value),
        "domain" => Expr::atom("DOMAIN-SUFFIX", value),
        "full" => Expr::atom("DOMAIN", value),
        "regexp" => Expr::atom("DOMAIN-REGEX", value),
        "geosite" => Expr::atom("GEOSITE", value),
        "dotless"
            if value
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-') =>
        {
            Expr::atom("DOMAIN-REGEX", format!("^[^.]*{value}[^.]*$"))
        }
        _ => None,
    }
}

fn ips(items: &[String], source: bool) -> Result<Expr, String> {
    // Xray combines negated entries differently from the others.
    if items.len() > 1 && items.iter().any(|s| s.contains('!')) {
        return Err("negated IPs in a list are not supported".to_owned());
    }
    any_of(items, "ip", |raw| {
        if let Some(code) = raw
            .strip_prefix("geoip:")
            .or_else(|| raw.strip_prefix("!geoip:"))
        {
            let code = rule::geoip(code);
            let code = match (raw.starts_with('!'), code.strip_prefix('!')) {
                (true, Some(plain)) => plain.to_owned(),
                (true, None) => format!("!{code}"),
                (false, _) => code,
            };
            return if source {
                Expr::atom("SRC-GEOIP", code)
            } else {
                Expr::ip("GEOIP", code)
            };
        }
        let cidr = rule::cidr(raw)?;
        if source {
            Expr::atom("SRC-IP-CIDR", cidr)
        } else {
            Expr::ip("IP-CIDR", cidr)
        }
    })
}

fn convert_dns(config: &Object, b: &mut Builder<'_>) {
    let mut out = Object::new();
    if let Some(dns) = object(config, "dns") {
        let mut servers: Vec<String> = Vec::new();
        for item in array(dns, "servers") {
            let (address, port) = match item {
                Value::String(s) => (Some(s.as_str()), None),
                Value::Object(o) => {
                    if !list(o.get("domains")).is_empty() {
                        b.warn("DNS servers are not chosen per domain; all of them are used");
                    }
                    (text(o, "address"), yaml_u16(o.get("port")))
                }
                _ => (None, None),
            };
            let Some(address) = address else {
                continue;
            };
            let address = address.replacen("+local://", "://", 1);
            let server = match address.as_str() {
                "fakedns" => continue,
                "localhost" => "system".to_owned(),
                plain if !plain.contains("://") => match (plain.parse(), port) {
                    (Ok(ip), Some(port)) => std::net::SocketAddr::new(ip, port).to_string(),
                    _ => plain.to_owned(),
                },
                url => url.to_owned(),
            };
            if !servers.contains(&server) {
                servers.push(server);
            }
        }
        if !servers.is_empty() {
            let plain: Vec<&String> = servers.iter().filter(|s| !s.contains("://")).collect();
            out.insert("default-nameserver".to_owned(), json!(plain));
            out.insert("nameserver".to_owned(), json!(servers));
        }
        if text(dns, "queryStrategy").is_some_and(|s| s.eq_ignore_ascii_case("UseIPv4")) {
            out.insert("ipv6".to_owned(), json!(false));
        }
        let mut hosts = Object::new();
        for (host, value) in object(dns, "hosts").into_iter().flatten() {
            let host = host.strip_prefix("full:").unwrap_or(host);
            let ips = list(Some(value));
            if host.contains(':') || ips.iter().any(|ip| ip.parse::<std::net::IpAddr>().is_err()) {
                b.warn(format!(
                    "DNS host {host:?} skipped: only names with fixed IPs are supported"
                ));
                continue;
            }
            hosts.insert(host.to_owned(), json!(ips));
        }
        if !hosts.is_empty() {
            b.clash.insert("hosts".to_owned(), Value::Object(hosts));
        }
    }
    let fake = config.get("fakedns").or_else(|| config.get("fakeDns"));
    let pools = match fake {
        Some(Value::Array(pools)) => pools.as_slice(),
        Some(pool) => std::slice::from_ref(pool),
        None => &[],
    };
    if let Some(range) = pools
        .iter()
        .filter_map(|p| p.get("ipPool").and_then(scalar_as_string))
        .find(|range| !range.contains(':'))
    {
        out.insert("fake-ip-range".to_owned(), json!(range));
    }
    if !out.is_empty() {
        out.insert("enable".to_owned(), json!(true));
        b.clash.insert("dns".to_owned(), Value::Object(out));
    }
}
