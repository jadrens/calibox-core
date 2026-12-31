//! Share links such as `vless://` and `ss://`, one per line, to Clash proxies.
//!
//! Warnings name the node or the number of the link, never its credentials.

use anyhow::{Result, bail};
use serde_json::{Map, Value, json};

use crate::{
    Warnings, clash, parse_naive_links, parse_sudoku_links, rfc3986_percent_decode,
    util::unique_name,
    xray::{split_early_data, xhttp_options},
};

type Object = Map<String, Value>;

const SCHEMES: &[&str] = &[
    "vless",
    "hysteria2",
    "hy2",
    "tuic",
    "anytls",
    "ss",
    "tsubasa",
    "sudoku",
    "tsudoku",
    "naive+https",
    "naive+quic",
    "wireguard",
    "wg",
];
/// Recognized only to say that they cannot be used.
const UNSUPPORTED: &[&str] = &[
    "vmess", "trojan", "ssr", "hysteria", "socks", "socks5", "snell", "mieru", "mierus", "juicity",
];

/// Reads share links into a Clash profile that holds only `proxies`, all of them usable and with
/// names that differ from each other and from `taken`. `None` means that the text is something else.
pub fn parse_links(
    text: &str,
    taken: &[String],
    warnings: &Warnings,
) -> Option<Result<Map<String, Value>>> {
    let text = text.trim_start_matches('\u{feff}');
    let lines: Vec<(&str, &str)> = text
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .map(|line| line.split_once("://").unwrap_or(("", line)))
        .collect();
    let known = |scheme: &str| {
        let scheme = scheme.to_ascii_lowercase();
        SCHEMES.contains(&scheme.as_str()) || UNSUPPORTED.contains(&scheme.as_str())
    };
    if lines.is_empty() || !lines.iter().all(|(scheme, _)| known(scheme)) {
        return None;
    }

    let mut proxies: Vec<Value> = Vec::new();
    let mut names = taken.to_vec();
    for (index, (scheme, rest)) in lines.into_iter().enumerate() {
        let scheme = scheme.to_ascii_lowercase();
        let label = format!("{scheme}-{}", index + 1);
        let proxy = match scheme.as_str() {
            "sudoku" | "tsudoku" => {
                parse_sudoku_links(&format!("{scheme}://{rest}"), &label, warnings)
            }
            "naive+https" | "naive+quic" => {
                parse_naive_links(&format!("{scheme}://{rest}"), &label, warnings)
            }
            _ => match parse_link(&scheme, rest, &label) {
                Ok(proxy) => Some(proxy),
                Err(reason) => {
                    warnings.push(format!("link #{} skipped: {reason}", index + 1));
                    None
                }
            },
        };
        let Some(mut proxy) = proxy else { continue };
        let name = proxy["name"]
            .as_str()
            .unwrap_or(&label)
            .replace(char::is_control, " ");
        let name = if name.trim().is_empty() {
            label.as_str()
        } else {
            name.trim()
        };
        let name = unique_name(name, |name| names.iter().any(|n| n == name));
        proxy.insert("name".to_owned(), json!(name));
        if clash::proxy_is_usable(&proxy, warnings) {
            names.push(name);
            proxies.push(Value::Object(proxy));
        }
    }
    Some(if proxies.is_empty() {
        Err(anyhow::anyhow!(
            "no usable node in the links: {}",
            warnings.take().join("; ")
        ))
    } else {
        Ok(Map::from_iter([(
            "proxies".to_owned(),
            Value::Array(proxies),
        )]))
    })
}

struct Link<'a> {
    /// Still percent-encoded.
    user: &'a str,
    host: String,
    /// Empty if the link has none. Hysteria 2 also allows ranges.
    port: &'a str,
    query: Vec<(String, String)>,
}

impl Link<'_> {
    fn get(&self, names: &[&str]) -> Option<&str> {
        let found = self
            .query
            .iter()
            .find(|(k, v)| names.contains(&k.as_str()) && !v.is_empty());
        found.map(|(_, v)| v.as_str())
    }

    fn flag(&self, names: &[&str]) -> bool {
        self.get(names)
            .is_some_and(|v| v == "1" || v.eq_ignore_ascii_case("true"))
    }

    fn copy(&self, from: &[&str], proxy: &mut Object, to: &str) {
        if let Some(value) = self.get(from) {
            proxy.insert(to.to_owned(), json!(value));
        }
    }

    fn copy_tls(&self, proxy: &mut Object, sni: &str) {
        self.copy(&["sni", "peer"], proxy, sni);
        self.copy(&["ech"], proxy, "ech-config");
        self.copy(&["fp"], proxy, "client-fingerprint");
        if let Some(alpn) = self.get(&["alpn"]) {
            let items: Vec<&str> = alpn
                .split(',')
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .collect();
            proxy.insert("alpn".to_owned(), json!(items));
        }
        if self.flag(&[
            "allowInsecure",
            "allow_insecure",
            "insecure",
            "skip-cert-verify",
        ]) {
            proxy.insert("skip-cert-verify".to_owned(), json!(true));
        }
    }
}

fn parse_query(query: &str) -> Vec<(String, String)> {
    // A plus sign stays: links hold base64, and their generators write a space as %20.
    query
        .split('&')
        .filter_map(|pair| pair.split_once('='))
        .map(|(k, v)| (rfc3986_percent_decode(k), rfc3986_percent_decode(v)))
        .collect()
}

/// `host:port`, where the host can be an IPv6 address in brackets.
fn split_host_port(text: &str) -> Result<(String, &str)> {
    let (host, port) = match text.strip_prefix('[') {
        Some(rest) => {
            let Some((host, rest)) = rest.split_once(']') else {
                bail!("invalid server address");
            };
            (host, rest.strip_prefix(':').unwrap_or(rest))
        }
        None => text.split_once(':').unwrap_or((text, "")),
    };
    let host = rfc3986_percent_decode(host);
    if host.trim().is_empty() || host.contains(char::is_whitespace) {
        bail!("invalid server address");
    }
    Ok((host, port))
}

fn port_number(text: &str) -> Result<u16> {
    match text.parse() {
        Ok(port) if port > 0 => Ok(port),
        _ => bail!("missing or invalid port"),
    }
}

/// The ports of a list such as `443,8443-8445`, each once; 64 at most, as the
/// core allows.
fn port_list(text: &str) -> Result<Vec<u16>> {
    let mut ports = Vec::new();
    for item in text.split(',') {
        let (first, last) = item.split_once('-').unwrap_or((item, item));
        for port in port_number(first.trim())?..=port_number(last.trim())? {
            if !ports.contains(&port) {
                ports.push(port);
            }
            if ports.len() > 64 {
                bail!("more than 64 ports");
            }
        }
    }
    if ports.is_empty() {
        bail!("missing or invalid port");
    }
    Ok(ports)
}

fn parse_link(scheme: &str, rest: &str, label: &str) -> Result<Object> {
    if UNSUPPORTED.contains(&scheme) {
        bail!("calibox-core does not support {scheme}");
    }
    let (rest, name) = rest.split_once('#').unwrap_or((rest, ""));
    let name = rfc3986_percent_decode(name);
    let (address, query) = rest.split_once('?').unwrap_or((rest, ""));
    // Older Shadowsocks links encode everything before the name.
    let decoded;
    let address = if scheme == "ss" && !address.contains('@') {
        let Some(text) = base64_text(address.trim_end_matches('/')) else {
            bail!("invalid Shadowsocks link");
        };
        decoded = text;
        decoded.as_str()
    } else {
        address
    };
    let Some((user, server)) = address.rsplit_once('@') else {
        bail!("missing credentials");
    };
    if user.is_empty() {
        bail!("missing credentials");
    }
    let (host, port) = split_host_port(server.split('/').next().unwrap_or(server))?;
    let link = Link {
        user,
        host,
        port,
        query: parse_query(query),
    };

    let mut proxy = Object::new();
    let shown = if name.trim().is_empty() {
        label
    } else {
        name.as_str()
    };
    proxy.insert("name".to_owned(), json!(shown));
    proxy.insert("server".to_owned(), json!(link.host));
    match scheme {
        "hysteria2" | "hy2" => hysteria2(&link, &mut proxy)?,
        _ => {
            proxy.insert("port".to_owned(), json!(port_number(link.port)?));
            match scheme {
                "vless" => vless(&link, &mut proxy)?,
                "tuic" => tuic(&link, &mut proxy),
                "anytls" => {
                    proxy.insert("type".to_owned(), json!("anytls"));
                    proxy.insert("password".to_owned(), json!(rfc3986_percent_decode(user)));
                    link.copy_tls(&mut proxy, "sni");
                }
                "ss" => shadowsocks(&link, &mut proxy)?,
                "wireguard" | "wg" => wireguard(&link, &mut proxy),
                _ => tsubasa(&link, &mut proxy)?,
            }
        }
    }
    Ok(proxy)
}

fn wireguard(link: &Link, proxy: &mut Object) {
    proxy.insert("type".to_owned(), json!("wireguard"));
    proxy.insert(
        "private-key".to_owned(),
        json!(rfc3986_percent_decode(link.user)),
    );
    for (names, to) in [
        (&["publickey", "public-key", "peer"][..], "public-key"),
        (&["presharedkey", "preshared-key", "psk"], "pre-shared-key"),
    ] {
        link.copy(names, proxy, to);
    }
    if let Some(addresses) = link.get(&["address", "ip"]) {
        let addresses: Vec<&str> = addresses.split(',').map(str::trim).collect();
        proxy.insert("ip".to_owned(), json!(addresses));
    }
    link.copy(&["reserved"], proxy, "reserved");
    link.copy(&["mtu"], proxy, "mtu");
    link.copy(&["keepalive", "keep-alive"], proxy, "persistent-keepalive");
}

fn vless(link: &Link, proxy: &mut Object) -> Result<()> {
    proxy.insert("type".to_owned(), json!("vless"));
    proxy.insert("uuid".to_owned(), json!(rfc3986_percent_decode(link.user)));
    if link.get(&["encryption"]).is_some_and(|v| v != "none") {
        link.copy(&["encryption"], proxy, "encryption");
    }
    link.copy(&["flow"], proxy, "flow");
    let network = match link.get(&["type"]).unwrap_or("tcp") {
        "raw" => "tcp",
        "splithttp" => "xhttp",
        "websocket" => "ws",
        other => other,
    };
    if network == "tcp" && link.get(&["headerType"]).is_some_and(|v| v != "none") {
        bail!("calibox-core does not support TCP with an HTTP header");
    }
    proxy.insert("network".to_owned(), json!(network));

    match link.get(&["security"]).unwrap_or("none") {
        "none" => {}
        "tls" => {
            proxy.insert("tls".to_owned(), json!(true));
            link.copy_tls(proxy, "servername");
        }
        "reality" => {
            proxy.insert("tls".to_owned(), json!(true));
            link.copy(&["sni", "peer"], proxy, "servername");
            link.copy(&["fp"], proxy, "client-fingerprint");
            let mut reality = Object::new();
            link.copy(&["pbk"], &mut reality, "public-key");
            link.copy(&["sid"], &mut reality, "short-id");
            link.copy(&["pqv"], &mut reality, "mldsa65-verify");
            proxy.insert("reality-opts".to_owned(), Value::Object(reality));
        }
        other => bail!("calibox-core does not support security {other}"),
    }

    let mut opts = Object::new();
    match network {
        "ws" => {
            let (path, early_data) = split_early_data(link.get(&["path"]).unwrap_or("/"));
            opts.insert("path".to_owned(), json!(path));
            if let Some(size) = early_data {
                opts.insert("max-early-data".to_owned(), json!(size));
            }
            if let Some(host) = link.get(&["host"]) {
                opts.insert("headers".to_owned(), json!({ "Host": host }));
            }
            proxy.insert("ws-opts".to_owned(), Value::Object(opts));
        }
        "xhttp" => {
            if let Some(extra) = link.get(&["extra"]) {
                let Ok(Value::Object(extra)) = serde_json::from_str(extra) else {
                    bail!("invalid XHTTP extra settings");
                };
                xhttp_options(&extra, &mut opts);
            }
            for key in ["path", "host", "mode"] {
                opts.remove(key);
                link.copy(&[key], &mut opts, key);
            }
            proxy.insert("xhttp-opts".to_owned(), Value::Object(opts));
        }
        _ => {}
    }
    Ok(())
}

fn hysteria2(link: &Link, proxy: &mut Object) -> Result<()> {
    proxy.insert("type".to_owned(), json!("hysteria2"));
    proxy.insert(
        "password".to_owned(),
        json!(rfc3986_percent_decode(link.user)),
    );
    let first = link.port.split([',', '-']).next().unwrap_or("");
    let port = if first.is_empty() {
        443
    } else {
        port_number(first)?
    };
    proxy.insert("port".to_owned(), json!(port));
    if first != link.port {
        proxy.insert("ports".to_owned(), json!(link.port));
    }
    link.copy(&["mport"], proxy, "ports");
    link.copy_tls(proxy, "sni");
    link.copy(&["pinSHA256"], proxy, "pin-sha256");
    if link.get(&["obfs"]).is_some_and(|v| v != "none") {
        link.copy(&["obfs"], proxy, "obfs");
        link.copy(&["obfs-password"], proxy, "obfs-password");
    }
    Ok(())
}

fn tuic(link: &Link, proxy: &mut Object) {
    let user = rfc3986_percent_decode(link.user);
    let (uuid, password) = user.split_once(':').unwrap_or((&user, ""));
    proxy.insert("type".to_owned(), json!("tuic"));
    proxy.insert("uuid".to_owned(), json!(uuid));
    if !password.is_empty() {
        proxy.insert("password".to_owned(), json!(password));
    }
    link.copy_tls(proxy, "sni");
    link.copy(
        &["congestion_control", "congestion-control"],
        proxy,
        "congestion-controller",
    );
    link.copy(
        &["udp_relay_mode", "udp-relay-mode"],
        proxy,
        "udp-relay-mode",
    );
    if link.flag(&["disable_sni"]) {
        proxy.insert("disable-sni".to_owned(), json!(true));
    }
}

fn shadowsocks(link: &Link, proxy: &mut Object) -> Result<()> {
    // SIP002: base64 of `cipher:password`, or both percent-encoded.
    let user = rfc3986_percent_decode(link.user);
    let user = if user.contains(':') {
        Some(user)
    } else {
        base64_text(&user)
    };
    let Some((cipher, password)) = user.as_deref().and_then(|user| user.split_once(':')) else {
        bail!("invalid Shadowsocks credentials");
    };
    proxy.insert("type".to_owned(), json!("ss"));
    proxy.insert("cipher".to_owned(), json!(cipher.to_ascii_lowercase()));
    proxy.insert("password".to_owned(), json!(password));
    let Some(plugin) = link.get(&["plugin"]) else {
        return Ok(());
    };
    let (plugin, opts) = plugin.split_once(';').unwrap_or((plugin, ""));
    proxy.insert("plugin".to_owned(), json!(plugin));
    if matches!(plugin, "obfs-local" | "simple-obfs" | "obfs") {
        let mut map = Object::new();
        for (key, value) in opts.split(';').filter_map(|pair| pair.split_once('=')) {
            match key {
                "obfs" => map.insert("mode".to_owned(), json!(value)),
                "obfs-host" => map.insert("host".to_owned(), json!(value)),
                "obfs-uri" => map.insert("uri".to_owned(), json!(value)),
                _ => None,
            };
        }
        proxy.insert("plugin-opts".to_owned(), Value::Object(map));
    } else if !opts.is_empty() {
        proxy.insert("plugin-opts".to_owned(), json!(opts));
    }
    Ok(())
}

/// The defaults of these links differ from those of a Clash or calibox-core node.
fn tsubasa(link: &Link, proxy: &mut Object) -> Result<()> {
    proxy.insert("type".to_owned(), json!("tsubasa"));
    proxy.insert(
        "password".to_owned(),
        json!(rfc3986_percent_decode(link.user)),
    );
    let get = |names: &[&str]| link.get(names).map(str::to_ascii_lowercase);
    let mut look = get(&["look"]);
    match get(&["transport"]).as_deref() {
        None | Some("udp") => {}
        Some("tcp") => {
            if look.as_deref() == Some("tls") {
                look = Some("quic".to_owned());
            }
        }
        Some("faketcp-auto") => _ = proxy.insert("transport".to_owned(), json!("auto")),
        Some(other) => _ = proxy.insert("transport".to_owned(), json!(other)),
    }
    if let Some(look) = look {
        proxy.insert("look".to_owned(), json!(look));
        link.copy(&["sni", "look-name", "look_name"], proxy, "look-name");
    }
    let prefix = get(&["obfs-prefix", "obfs_prefix"]);
    let (on, prefix) = match get(&["obfs"]).as_deref() {
        None => (prefix.as_deref().is_some_and(|p| p != "none"), prefix),
        Some("none" | "0" | "false") => (false, prefix),
        Some("tls") => (true, Some("tls".to_owned())),
        Some("1" | "true") => (true, prefix),
        Some(other) => bail!("invalid obfs {other}"),
    };
    if on {
        proxy.insert("obfs".to_owned(), json!(true));
        if let Some(prefix) = prefix {
            proxy.insert("obfs-prefix".to_owned(), json!(prefix));
        }
    }
    let pq = matches!(get(&["pq"]).as_deref(), Some("1" | "true" | "on"));
    proxy.insert("pq".to_owned(), json!(pq));
    for key in ["hello", "window", "policy"] {
        link.copy(&[key], proxy, key);
    }
    if let Some(mtu) = link.get(&["mtu"]).and_then(|v| v.parse::<u64>().ok()) {
        proxy.insert("mtu".to_owned(), json!(mtu));
    }
    // The server's UDP ports that the session goes to, whichever the link names.
    if let Some(ports) = link.get(&["ports"]) {
        let ports = port_list(ports)?;
        let host = if link.host.contains(':') {
            format!("[{}]", link.host.trim_matches(['[', ']']))
        } else {
            link.host.clone()
        };
        let others: Vec<_> = ports[1..].iter().map(|p| format!("{host}:{p}")).collect();
        proxy.insert("port".to_owned(), json!(ports[0]));
        if !others.is_empty() {
            proxy.insert("servers".to_owned(), json!(others));
        }
    }
    Ok(())
}

/// Standard or URL-safe base64, with or without padding, that holds text.
fn base64_text(text: &str) -> Option<String> {
    let text = text.trim_end_matches('=');
    if text.is_empty() || text.len() % 4 == 1 {
        return None;
    }
    let mut out = Vec::with_capacity(text.len() * 3 / 4);
    let (mut bits, mut count) = (0u32, 0);
    for byte in text.bytes() {
        let value = match byte {
            b'A'..=b'Z' => byte - b'A',
            b'a'..=b'z' => byte - b'a' + 26,
            b'0'..=b'9' => byte - b'0' + 52,
            b'+' | b'-' => 62,
            b'/' | b'_' => 63,
            _ => return None,
        };
        bits = (bits << 6 | u32::from(value)) & 0xff_ffff;
        count += 6;
        if count >= 8 {
            count -= 8;
            out.push((bits >> count) as u8);
        }
    }
    String::from_utf8(out).ok()
}
