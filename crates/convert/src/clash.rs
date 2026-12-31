//! Clash (Mihomo) profile to calibox-core configuration.
//!
//! This is also the back end of the Xray and sing-box front ends, which first translate their
//! input to a Clash profile. Pruning, defaults and VPN restrictions therefore live only here.

use std::{
    collections::{HashMap, HashSet},
    net::{IpAddr, Ipv4Addr, SocketAddr},
    path::Path,
};

use anyhow::{Result, bail, ensure};
use base64::Engine as _;
use serde_json::{Map, Value, json};

use crate::{
    Options, Warnings,
    util::{array, is_empty_array, is_set, list, scalar_as_string, text, yaml_bool, yaml_u16},
};

const DEFAULT_CONTROLLER: &str = "127.0.0.1:9090";
const DEFAULT_DNS_LISTEN: &str = "127.0.0.1:1053";

/// Converts a Clash (Mihomo) profile to a calibox-core configuration.
pub fn convert_clash(
    clash: &Map<String, Value>,
    opts: &Options,
    warnings: &Warnings,
) -> Result<Map<String, Value>> {
    let mut out = Map::new();

    // 1. config block
    let mut core_cfg = Map::new();
    core_cfg.insert("data-dir".to_owned(), json!("."));
    let mode = clash
        .get("mode")
        .and_then(Value::as_str)
        .map(str::to_ascii_lowercase)
        .filter(|m| matches!(m.as_str(), "rule" | "global" | "direct"))
        .unwrap_or_else(|| "rule".to_owned());
    core_cfg.insert("mode".to_owned(), json!(mode));
    let fpm = match clash.get("find-process-mode") {
        Some(Value::Bool(false)) => Some("off"),
        Some(Value::String(s)) => match s.trim().to_ascii_lowercase().as_str() {
            "off" => Some("off"),
            "strict" => Some("on-demand"),
            "always" => Some("always"),
            _ => None,
        },
        _ => None,
    };
    if let Some(fpm) = fpm {
        out.insert("perf".to_owned(), json!({"route": {"find-process": fpm}}));
    }
    if let Some(level) = clash.get("log-level").and_then(Value::as_str) {
        let mapped = match level.trim().to_ascii_lowercase().as_str() {
            "debug" => Some("debug"),
            "info" => Some("info"),
            "warning" | "warn" => Some("warning"),
            "error" => Some("error"),
            "silent" => Some("silent"),
            _ => None,
        };
        if let Some(lvl) = mapped {
            core_cfg.insert("log-level".to_owned(), json!(lvl));
        }
    }
    if let Some(unified) = yaml_bool(clash.get("unified-delay")) {
        core_cfg.insert("test-semirtt".to_owned(), json!(unified));
    }
    let mut clash_updates = Map::new();
    let auto_geo = yaml_bool(clash.get("geo-auto-update")) == Some(true);
    let clash_geo_hours = match clash.get("geo-update-interval") {
        Some(Value::Number(n)) => n.as_u64(),
        Some(Value::String(s)) => s.trim().parse::<u64>().ok(),
        _ => None,
    };
    let clash_geo_hours = clash_geo_hours.filter(|&h| (1..=365 * 24).contains(&h));
    if let Some(Value::Object(geox)) = clash.get("geox-url") {
        for kind in ["geoip", "geosite", "asn"] {
            let url = geox
                .get(kind)
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|u| is_valid_clash_update_url(u));
            let Some(url) = url else { continue };
            let mut source = json!({ "url": url });
            if !auto_geo {
                source["interval"] = json!(0);
            } else if let Some(hours) = clash_geo_hours {
                source["interval"] = json!(format!("{hours}h"));
            }
            clash_updates.insert(kind.to_owned(), source);
        }
    }
    if !clash_updates.is_empty() {
        core_cfg.insert("updates".to_owned(), Value::Object(clash_updates));
    }
    out.insert("config".to_owned(), Value::Object(core_cfg));

    // 2. api block
    if let Some(api) = convert_api(clash, opts) {
        out.insert("api".to_owned(), Value::Object(api));
    }

    // 3. outbounds (converted from proxies; unsupported types skipped with warning)
    let (mut outbounds, mut converted_proxies) = convert_proxies(clash.get("proxies"), warnings);
    let mut valid_outbounds: HashSet<String> = outbounds
        .iter()
        .filter_map(|v| v.get("name").and_then(Value::as_str).map(str::to_owned))
        .collect();
    valid_outbounds.insert("DIRECT".to_owned());
    valid_outbounds.insert("REJECT".to_owned());
    let mut concrete_dialer_nodes: HashSet<String> = outbounds
        .iter()
        .filter(|v| v.get("type").and_then(Value::as_str) != Some("reject"))
        .filter_map(|v| v.get("name").and_then(Value::as_str).map(str::to_owned))
        .collect();
    concrete_dialer_nodes.insert("DIRECT".to_owned());

    // 4. groups & dialer-proxy chains (iteratively pruned to a cycle-free fixed point,
    // matching `Builder::link` and `Dialers::new` / `Dialers::check_defaults` MAX_DEPTH = 16).
    let mut groups;
    loop {
        let group_warnings = Warnings::default();
        groups = convert_groups(
            clash.get("proxy-groups"),
            &valid_outbounds,
            &concrete_dialer_nodes,
            &converted_proxies,
            &group_warnings,
        );
        let dialer_group_members: HashMap<String, Vec<String>> = groups
            .iter()
            .filter(|g| g.get("type").and_then(Value::as_str) == Some("dialer"))
            .filter_map(|g| {
                let name = g.get("name")?.as_str()?.to_owned();
                let members: Vec<String> = g
                    .get("proxies")?
                    .as_array()?
                    .iter()
                    .filter_map(|v| v.as_str().map(str::to_owned))
                    .collect();
                Some((name, members))
            })
            .collect();
        let mut direct_outbounds: HashSet<String> = outbounds
            .iter()
            .filter(|v| v.get("type").and_then(Value::as_str) == Some("direct"))
            .filter_map(|v| v.get("name").and_then(Value::as_str).map(str::to_owned))
            .collect();
        direct_outbounds.insert("DIRECT".to_owned());

        const MAX_DIALER_DEPTH: usize = 16;
        let mut ready_depth: HashMap<String, usize> =
            direct_outbounds.iter().map(|n| (n.clone(), 0)).collect();
        for node in &outbounds {
            let Some(name) = node.get("name").and_then(Value::as_str) else {
                continue;
            };
            if ready_depth.contains_key(name) {
                continue;
            }
            let is_external_sip003 = node
                .get("transport")
                .and_then(|t| t.get("type"))
                .and_then(Value::as_str)
                == Some("tcp-plug-sip003");
            let dialer = node
                .get("dialer-proxy")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty());
            if dialer.is_none() || dialer == Some("DIRECT") {
                ready_depth.insert(name.to_owned(), 1);
            } else if !is_external_sip003
                && dialer.is_some_and(|via| direct_outbounds.contains(via))
            {
                ready_depth.insert(name.to_owned(), 1);
            }
        }
        for _ in 0..MAX_DIALER_DEPTH {
            let mut progressed = false;
            for node in &outbounds {
                let Some(name) = node.get("name").and_then(Value::as_str) else {
                    continue;
                };
                if ready_depth.contains_key(name) {
                    continue;
                }
                let is_external_sip003 = node
                    .get("transport")
                    .and_then(|t| t.get("type"))
                    .and_then(Value::as_str)
                    == Some("tcp-plug-sip003");
                if is_external_sip003 {
                    continue;
                }
                let Some(via) = node
                    .get("dialer-proxy")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                else {
                    continue;
                };
                let upstream_depth = if concrete_dialer_nodes.contains(via) {
                    ready_depth.get(via).copied()
                } else if let Some(members) = dialer_group_members.get(via)
                    && !members.is_empty()
                    && members.iter().all(|m| ready_depth.contains_key(m))
                {
                    members
                        .iter()
                        .filter_map(|m| ready_depth.get(m))
                        .max()
                        .copied()
                } else {
                    None
                };
                if let Some(d) = upstream_depth
                    && d + 1 <= MAX_DIALER_DEPTH
                {
                    ready_depth.insert(name.to_owned(), d + 1);
                    progressed = true;
                }
            }
            if !progressed {
                break;
            }
        }

        let not_ready: Vec<&Value> = outbounds
            .iter()
            .filter(|n| {
                n.get("name")
                    .and_then(Value::as_str)
                    .is_some_and(|name| !ready_depth.contains_key(name))
            })
            .collect();
        if !not_ready.is_empty() {
            let definitely_gone: HashSet<String> = not_ready
                .iter()
                .filter(|node| {
                    let is_external_sip003 = node
                        .get("transport")
                        .and_then(|t| t.get("type"))
                        .and_then(Value::as_str)
                        == Some("tcp-plug-sip003");
                    if is_external_sip003 {
                        return true;
                    }
                    let Some(via) = node
                        .get("dialer-proxy")
                        .and_then(Value::as_str)
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                    else {
                        return true;
                    };
                    let waiting_on_partial_group =
                        dialer_group_members.get(via).is_some_and(|members| {
                            members
                                .iter()
                                .filter_map(|m| ready_depth.get(m))
                                .max()
                                .is_some_and(|&d| d + 1 <= MAX_DIALER_DEPTH)
                        });
                    !waiting_on_partial_group
                })
                .filter_map(|n| n.get("name").and_then(Value::as_str).map(str::to_owned))
                .collect();
            let gone: HashSet<String> = if !definitely_gone.is_empty() {
                definitely_gone
            } else {
                not_ready
                    .iter()
                    .filter_map(|n| n.get("name").and_then(Value::as_str).map(str::to_owned))
                    .collect()
            };
            for node in &outbounds {
                if let Some(name) = node.get("name").and_then(Value::as_str)
                    && gone.contains(name)
                {
                    warnings.push(format!(
                        "proxy {name:?} skipped: its upstream outbound is not available"
                    ));
                }
            }
            for name in &gone {
                valid_outbounds.remove(name);
                concrete_dialer_nodes.remove(name);
            }
            outbounds.retain(|v| {
                v.get("name")
                    .and_then(Value::as_str)
                    .is_none_or(|n| !gone.contains(n))
            });
            converted_proxies.retain(|(name, _)| !gone.contains(name));
            continue;
        }

        for msg in group_warnings.take() {
            warnings.push(msg);
        }
        let dialer_groups: HashSet<String> = dialer_group_members.into_keys().collect();
        for node in &mut outbounds {
            let Some(obj) = node.as_object_mut() else {
                continue;
            };
            let node_name = obj
                .get("name")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_owned();
            if obj.get("type").and_then(Value::as_str) == Some("hy2")
                && obj
                    .get("dialer-proxy")
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .is_some_and(|d| !d.is_empty() && d != "DIRECT")
            {
                let mut stripped_hop = false;
                if let Some(ext) = obj.get_mut("ext").and_then(Value::as_object_mut) {
                    if ext.remove("hop-ports").is_some() {
                        stripped_hop = true;
                    }
                    if stripped_hop || ext.contains_key("hop-interval") {
                        ext.remove("hop-interval");
                    }
                    if ext.is_empty() {
                        obj.remove("ext");
                    }
                }
                if stripped_hop {
                    warnings.push(format!(
                        "proxy {node_name:?}: port hopping is off behind an upstream hop"
                    ));
                }
            }
            if let Some(Value::Array(allowed)) = obj.get_mut("allowed-dialer-group") {
                allowed.retain(|v| v.as_str().is_some_and(|s| dialer_groups.contains(s)));
                if allowed.is_empty() {
                    obj.remove("allowed-dialer-group");
                }
            }
        }
        break;
    }

    // Ensure at least one selector group if defaults enabled and proxies exist without groups.
    if groups.is_empty() && opts.defaults {
        let member_names: Vec<String> = outbounds
            .iter()
            .filter_map(|v| v.get("name").and_then(Value::as_str).map(str::to_owned))
            .collect();
        if !member_names.is_empty() {
            let mut group_name = "Proxy".to_owned();
            while valid_outbounds.contains(&group_name) {
                group_name.push('_');
            }
            groups.push(json!({
                "name": group_name,
                "type": "select",
                "proxies": member_names,
            }));
        } else if is_empty_array(clash.get("rules")) && mode != "direct" {
            bail!("profile contains no supported proxies");
        }
    }

    // 5. dns (must come before inbounds port-collision checks if dns.listen is set)
    let dns = convert_dns(clash, opts)?;
    let dns_listen = dns
        .get("listen")
        .and_then(Value::as_str)
        .and_then(|s| s.parse::<SocketAddr>().ok());
    let api_listen = out
        .get("api")
        .filter(|a| a.get("enable").and_then(Value::as_bool) == Some(true))
        .and_then(|a| a.get("listen").and_then(Value::as_str))
        .and_then(|s| s.parse::<SocketAddr>().ok());

    // 6. inbounds
    let inbounds = convert_inbounds(clash, opts, api_listen, dns_listen, warnings);
    ensure!(!inbounds.is_empty(), "inbounds required");

    // 7. route
    let valid_targets: HashSet<String> = valid_outbounds
        .into_iter()
        .chain(
            groups
                .iter()
                .filter_map(|g| g.get("name").and_then(Value::as_str).map(str::to_owned)),
        )
        .collect();
    let default_target = groups
        .first()
        .and_then(|g| g.get("name").and_then(Value::as_str))
        .unwrap_or("DIRECT")
        .to_owned();
    let mut route = convert_rules(
        clash.get("rules"),
        &valid_targets,
        opts.work_dir.as_deref(),
        warnings,
    );
    if route.is_empty() && (opts.defaults || mode == "direct" || !outbounds.is_empty()) {
        route.push(Value::String(format!("MATCH,{default_target}")));
    }
    ensure!(!route.is_empty(), "route rules required");
    // The engine fails every connection that matches no rule, while Clash sends it out
    // directly. Surviving rules without any MATCH (never written, or pruned because its
    // target was dropped during conversion) must not turn into "imported but nothing works".
    let has_match = route
        .iter()
        .filter_map(Value::as_str)
        .any(|rule| rule.starts_with("MATCH,"));
    if !has_match {
        let pruned_match = clash
            .get("rules")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
            .any(|rule| {
                rule.split(',')
                    .next()
                    .is_some_and(|kind| kind.trim().eq_ignore_ascii_case("MATCH"))
            });
        let fallback = if pruned_match {
            default_target.as_str()
        } else {
            "DIRECT"
        };
        warnings.push(format!("no usable MATCH rule; added MATCH,{fallback}"));
        route.push(Value::String(format!("MATCH,{fallback}")));
    }

    // 8. optional sniffer & stats
    if let Some(sniffer) = convert_sniffer(clash.get("sniffer")) {
        out.insert("sniffer".to_owned(), Value::Object(sniffer));
    }
    if let Some(stats_obj) = clash.get("stats").and_then(Value::as_object) {
        let mut clean_stats = Map::new();
        for key in ["persist", "history", "users", "connections", "apps"] {
            if let Some(flag) = yaml_bool(stats_obj.get(key)) {
                clean_stats.insert(key.to_owned(), json!(flag));
            }
        }
        if !clean_stats.is_empty() {
            out.insert("stats".to_owned(), Value::Object(clean_stats));
        }
    }

    out.insert("inbounds".to_owned(), Value::Array(inbounds));
    if !outbounds.is_empty() {
        out.insert("outbounds".to_owned(), Value::Array(outbounds));
    }
    if !groups.is_empty() {
        out.insert("groups".to_owned(), Value::Array(groups));
    }
    out.insert("dns".to_owned(), Value::Object(dns));
    out.insert("route".to_owned(), Value::Array(route));
    Ok(out)
}

fn convert_api(clash: &Map<String, Value>, opts: &Options) -> Option<Map<String, Value>> {
    let secret = clash
        .get("secret")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);
    let controller = clash
        .get("external-controller")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty());

    let parsed_controller = controller.and_then(|raw| {
        let mut addr = if let Some(port_str) = raw.strip_prefix(':') {
            let port: u16 = port_str.parse().ok()?;
            let host = if secret.is_some() {
                "[::]"
            } else {
                "127.0.0.1"
            };
            format!("{host}:{port}").parse::<SocketAddr>().ok()?
        } else {
            raw.parse::<SocketAddr>().ok()?
        };
        if addr.port() == 0 {
            return None;
        }
        if opts.vpn && addr.port() < 1024 {
            addr.set_port(9090);
        }
        if !addr.ip().is_loopback() && secret.is_none() {
            addr = SocketAddr::from(([127, 0, 0, 1], addr.port()));
        }
        Some(addr)
    });

    let listen = if let Some(addr) = parsed_controller {
        addr
    } else if opts.defaults {
        DEFAULT_CONTROLLER.parse().unwrap()
    } else {
        return None;
    };

    let mut api = Map::new();
    api.insert("enable".to_owned(), json!(true));
    api.insert("listen".to_owned(), json!(listen.to_string()));
    if let Some(secret) = secret {
        api.insert("secret".to_owned(), json!(secret));
    }
    Some(api)
}

fn convert_inbounds(
    clash: &Map<String, Value>,
    opts: &Options,
    api_listen: Option<SocketAddr>,
    dns_listen: Option<SocketAddr>,
    warnings: &Warnings,
) -> Vec<Value> {
    let bind_ip = clash
        .get("bind-address")
        .and_then(Value::as_str)
        .and_then(|s| match s.trim() {
            "*" => Some(IpAddr::from([0, 0, 0, 0])),
            other => other.parse::<IpAddr>().ok(),
        })
        .unwrap_or_else(|| {
            if !opts.vpn && yaml_bool(clash.get("allow-lan")).unwrap_or(false) {
                IpAddr::from([0, 0, 0, 0])
            } else {
                IpAddr::from([127, 0, 0, 1])
            }
        });

    let users = parse_clash_auth(clash.get("authentication"));
    let mut used_ports: HashSet<u16> = HashSet::new();
    if let Some(addr) = api_listen {
        used_ports.insert(addr.port());
    }
    if let Some(addr) = dns_listen {
        used_ports.insert(addr.port());
    }

    let mut inbounds = Vec::new();
    let mut push_inbound = |name: &str, kind: &str, port_key: &str| {
        let Some(port) = yaml_u16(clash.get(port_key)) else {
            return;
        };
        if port == 0 || (opts.vpn && port < 1024) || !used_ports.insert(port) {
            return;
        }
        let mut entry = Map::new();
        entry.insert("name".to_owned(), json!(name));
        entry.insert("type".to_owned(), json!(kind));
        entry.insert(
            "listen".to_owned(),
            json!(SocketAddr::new(bind_ip, port).to_string()),
        );
        if kind != "tproxy" && !users.is_empty() {
            entry.insert("users".to_owned(), Value::Array(users.clone()));
        }
        inbounds.push(Value::Object(entry));
    };

    push_inbound("mixed-in", "mixed", "mixed-port");
    push_inbound("http-in", "http", "port");
    push_inbound("socks-in", "socks5", "socks-port");
    if !opts.vpn {
        push_inbound("tproxy-in", "tproxy", "tproxy-port");
    }

    convert_listeners(clash, opts, &mut used_ports, &mut inbounds, warnings);

    if inbounds.is_empty() && (opts.defaults || opts.tun) {
        let mut port = 7890u16;
        while used_ports.contains(&port) && port < u16::MAX {
            port += 1;
        }
        let mut entry = Map::new();
        entry.insert("name".to_owned(), json!("mixed-in"));
        entry.insert("type".to_owned(), json!("mixed"));
        entry.insert("listen".to_owned(), json!(format!("127.0.0.1:{port}")));
        inbounds.push(Value::Object(entry));
    }

    inbounds
}

/// Clash `listeners`: the per-port form of the inbound options above.
fn convert_listeners(
    clash: &Map<String, Value>,
    opts: &Options,
    used_ports: &mut HashSet<u16>,
    inbounds: &mut Vec<Value>,
    warnings: &Warnings,
) {
    let mut names: HashSet<String> = inbounds
        .iter()
        .filter_map(|i| i.get("name").and_then(Value::as_str).map(str::to_owned))
        .collect();
    for item in array(clash, "listeners")
        .iter()
        .filter_map(Value::as_object)
    {
        let Some(name) = text(item, "name") else {
            continue;
        };
        let kind = match text(item, "type").unwrap_or_default() {
            "socks" | "socks5" => "socks5",
            "http" => "http",
            "mixed" => "mixed",
            other => {
                warnings.push(format!(
                    "listener {name:?} skipped: unsupported type {other}"
                ));
                continue;
            }
        };
        // These change where the traffic goes or how clients connect, so dropping the option
        // while keeping the listener would be wrong.
        if ["proxy", "rule", "certificate", "private-key"]
            .iter()
            .any(|key| item.get(*key).is_some_and(is_set))
        {
            warnings.push(format!(
                "listener {name:?} skipped: it uses a fixed proxy, sub-rule or TLS"
            ));
            continue;
        }
        let Some(port) = yaml_u16(item.get("port")).filter(|p| *p > 0) else {
            warnings.push(format!("listener {name:?} skipped: it needs a single port"));
            continue;
        };
        if opts.vpn && port < 1024 {
            warnings.push(format!("listener {name:?} skipped: port {port} needs root"));
            continue;
        }
        let mut users = Vec::new();
        let mut incomplete = false;
        for user in array(item, "users").iter().filter_map(Value::as_object) {
            match (
                user.get("username").and_then(scalar_as_string),
                user.get("password").and_then(scalar_as_string),
            ) {
                (Some(u), Some(p)) if !u.is_empty() && !p.is_empty() => {
                    users.push(json!({ "username": u, "password": p }));
                }
                _ => incomplete = true,
            }
        }
        if incomplete {
            warnings.push(format!("listener {name:?} skipped: a user is incomplete"));
            continue;
        }
        let mut ip = match text(item, "listen") {
            None | Some("*") => IpAddr::from([0, 0, 0, 0]),
            Some("localhost") => IpAddr::from([127, 0, 0, 1]),
            Some(raw) => match raw.parse() {
                Ok(ip) => ip,
                Err(_) => {
                    warnings.push(format!("listener {name:?} skipped: invalid listen address"));
                    continue;
                }
            },
        };
        if opts.vpn && users.is_empty() && !ip.is_loopback() {
            ip = IpAddr::from([127, 0, 0, 1]);
            warnings.push(format!(
                "listener {name:?} has no password; it now listens on 127.0.0.1 only"
            ));
        }
        if names.contains(name) || !used_ports.insert(port) {
            warnings.push(format!(
                "listener {name:?} skipped: its name or port is taken"
            ));
            continue;
        }
        names.insert(name.to_owned());
        let mut entry = Map::new();
        entry.insert("name".to_owned(), json!(name));
        entry.insert("type".to_owned(), json!(kind));
        entry.insert(
            "listen".to_owned(),
            json!(SocketAddr::new(ip, port).to_string()),
        );
        if !users.is_empty() {
            entry.insert("users".to_owned(), Value::Array(users));
        }
        inbounds.push(Value::Object(entry));
    }
}

fn parse_clash_auth(value: Option<&Value>) -> Vec<Value> {
    let Some(items) = value.and_then(Value::as_array) else {
        return Vec::new();
    };
    let mut users = Vec::new();
    let mut seen = HashSet::new();
    for item in items {
        let Some(raw) = item.as_str() else {
            continue;
        };
        let Some((user, pass)) = raw.split_once(':') else {
            continue;
        };
        if user.is_empty() || pass.is_empty() || user.contains(':') || !seen.insert(user.to_owned())
        {
            continue;
        }
        users.push(json!({ "username": user, "password": pass }));
    }
    users
}

fn convert_proxies(
    value: Option<&Value>,
    warnings: &Warnings,
) -> (Vec<Value>, Vec<(String, String)>) {
    let Some(items) = value.and_then(Value::as_array) else {
        return (Vec::new(), Vec::new());
    };
    let mut out = Vec::new();
    let mut meta = Vec::new();
    let mut seen = HashSet::new();
    for item in items {
        let Some(proxy) = item.as_object() else {
            continue;
        };
        let Some(name) = proxy
            .get("name")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
        else {
            continue;
        };
        if matches!(name, "DIRECT" | "REJECT") || seen.contains(name) {
            continue;
        }
        let Some(kind) = proxy.get("type").and_then(Value::as_str) else {
            continue;
        };
        if let Some(converted) = convert_one_proxy(name, kind, proxy, warnings) {
            seen.insert(name.to_owned());
            let norm_kind = normalize_proxy_type(kind);
            meta.push((name.to_owned(), norm_kind));
            out.push(Value::Object(converted));
        }
    }
    (out, meta)
}

/// Converts Clash proxies to calibox-core outbounds and leaves out what is not supported.
pub fn convert_outbounds(proxies: &Value, warnings: &Warnings) -> Vec<Value> {
    convert_proxies(Some(proxies), warnings).0
}

pub(crate) fn proxy_is_usable(proxy: &Map<String, Value>, warnings: &Warnings) -> bool {
    let text = |key: &str| proxy.get(key).and_then(Value::as_str).unwrap_or_default();
    let before = warnings.0.borrow().len();
    let usable = !matches!(text("name"), "DIRECT" | "REJECT")
        && convert_one_proxy(text("name"), text("type"), proxy, warnings).is_some();
    if !usable && warnings.0.borrow().len() == before {
        warnings.push(format!("proxy {:?} skipped: incomplete", text("name")));
    }
    usable
}

fn normalize_proxy_type(raw: &str) -> String {
    match raw.trim().to_ascii_lowercase().as_str() {
        "hy2" => "hysteria2".to_owned(),
        "ss2022" | "shadowsocks" => "ss".to_owned(),
        "socks" => "socks5".to_owned(),
        other => other.to_owned(),
    }
}

fn parse_tfo_value(raw: Option<&Value>) -> Option<Value> {
    match raw? {
        Value::String(s) if s.trim().eq_ignore_ascii_case("auto") => Some(json!("auto")),
        v => yaml_bool(Some(v)).map(Value::Bool),
    }
}

fn copy_tfo(
    name: &str,
    src: &Map<String, Value>,
    dst: &mut Map<String, Value>,
    warnings: &Warnings,
) {
    let Some(tfo_val) = parse_tfo_value(src.get("tfo")).filter(|v| *v != Value::Bool(false)) else {
        return;
    };
    let transport = dst
        .entry("transport")
        .or_insert_with(|| json!({ "type": "tcp" }));
    let plugin = transport["type"] == "tcp-plug-sip003";
    if transport.get("config").is_none() {
        transport["config"] = json!({});
    }
    match transport["config"].as_object_mut() {
        Some(config) if !plugin => {
            config.insert("tfo".to_owned(), tfo_val);
        }
        _ => warnings.push(format!(
            "proxy {name:?}: ignored tfo; the plugin makes the connection"
        )),
    }
}

fn copy_common_dialer(src: &Map<String, Value>, dst: &mut Map<String, Value>) {
    if let Some(dialer) = src
        .get("dialer-proxy")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        dst.insert("dialer-proxy".to_owned(), json!(dialer));
    }
    if let Some(allowed) = src.get("allowed-dialer-group").and_then(Value::as_array) {
        let list: Vec<Value> = allowed
            .iter()
            .filter_map(|v| v.as_str().map(str::trim).filter(|s| !s.is_empty()))
            .map(|s| json!(s))
            .collect();
        if !list.is_empty() {
            dst.insert("allowed-dialer-group".to_owned(), Value::Array(list));
        }
    }
    if let Some(iface) = src
        .get("interface-name")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty() && !s.contains('\0') && !s.contains('/') && s.len() < 16)
    {
        dst.insert("interface-name".to_owned(), json!(iface));
    }
    if let Some(raw_bind) = src.get("bind-address")
        && is_valid_bind_address(raw_bind)
    {
        dst.insert("bind-address".to_owned(), raw_bind.clone());
    }
}

fn convert_one_proxy(
    name: &str,
    raw_kind: &str,
    src: &Map<String, Value>,
    warnings: &Warnings,
) -> Option<Map<String, Value>> {
    let kind = raw_kind.to_ascii_lowercase();
    match kind.as_str() {
        "direct" | "reject" => {
            let mut dst = Map::new();
            dst.insert("name".to_owned(), json!(name));
            dst.insert("type".to_owned(), json!(kind));
            Some(dst)
        }
        "vless" => convert_vless_proxy(name, src, warnings),
        "hysteria2" | "hy2" => convert_hy2_proxy(name, src, warnings),
        "tuic" => convert_tuic_proxy(name, src, warnings),
        "anytls" => convert_anytls_proxy(name, src, warnings),
        "naive" => convert_naive_proxy(name, src, warnings),
        "sudoku" => convert_sudoku_proxy(name, src, warnings),
        "tsubasa" => convert_tsubasa_proxy(name, src),
        "wireguard" => convert_wireguard_proxy(name, src, warnings),
        "ss" | "ss2022" => convert_ss_proxy(name, src, warnings),
        "socks5" | "http" | "https" => convert_basic_proxy(name, &kind, src, warnings),
        _ => {
            warnings.push(format!(
                "proxy {name:?} skipped: unsupported type {raw_kind}"
            ));
            None
        }
    }
}

/// Clash has no such type, so the options are those of calibox-core.
fn convert_tsubasa_proxy(name: &str, src: &Map<String, Value>) -> Option<Map<String, Value>> {
    let mut dst = Map::new();
    for key in [
        "server",
        "port",
        "servers",
        "password",
        "transport",
        "obfs",
        "obfs-prefix",
        "look",
        "look-name",
        "hello",
        "pq",
        "mtu",
        "window",
        "policy",
    ] {
        if let Some(value) = src.get(key) {
            dst.insert(key.to_owned(), value.clone());
        }
    }
    let complete = ["server", "port", "password"]
        .iter()
        .all(|key| dst.contains_key(*key));
    dst.insert("name".to_owned(), json!(name));
    dst.insert("type".to_owned(), json!("tsubasa"));
    complete.then_some(dst)
}

/// The outbound has one peer, which gets all traffic.
fn convert_wireguard_proxy(
    name: &str,
    src: &Map<String, Value>,
    warnings: &Warnings,
) -> Option<Map<String, Value>> {
    let skip = |reason: &str| {
        warnings.push(format!("proxy {name:?} skipped: {reason}"));
        None
    };
    if src.get("amnezia-wg-option").is_some_and(is_set) {
        return skip("AmneziaWG is not supported");
    }
    let peer = match array(src, "peers") {
        [] => src,
        [Value::Object(peer)] => peer,
        [_] => return skip("invalid WireGuard peer"),
        _ => return skip("WireGuard with several peers is not supported"),
    };
    let field = |key: &str| peer.get(key).or_else(|| src.get(key)).filter(|v| is_set(v));

    let server = field("server").and_then(Value::as_str).map(str::trim);
    let port = yaml_u16(field("port")).filter(|&p| p > 0);
    let (Some(server), Some(port)) = (server, port) else {
        return skip("WireGuard server or port is missing");
    };
    let key = |value: Option<&Value>| {
        let text = value?.as_str()?.trim();
        let bytes = base64::engine::general_purpose::STANDARD
            .decode(text)
            .ok()?;
        (bytes.len() == 32).then(|| json!(text))
    };
    let (Some(private), Some(public)) = (key(src.get("private-key")), key(field("public-key")))
    else {
        return skip("missing or invalid WireGuard key");
    };
    let shared = field("pre-shared-key").or_else(|| field("preshared-key"));
    let preshared = key(shared);
    if shared.is_some() && preshared.is_none() {
        return skip("invalid WireGuard pre-shared key");
    }

    let usable = |ip: &IpAddr| !ip.is_unspecified() && !ip.is_multicast() && !ip.is_loopback();
    let mut addresses: Vec<IpAddr> = Vec::new();
    for text in list(src.get("ip")).iter().chain(&list(src.get("ipv6"))) {
        let Ok(ip) = text
            .split('/')
            .next()
            .unwrap_or(text)
            .trim()
            .parse::<IpAddr>()
        else {
            continue;
        };
        if !usable(&ip) {
            continue;
        }
        if addresses.iter().any(|a| a.is_ipv4() == ip.is_ipv4()) {
            warnings.push(format!("proxy {name:?}: ignored WireGuard address {ip}"));
        } else {
            addresses.push(ip);
        }
    }
    if addresses.is_empty() {
        return skip("WireGuard needs a tunnel address");
    }

    let mut dst = Map::new();
    dst.insert("name".to_owned(), json!(name));
    dst.insert("type".to_owned(), json!("wireguard"));
    dst.insert("server".to_owned(), json!(server));
    dst.insert("port".to_owned(), json!(port));
    dst.insert("private-key".to_owned(), private);
    dst.insert("public-key".to_owned(), public);
    if let Some(preshared) = preshared {
        dst.insert("preshared-key".to_owned(), preshared);
    }
    dst.insert("addresses".to_owned(), json!(addresses));
    if let Some(reserved) = field("reserved") {
        match wireguard_reserved(reserved) {
            Some(bytes) => {
                dst.insert("reserved".to_owned(), json!(bytes));
            }
            None => return skip("WireGuard reserved must be three bytes"),
        }
    }
    if let Some(mtu) = yaml_u16(src.get("mtu")).filter(|&mtu| mtu > 0) {
        let used = mtu.clamp(1280, 9000);
        if used != mtu {
            warnings.push(format!("proxy {name:?}: mtu {mtu} changed to {used}"));
        }
        dst.insert("mtu".to_owned(), json!(used));
    }
    if let Some(secs) = yaml_u16(field("persistent-keepalive")).filter(|&secs| secs > 0) {
        dst.insert("persistent-keepalive".to_owned(), json!(secs));
    }
    let allowed = list(field("allowed-ips"));
    if !allowed.is_empty() && !allowed.iter().any(|net| net.trim().ends_with("/0")) {
        warnings.push(format!(
            "proxy {name:?}: ignored allowed-ips; the node gets everything the rules send to it"
        ));
    }
    if yaml_bool(src.get("remote-dns-resolve")) == Some(true) {
        let servers: Vec<Value> = convert_nameservers(src.get("dns"), false)
            .into_iter()
            .filter(|server| {
                let text = server.as_str().unwrap_or_default();
                let host = match url::Url::parse(text) {
                    Ok(url) if text.contains("://") => {
                        url.host_str().unwrap_or_default().to_owned()
                    }
                    _ => text
                        .parse::<SocketAddr>()
                        .map_or_else(|_| text.to_owned(), |address| address.ip().to_string()),
                };
                match host.trim_matches(['[', ']']).parse::<IpAddr>() {
                    Ok(ip) => usable(&ip) && addresses.iter().any(|a| a.is_ipv4() == ip.is_ipv4()),
                    Err(_) => text != "system",
                }
            })
            .collect();
        if !servers.is_empty() {
            dst.insert("dns".to_owned(), Value::Array(servers));
        }
    }
    if let Some(udp) = yaml_bool(src.get("udp")) {
        dst.insert("allow-udp".to_owned(), json!(udp));
    }
    copy_common_dialer(src, &mut dst);
    Some(dst)
}

/// `[1, 2, 3]`, `1,2,3` or Base64.
fn wireguard_reserved(value: &Value) -> Option<[u8; 3]> {
    let bytes = match value {
        Value::String(text) if !text.contains(',') => base64::engine::general_purpose::STANDARD
            .decode(text.trim())
            .ok()?,
        Value::String(text) => text
            .split(',')
            .map(|byte| byte.trim().parse().ok())
            .collect::<Option<Vec<u8>>>()?,
        Value::Array(items) => items
            .iter()
            .map(|byte| byte.as_u64()?.try_into().ok())
            .collect::<Option<Vec<u8>>>()?,
        _ => return None,
    };
    bytes.try_into().ok()
}

fn convert_vless_proxy(
    name: &str,
    src: &Map<String, Value>,
    warnings: &Warnings,
) -> Option<Map<String, Value>> {
    let server = src
        .get("server")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())?;
    let port = yaml_u16(src.get("port")).filter(|&p| p > 0)?;
    let uuid = src
        .get("uuid")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())?;

    let mut dst = Map::new();
    dst.insert("name".to_owned(), json!(name));
    dst.insert("type".to_owned(), json!("vless"));
    dst.insert("server".to_owned(), json!(server));
    dst.insert("port".to_owned(), json!(port));
    dst.insert("uuid".to_owned(), json!(uuid));
    if let Some(udp) = yaml_bool(src.get("udp")) {
        dst.insert("allow-udp".to_owned(), json!(udp));
    }
    if let Some(enc) = src
        .get("encryption")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
    {
        dst.insert("encryption".to_owned(), json!(enc));
    }

    if let Some(reality) = src.get("reality-opts").and_then(Value::as_object) {
        let network = src
            .get("network")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or("tcp")
            .to_ascii_lowercase();
        if network != "tcp" {
            warnings.push(format!(
                "proxy {name:?} skipped: REALITY over {network} is not supported"
            ));
            return None;
        }
        let Some(public_key) = reality
            .get("public-key")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
        else {
            warnings.push(format!(
                "proxy {name:?} skipped: REALITY public key is missing"
            ));
            return None;
        };
        let Some(server_name) = src
            .get("servername")
            .or_else(|| src.get("sni"))
            .or_else(|| reality.get("server-name"))
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
        else {
            warnings.push(format!(
                "proxy {name:?} skipped: REALITY server name is missing"
            ));
            return None;
        };
        let mut sec_cfg = Map::new();
        sec_cfg.insert("public-key".to_owned(), json!(public_key));
        sec_cfg.insert("server-name".to_owned(), json!(server_name));
        let flow = match src.get("flow").and_then(Value::as_str) {
            None | Some("" | "none") => None,
            Some(flow @ ("xtls-rprx-vision" | "xtls-rprx-vision-udp443")) => Some(flow),
            Some(flow) => {
                warnings.push(format!("proxy {name:?} skipped: unsupported flow {flow}"));
                return None;
            }
        };
        let splice_enabled = yaml_bool(reality.get("enable-ech-splice")).unwrap_or(true);
        if let Some(splice_secret) = reality
            .get("ech-splice-secret")
            .or_else(|| src.get("ech-splice-secret"))
            .or_else(|| reality.get("splice-secret"))
            .or_else(|| src.get("splice-secret"))
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
        {
            sec_cfg.insert(
                "ext".to_owned(),
                json!({
                    "dirtls": {
                        "enable": splice_enabled && flow.is_some(),
                        "secret": splice_secret,
                    },
                }),
            );
        }

        if let Some(sid) = reality.get("short-id").and_then(scalar_as_string)
            && !sid.is_empty()
        {
            sec_cfg.insert("short-id".to_owned(), json!(sid));
        }
        if let Some(hybrid) = yaml_bool(reality.get("support-x25519mlkem768")) {
            sec_cfg.insert("x25519mlkem768".to_owned(), json!(hybrid));
        }
        if let Some(verify) = reality
            .get("mldsa65-verify")
            .or_else(|| src.get("mldsa65-verify"))
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
        {
            sec_cfg.insert("mldsa65-verify".to_owned(), json!(verify));
        }
        if let Some(fp) = src.get("client-fingerprint").and_then(Value::as_str)
            && fp == "chrome"
        {
            sec_cfg.insert("client-fingerprint".to_owned(), json!(fp));
        }
        if let Some(flow) = flow {
            sec_cfg.insert("flow".to_owned(), json!(flow));
        }
        dst.insert(
            "transport".to_owned(),
            json!({
                "type": "reality",
                "config": sec_cfg,
            }),
        );
    } else {
        let network = src
            .get("network")
            .and_then(Value::as_str)
            .unwrap_or("tcp")
            .to_ascii_lowercase();
        if !matches!(network.as_str(), "tcp" | "ws" | "xhttp") {
            warnings.push(format!(
                "proxy {name:?} skipped: unsupported VLESS network {network}"
            ));
            return None;
        }
        let tls_on = yaml_bool(src.get("tls")).unwrap_or(false);
        let mut tls = Map::new();
        if tls_on {
            if let Some(sni) = src
                .get("servername")
                .or_else(|| src.get("sni"))
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
            {
                tls.insert("server-name".to_owned(), json!(sni));
            }
            if let Some(skip) = yaml_bool(src.get("skip-cert-verify")) {
                tls.insert("disable-cert-verify".to_owned(), json!(skip));
            }
            let skip = yaml_bool(src.get("skip-cert-verify"));
            if let Some(alpn) = src.get("alpn").and_then(Value::as_array) {
                let items: Vec<Value> = alpn
                    .iter()
                    .filter_map(|v| v.as_str().map(|s| json!(s)))
                    .collect();
                if !items.is_empty() {
                    tls.insert("alpn".to_owned(), Value::Array(items));
                }
            }
            insert_subscription_ca(src, &mut tls, name, skip == Some(true), warnings);
            insert_subscription_client_mtls(src, &mut tls, name, warnings);
            if let Some(ech) = src
                .get("ech-config")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
            {
                tls.insert("ech-config".to_owned(), json!(ech));
            }
        }

        if network == "xhttp" {
            let mut cfg = convert_xhttp_opts(name, src.get("xhttp-opts"), warnings)?;
            if tls_on {
                // The core speaks XHTTP over HTTP/1.1 and HTTP/2 only.
                if let Some(Value::Array(alpn)) = tls.get_mut("alpn") {
                    alpn.retain(|v| v.as_str() != Some("h3"));
                    if alpn.is_empty() {
                        warnings.push(format!("proxy {name:?} skipped: XHTTP over HTTP/3"));
                        return None;
                    }
                }
                cfg.insert("tls".to_owned(), Value::Object(tls));
            }
            dst.insert(
                "transport".to_owned(),
                json!({ "type": "xhttp", "config": cfg }),
            );
        } else if network == "ws" {
            let mut ws_cfg = Map::new();
            if let Some(ws_opts) = src.get("ws-opts").and_then(Value::as_object) {
                if let Some(path) = ws_opts
                    .get("path")
                    .and_then(Value::as_str)
                    .filter(|s| !s.is_empty())
                {
                    ws_cfg.insert("path".to_owned(), json!(path));
                }
                if let Some(headers) = ws_opts.get("headers").and_then(Value::as_object) {
                    let mut clean_headers = Map::new();
                    for (k, v) in headers {
                        if let Some(vs) = scalar_as_string(v) {
                            clean_headers.insert(k.clone(), json!(vs));
                        }
                    }
                    if !clean_headers.is_empty() {
                        ws_cfg.insert("headers".to_owned(), Value::Object(clean_headers));
                    }
                }
                if let Some(max_ed) = ws_opts.get("max-early-data").and_then(Value::as_u64)
                    && max_ed > 0
                {
                    ws_cfg.insert("max-early-data".to_owned(), json!(max_ed));
                }
                if let Some(ed_hdr) = ws_opts
                    .get("early-data-header-name")
                    .and_then(Value::as_str)
                    .filter(|s| !s.is_empty())
                {
                    ws_cfg.insert("early-data-header-name".to_owned(), json!(ed_hdr));
                }
            }
            if tls_on {
                if !tls.is_empty() {
                    ws_cfg.insert("tls".to_owned(), Value::Object(tls));
                }
                dst.insert(
                    "transport".to_owned(),
                    json!({ "type": "wss", "config": ws_cfg }),
                );
            } else {
                dst.insert(
                    "transport".to_owned(),
                    json!({ "type": "ws", "config": ws_cfg }),
                );
            }
        } else if tls_on {
            dst.insert(
                "transport".to_owned(),
                json!({ "type": "tls", "config": tls }),
            );
        } else {
            dst.insert("transport".to_owned(), json!({ "type": "tcp" }));
        }

        if let Some(flow) = src
            .get("flow")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            && flow != "none"
        {
            warnings.push(format!(
                "proxy {name:?} skipped: flow {flow} is only supported with REALITY"
            ));
            return None;
        }
    }

    copy_tfo(name, src, &mut dst, warnings);
    copy_common_dialer(src, &mut dst);
    Some(dst)
}

fn convert_xhttp_opts(
    name: &str,
    value: Option<&Value>,
    warnings: &Warnings,
) -> Option<Map<String, Value>> {
    let mut dst = Map::new();
    let Some(src) = value.and_then(Value::as_object) else {
        return Some(dst);
    };
    for (key, value) in src {
        if !is_set(value) {
            continue;
        }
        let mapped = match key.as_str() {
            "path"
            | "host"
            | "mode"
            | "no-grpc-header"
            | "x-padding-bytes"
            | "x-padding-obfs-mode"
            | "x-padding-key"
            | "x-padding-header"
            | "x-padding-placement"
            | "x-padding-method"
            | "uplink-http-method"
            | "seq-placement"
            | "seq-key"
            | "uplink-data-placement"
            | "uplink-data-key"
            | "uplink-chunk-size"
            | "sc-max-each-post-bytes"
            | "sc-min-posts-interval-ms"
            | "session-id-placement"
            | "session-id-key"
            | "session-id-table"
            | "session-id-length" => key.as_str(),
            "session-placement" => "session-id-placement",
            "session-key" => "session-id-key",
            "session-table" => "session-id-table",
            "session-length" => "session-id-length",
            "headers" => {
                let headers: Map<String, Value> = value
                    .as_object()
                    .into_iter()
                    .flatten()
                    .filter_map(|(k, v)| Some((k.clone(), json!(scalar_as_string(v)?))))
                    .filter(|(k, _)| !k.eq_ignore_ascii_case("host"))
                    .collect();
                dst.insert("headers".to_owned(), Value::Object(headers));
                continue;
            }
            "reuse-settings" => {
                let xmux: Map<String, Value> = value
                    .as_object()
                    .into_iter()
                    .flatten()
                    .filter(|(k, _)| {
                        matches!(
                            k.as_str(),
                            "max-concurrency"
                                | "max-connections"
                                | "c-max-reuse-times"
                                | "h-max-request-times"
                                | "h-max-reusable-secs"
                                | "h-keep-alive-period"
                        )
                    })
                    .map(|(k, v)| (k.clone(), v.clone()))
                    .collect();
                dst.insert("xmux".to_owned(), Value::Object(xmux));
                continue;
            }
            "download-settings" => {
                warnings.push(format!(
                    "proxy {name:?} skipped: separate XHTTP download settings are not converted"
                ));
                return None;
            }
            other => {
                warnings.push(format!("proxy {name:?}: ignored XHTTP option {other}"));
                continue;
            }
        };
        dst.insert(mapped.to_owned(), value.clone());
    }
    Some(dst)
}

fn normalize_hy2_bandwidth(val: &Value) -> Option<String> {
    let (value_str, unit) = match val {
        Value::Number(n) => {
            let v = n.as_f64()?;
            if v <= 0.0 || !v.is_finite() {
                return None;
            }
            let num = if v.fract() == 0.0 {
                (v as u64).to_string()
            } else {
                v.to_string()
            };
            (num, "mbps")
        }
        Value::String(s) => {
            let text = s.trim();
            if text.is_empty() || text == "0" {
                return None;
            }
            let end = text
                .find(|c: char| !c.is_ascii_digit() && c != '.')
                .unwrap_or(text.len());
            let num_part = text[..end].trim();
            if num_part.is_empty() {
                return None;
            }
            let unit = text[end..].trim().to_ascii_lowercase();
            let normalized_unit = match unit.as_str() {
                "" | "m" | "mb" | "mbps" => "mbps",
                "k" | "kb" | "kbps" => "kbps",
                "g" | "gb" | "gbps" => "gbps",
                "t" | "tb" | "tbps" => "tbps",
                "b" | "bps" => "bps",
                _ => return None,
            };
            (num_part.to_owned(), normalized_unit)
        }
        _ => return None,
    };
    let num: f64 = value_str.parse().ok()?;
    let power = match unit {
        "bps" => 0,
        "kbps" => 1,
        "mbps" => 2,
        "gbps" => 3,
        "tbps" => 4,
        _ => return None,
    };
    let bits = num * 1024_f64.powi(power);
    (bits >= 524_288.0 && bits < u64::MAX as f64).then(|| format!("{value_str} {unit}"))
}

fn normalize_hy2_pin(raw: &str) -> Option<String> {
    let clean: String = raw.trim().chars().filter(|c| *c != ':').collect();
    (clean.len() == 64 && clean.bytes().all(|b| b.is_ascii_hexdigit())).then_some(clean)
}

fn convert_hy2_proxy(
    name: &str,
    src: &Map<String, Value>,
    warnings: &Warnings,
) -> Option<Map<String, Value>> {
    let server = src
        .get("server")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())?;
    let port = yaml_u16(src.get("port")).filter(|&p| p > 0)?;
    let password = src
        .get("password")
        .or_else(|| src.get("auth"))
        .and_then(scalar_as_string)
        .filter(|s| !s.is_empty())?;

    let mut dst = Map::new();
    dst.insert("name".to_owned(), json!(name));
    dst.insert("type".to_owned(), json!("hy2"));
    dst.insert("server".to_owned(), json!(server));
    dst.insert("port".to_owned(), json!(port));
    dst.insert("password".to_owned(), json!(password));

    let text = |key: &str| {
        let value = src.get(key).and_then(scalar_as_string);
        value.map(|s| s.trim().to_owned()).filter(|s| !s.is_empty())
    };
    let mut tls = Map::new();
    let skip_cert = yaml_bool(src.get("skip-cert-verify"));
    for (key, own) in [("sni", "server-name"), ("ech-config", "ech-config")] {
        if let Some(value) = text(key) {
            tls.insert(own.to_owned(), json!(value));
        }
    }
    insert_subscription_ca(src, &mut tls, name, skip_cert == Some(true), warnings);
    insert_subscription_client_mtls(src, &mut tls, name, warnings);
    if let Some(raw_pin) = src
        .get("pin-sha256")
        .or_else(|| src.get("fingerprint"))
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
    {
        if let Some(pin) = normalize_hy2_pin(raw_pin) {
            tls.insert("pin-sha256".to_owned(), json!(pin));
        } else {
            warnings.push(format!(
                "proxy {name:?}: ignored a certificate pin that is not SHA-256"
            ));
        }
    }
    if let Some(udp) = yaml_bool(src.get("udp")) {
        dst.insert("allow-udp".to_owned(), json!(udp));
    }
    if let Some(skip) = skip_cert {
        tls.insert("disable-cert-verify".to_owned(), json!(skip));
    }
    if let Some(alpn) = src.get("alpn").and_then(Value::as_array) {
        let items: Vec<Value> = alpn
            .iter()
            .filter_map(|v| v.as_str().map(|s| json!(s)))
            .collect();
        if !items.is_empty() {
            tls.insert("alpn".to_owned(), Value::Array(items));
        }
    }
    if !tls.is_empty() {
        dst.insert("tls".to_owned(), Value::Object(tls));
    }
    if let Some(Value::Object(sec)) = src.get("security") {
        let allowed = sec
            .get("type")
            .and_then(Value::as_str)
            .is_some_and(|t| matches!(t.trim().to_ascii_lowercase().as_str(), "obfs" | "none"));
        if allowed {
            dst.insert("security".to_owned(), Value::Object(sec.clone()));
        } else {
            warnings.push(format!(
                "proxy {name:?}: ignored unsupported security block in subscription"
            ));
        }
    } else {
        match src.get("obfs") {
            Some(Value::String(kind)) if kind.eq_ignore_ascii_case("salamander") => {
                let Some(obfs_pw) = src
                    .get("obfs-password")
                    .and_then(scalar_as_string)
                    .filter(|s| !s.is_empty())
                else {
                    warnings.push(format!("proxy {name:?} skipped: obfs password is missing"));
                    return None;
                };
                dst.insert(
                    "security".to_owned(),
                    json!({
                        "type": "obfs",
                        "config": { "type": "salamander", "password": obfs_pw }
                    }),
                );
            }
            Some(Value::String(other)) if !other.is_empty() => {
                warnings.push(format!("proxy {name:?} skipped: unsupported obfs {other}"));
                return None;
            }
            Some(Value::Object(obj)) => {
                dst.insert(
                    "security".to_owned(),
                    json!({ "type": "obfs", "config": obj }),
                );
            }
            _ => {}
        }
    }

    let mut quic = Map::new();
    if let Some(Value::Object(own)) = src.get("quic") {
        quic = own.clone();
    } else {
        let up = src.get("up").and_then(normalize_hy2_bandwidth);
        let down = src.get("down").and_then(normalize_hy2_bandwidth);
        if up.is_some() || down.is_some() {
            let mut brutal = Map::new();
            quic.insert("congestion".to_owned(), json!("brutal"));
            if let Some(u) = up {
                brutal.insert("up".to_owned(), json!(u));
            }
            if let Some(d) = down {
                brutal.insert("down".to_owned(), json!(d));
            }
            quic.insert("brutal".to_owned(), Value::Object(brutal));
        }
    }
    if let Some(ports) = text("ports") {
        let mut ext = Map::new();
        ext.insert("hop-ports".to_owned(), json!(ports));
        if let Some(hop) = src.get("hop-interval").and_then(Value::as_u64)
            && hop >= 5
        {
            ext.insert("hop-interval".to_owned(), json!(hop));
        }
        dst.insert("ext".to_owned(), Value::Object(ext));
    }
    if !quic.is_empty() {
        dst.insert("quic".to_owned(), Value::Object(quic));
    }

    copy_common_dialer(src, &mut dst);
    Some(dst)
}

fn extract_mihomo_ech(src: &Map<String, Value>, name: &str, warnings: &Warnings) -> Option<String> {
    if let Some(raw) = src
        .get("ech-config")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        return Some(raw.to_owned());
    }
    let ech_opts = src.get("ech-opts").and_then(Value::as_object)?;
    if yaml_bool(ech_opts.get("enable")) != Some(true) {
        return None;
    }
    let config: String = ech_opts
        .get("config")
        .and_then(Value::as_str)
        .map(|s| {
            s.lines()
                .map(str::trim)
                .filter(|line| !line.starts_with("-----"))
                .collect()
        })
        .unwrap_or_default();
    if config.is_empty() {
        warnings.push(format!(
            "proxy {name:?}: ignored ECH, which has no inline configuration"
        ));
        None
    } else {
        Some(config)
    }
}

fn find_canon_val<'a>(src: &'a Map<String, Value>, names: &[&str]) -> Option<&'a Value> {
    for &wanted in names {
        if let Some(v) = src.get(wanted) {
            return Some(v);
        }
    }
    for (k, v) in src {
        let ck = crate::canon_key(k);
        if names.contains(&ck.as_str()) {
            return Some(v);
        }
    }
    None
}

fn find_canon_pem_or_str(src: &Map<String, Value>, names: &[&str]) -> Option<String> {
    let val = find_canon_val(src, names)?;
    match val {
        Value::Array(items) => {
            let lines: Vec<&str> = items.iter().filter_map(Value::as_str).collect();
            (!lines.is_empty()).then(|| lines.join("\n"))
        }
        other => scalar_as_string(other),
    }
    .map(|s| s.trim().to_owned())
    .filter(|s| !s.is_empty())
}

fn insert_inline_pem_or_warn(
    tls: &mut Map<String, Value>,
    proxy_name: &str,
    raw: &str,
    pem_key: &str,
    label: &str,
    warnings: &Warnings,
) {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return;
    }
    if trimmed.starts_with("-----BEGIN ") {
        let lines: Vec<Value> = trimmed.lines().map(|l| json!(l)).collect();
        tls.insert(pem_key.to_owned(), Value::Array(lines));
    } else {
        warnings.push(format!(
            "proxy {proxy_name:?}: ignored local {label} path in subscription"
        ));
    }
}

fn insert_subscription_ca(
    src: &Map<String, Value>,
    tls: &mut Map<String, Value>,
    proxy_name: &str,
    skip_cert_verify: bool,
    warnings: &Warnings,
) {
    // The core rejects a CA that is never used.
    if skip_cert_verify {
        return;
    }
    let Some(ca) = find_canon_pem_or_str(src, &["ca-str", "ca", "ca-file", "certificate-path"])
    else {
        return;
    };
    insert_inline_pem_or_warn(tls, proxy_name, &ca, "ca", "CA certificate", warnings);
}

fn insert_subscription_client_mtls(
    src: &Map<String, Value>,
    tls: &mut Map<String, Value>,
    proxy_name: &str,
    warnings: &Warnings,
) {
    if let Some(cert) = find_canon_pem_or_str(
        src,
        &[
            "client-cert",
            "certificate",
            "client-cert-file",
            "client-certificate-path",
        ],
    ) {
        insert_inline_pem_or_warn(
            tls,
            proxy_name,
            &cert,
            "client-cert",
            "client certificate",
            warnings,
        );
    }
    if let Some(key) = find_canon_pem_or_str(
        src,
        &[
            "client-key",
            "private-key",
            "client-key-file",
            "client-key-path",
        ],
    ) {
        insert_inline_pem_or_warn(
            tls,
            proxy_name,
            &key,
            "client-key",
            "client private key",
            warnings,
        );
    }
    if tls.contains_key("client-cert") != tls.contains_key("client-key") {
        tls.remove("client-cert");
        tls.remove("client-key");
    }
}

fn convert_anytls_proxy(
    name: &str,
    src: &Map<String, Value>,
    warnings: &Warnings,
) -> Option<Map<String, Value>> {
    let server = src
        .get("server")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())?;
    let port = yaml_u16(src.get("port")).filter(|&p| p > 0)?;
    let password = src
        .get("password")
        .and_then(scalar_as_string)
        .filter(|s| !s.is_empty())?;

    for (opt_key, label) in [
        ("shadow-tls-opts", "ShadowTLS"),
        ("restls-opts", "Restls"),
        ("jls-opts", "JLS"),
    ] {
        if let Some(obj) = src.get(opt_key).and_then(Value::as_object)
            && !obj.is_empty()
            && yaml_bool(obj.get("enable")).unwrap_or(true)
        {
            warnings.push(format!(
                "proxy {name:?} skipped: AnyTLS with {label} is not supported"
            ));
            return None;
        }
    }

    let mut dst = Map::new();
    dst.insert("name".to_owned(), json!(name));
    dst.insert("type".to_owned(), json!("anytls"));
    dst.insert("server".to_owned(), json!(server));
    dst.insert("port".to_owned(), json!(port));
    dst.insert("password".to_owned(), json!(password));

    if let Some(udp) = yaml_bool(src.get("udp")) {
        dst.insert("allow-udp".to_owned(), json!(udp));
    }
    if let Some(tfo) = parse_tfo_value(src.get("tfo")) {
        dst.insert("tfo".to_owned(), tfo);
    }
    if let Some(meta) = src
        .get("client-metadata")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        dst.insert("client-metadata".to_owned(), json!(meta));
    }
    for key in ["idle-session-check-interval", "idle-session-timeout"] {
        match src.get(key) {
            Some(Value::Number(n)) if n.as_u64().is_some_and(|v| v > 0) => {
                dst.insert(key.to_owned(), json!(n.as_u64().unwrap()));
            }
            Some(Value::String(s)) if !s.trim().is_empty() => {
                dst.insert(key.to_owned(), json!(s.trim()));
            }
            _ => {}
        }
    }
    if let Some(min_idle) = src.get("min-idle-session").and_then(Value::as_u64) {
        dst.insert("min-idle-session".to_owned(), json!(min_idle));
    }
    if let Some(disable_reuse) = yaml_bool(src.get("disable-reuse")) {
        dst.insert("disable-reuse".to_owned(), json!(disable_reuse));
    }

    let mut tls = Map::new();
    if let Some(Value::Object(own_tls)) = src.get("tls") {
        tls = own_tls.clone();
        let _ = crate::sanitize_tls_map(&mut tls, false, "outbound", name, "tls", warnings);
    } else {
        if let Some(sni) = src
            .get("sni")
            .or_else(|| src.get("servername"))
            .and_then(scalar_as_string)
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty())
        {
            tls.insert("server-name".to_owned(), json!(sni));
        }
        if let Some(disable_sni) = yaml_bool(src.get("disable-sni")) {
            tls.insert("disable-sni".to_owned(), json!(disable_sni));
        }
        let skip_cert = yaml_bool(src.get("skip-cert-verify"));
        if let Some(skip) = skip_cert {
            tls.insert("disable-cert-verify".to_owned(), json!(skip));
        }
        insert_subscription_ca(src, &mut tls, name, skip_cert == Some(true), warnings);
        if let Some(raw_pin) = src
            .get("pin-sha256")
            .or_else(|| src.get("fingerprint"))
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
        {
            if let Some(pin) = normalize_hy2_pin(raw_pin) {
                tls.insert("pin-sha256".to_owned(), json!(pin));
            } else {
                warnings.push(format!(
                    "proxy {name:?}: ignored a certificate pin that is not SHA-256"
                ));
            }
        }
        if let Some(alpn) = src.get("alpn").and_then(Value::as_array) {
            let items: Vec<Value> = alpn
                .iter()
                .filter_map(|v| v.as_str().map(|s| json!(s)))
                .collect();
            if !items.is_empty() {
                tls.insert("alpn".to_owned(), Value::Array(items));
            }
        }
        insert_subscription_client_mtls(src, &mut tls, name, warnings);
        if let Some(ech) = extract_mihomo_ech(src, name, warnings) {
            tls.insert("ech-config".to_owned(), json!(ech));
        }
    }
    if !tls.is_empty() {
        dst.insert("tls".to_owned(), Value::Object(tls));
    }

    copy_common_dialer(src, &mut dst);
    Some(dst)
}

fn convert_naive_proxy(
    name: &str,
    src: &Map<String, Value>,
    warnings: &Warnings,
) -> Option<Map<String, Value>> {
    let raw_server = src
        .get("server")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())?;
    let override_ip = src
        .get("ip")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let port = yaml_u16(src.get("port")).filter(|&p| p > 0)?;

    let mut dst = Map::new();
    dst.insert("name".to_owned(), json!(name));
    dst.insert("type".to_owned(), json!("naive"));
    dst.insert(
        "server".to_owned(),
        json!(override_ip.unwrap_or(raw_server)),
    );
    dst.insert("port".to_owned(), json!(port));

    if let Some(Value::Object(auth_obj)) = src.get("auth") {
        let user = auth_obj
            .get("username")
            .and_then(scalar_as_string)
            .unwrap_or_default();
        let pass = auth_obj
            .get("password")
            .and_then(scalar_as_string)
            .unwrap_or_default();
        if user.is_empty() && !pass.is_empty() {
            warnings.push(format!(
                "proxy {name:?} skipped: naive password requires username"
            ));
            return None;
        }
        if user.contains(':') {
            warnings.push(format!(
                "proxy {name:?} skipped: naive username cannot contain ':'"
            ));
            return None;
        }
        if !user.is_empty() {
            dst.insert(
                "auth".to_owned(),
                json!({ "username": user, "password": pass }),
            );
        }
    } else {
        let user = src
            .get("username")
            .and_then(scalar_as_string)
            .unwrap_or_default();
        let pass = src
            .get("password")
            .and_then(scalar_as_string)
            .unwrap_or_default();
        if user.is_empty() && !pass.is_empty() {
            warnings.push(format!(
                "proxy {name:?} skipped: naive password requires username"
            ));
            return None;
        }
        if user.contains(':') {
            warnings.push(format!(
                "proxy {name:?} skipped: naive username cannot contain ':'"
            ));
            return None;
        }
        if !user.is_empty() {
            dst.insert("username".to_owned(), json!(user));
            if !pass.is_empty() {
                dst.insert("password".to_owned(), json!(pass));
            }
        }
    }

    let mut quic = yaml_bool(src.get("quic")).unwrap_or(false);
    if let Some(net) = src
        .get("network")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        match net.to_ascii_lowercase().as_str() {
            "quic" | "h3" | "udp" => quic = true,
            "h2" | "https" | "tcp" => {}
            other => {
                warnings.push(format!(
                    "proxy {name:?} skipped: unsupported naive network {other:?}"
                ));
                return None;
            }
        }
    }
    if quic {
        dst.insert("quic".to_owned(), json!(true));
    }

    if let Some(cc) = src
        .get("quic-congestion-control")
        .or_else(|| src.get("congestion-control"))
        .or_else(|| src.get("congestion-controller"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let mapped = match cc.to_ascii_lowercase().as_str() {
            "cubic" => "cubic",
            "bbr" | "bbr2" => "bbr",
            "reno" | "new_reno" | "new-reno" => "reno",
            other => {
                warnings.push(format!(
                    "proxy {name:?}: ignored unsupported naive QUIC congestion control {other:?}"
                ));
                ""
            }
        };
        if !mapped.is_empty() {
            dst.insert("quic-congestion-control".to_owned(), json!(mapped));
        }
    }

    if let Some(conc_val) = src.get("insecure-concurrency") {
        match conc_val.as_u64() {
            Some(c) if c <= 64 => {
                if c > 0 {
                    dst.insert("insecure-concurrency".to_owned(), json!(c));
                }
            }
            _ => {
                warnings.push(format!(
                    "proxy {name:?} skipped: naive insecure-concurrency must be within 0..=64"
                ));
                return None;
            }
        }
    }

    if let Some(pad) = yaml_bool(src.get("padding")) {
        dst.insert("padding".to_owned(), json!(pad));
    }
    if let Some(udp) = yaml_bool(src.get("udp")) {
        dst.insert("allow-udp".to_owned(), json!(udp));
    }
    match src.get("udp-over-tcp") {
        Some(Value::Bool(enabled)) => {
            dst.insert("udp-over-tcp".to_owned(), json!(enabled));
        }
        Some(Value::Object(uot)) => {
            let enabled =
                yaml_bool(uot.get("enabled").or_else(|| uot.get("enable"))).unwrap_or(true);
            let mut uot_out = Map::new();
            uot_out.insert("enabled".to_owned(), json!(enabled));
            if let Some(ver) = uot.get("version").and_then(Value::as_u64)
                && matches!(ver, 1 | 2)
            {
                uot_out.insert("version".to_owned(), json!(ver));
            }
            dst.insert("udp-over-tcp".to_owned(), Value::Object(uot_out));
        }
        _ => {}
    }
    if let Some(ver) = src.get("udp-over-tcp-version").and_then(Value::as_u64)
        && matches!(ver, 1 | 2)
    {
        dst.insert("udp-over-tcp-version".to_owned(), json!(ver));
    }

    if let Some(hdrs) = src
        .get("extra-headers")
        .or_else(|| src.get("headers"))
        .and_then(Value::as_object)
    {
        let mut clean = Map::new();
        for (k, v) in hdrs {
            let trimmed_k = k.trim();
            if trimmed_k.is_empty() || trimmed_k.starts_with(':') {
                continue;
            }
            if let Some(vs) = scalar_as_string(v) {
                clean.insert(trimmed_k.to_owned(), json!(vs));
            }
        }
        if !clean.is_empty() {
            dst.insert("extra-headers".to_owned(), Value::Object(clean));
        }
    }

    for key in [
        "stream-receive-window",
        "connection-receive-window",
        "connection-rotation-interval",
    ] {
        match src.get(key) {
            Some(Value::Number(n)) if n.as_u64().is_some_and(|v| v > 0) => {
                dst.insert(key.to_owned(), json!(n.as_u64().unwrap()));
            }
            Some(Value::String(s)) if !s.trim().is_empty() => {
                dst.insert(key.to_owned(), json!(s.trim()));
            }
            _ => {}
        }
    }

    if !quic && let Some(tfo) = parse_tfo_value(src.get("tfo")) {
        dst.insert("tfo".to_owned(), tfo);
    }

    let mut tls = Map::new();
    if let Some(Value::Object(own_tls)) = src.get("tls") {
        tls = own_tls.clone();
        let _ = crate::sanitize_tls_map(&mut tls, false, "outbound", name, "tls", warnings);
    } else {
        if let Some(sni) = src
            .get("sni")
            .or_else(|| src.get("servername"))
            .and_then(scalar_as_string)
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty())
        {
            tls.insert("server-name".to_owned(), json!(sni));
        } else if override_ip.is_some() && raw_server.parse::<IpAddr>().is_err() {
            tls.insert("server-name".to_owned(), json!(raw_server));
        }
        if let Some(disable_sni) = yaml_bool(src.get("disable-sni")) {
            tls.insert("disable-sni".to_owned(), json!(disable_sni));
        }
        let skip_cert = yaml_bool(src.get("skip-cert-verify"));
        if let Some(skip) = skip_cert {
            tls.insert("disable-cert-verify".to_owned(), json!(skip));
        }
        insert_subscription_ca(src, &mut tls, name, skip_cert == Some(true), warnings);
        if let Some(raw_pin) = src
            .get("pin-sha256")
            .or_else(|| src.get("fingerprint"))
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
        {
            if let Some(pin) = normalize_hy2_pin(raw_pin) {
                tls.insert("pin-sha256".to_owned(), json!(pin));
            } else {
                warnings.push(format!(
                    "proxy {name:?}: ignored a certificate pin that is not SHA-256"
                ));
            }
        }
        if let Some(alpn) = src.get("alpn").and_then(Value::as_array) {
            let items: Vec<Value> = alpn
                .iter()
                .filter_map(|v| v.as_str().map(|s| json!(s)))
                .collect();
            if !items.is_empty() {
                tls.insert("alpn".to_owned(), Value::Array(items));
            }
        }
        insert_subscription_client_mtls(src, &mut tls, name, warnings);
        if let Some(ech) = extract_mihomo_ech(src, name, warnings) {
            tls.insert("ech-config".to_owned(), json!(ech));
        }
    }
    if !tls.is_empty() {
        dst.insert("tls".to_owned(), Value::Object(tls));
    }

    copy_common_dialer(src, &mut dst);
    Some(dst)
}

fn convert_sudoku_proxy(
    name: &str,
    src: &Map<String, Value>,
    warnings: &Warnings,
) -> Option<Map<String, Value>> {
    let raw_server = src
        .get("server")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())?;
    let port = yaml_u16(src.get("port")).filter(|&p| p > 0)?;
    let override_ip = src
        .get("ip")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty());

    let Some(private_key) = src
        .get("key")
        .or_else(|| src.get("private-key"))
        .and_then(scalar_as_string)
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
    else {
        return None;
    };

    let Some(server_key) = src
        .get("server-key")
        .and_then(scalar_as_string)
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
    else {
        warnings.push(format!(
            "proxy {name:?} skipped: Sudoku v1 is not supported; Sudoku v2 requires server-key"
        ));
        return None;
    };

    for v1_key in [
        "aead-method",
        "enable-pure-downlink",
        "http-mask",
        "http-mask-mode",
        "http-mask-tls",
        "http-mask-host",
        "path-root",
        "multiplex",
        "http-mask-multiplex",
        "custom-table",
        "custom-tables",
    ] {
        let present = match src.get(v1_key) {
            None | Some(Value::Null) => false,
            Some(Value::String(s)) => !s.trim().is_empty(),
            Some(Value::Array(a)) => !a.is_empty(),
            Some(_) => true,
        };
        if present {
            warnings.push(format!(
                "proxy {name:?} skipped: Sudoku v1 option {v1_key:?} is not supported in Sudoku v2"
            ));
            return None;
        }
    }

    let mut dst = Map::new();
    dst.insert("name".to_owned(), json!(name));
    dst.insert("type".to_owned(), json!("sudoku"));
    dst.insert(
        "server".to_owned(),
        json!(override_ip.unwrap_or(raw_server)),
    );
    dst.insert("port".to_owned(), json!(port));
    dst.insert("private-key".to_owned(), json!(private_key));
    dst.insert("server-key".to_owned(), json!(server_key));

    if let Some(val) = src.get("padding-rate") {
        let rate = val
            .as_f64()
            .or_else(|| val.as_str().and_then(|s| s.trim().parse::<f64>().ok()));
        match rate {
            Some(r) if r.is_finite() && (0.0..=1.0).contains(&r) => {
                dst.insert("padding-rate".to_owned(), json!(r));
            }
            _ => {
                warnings.push(format!(
                    "proxy {name:?} skipped: Sudoku padding-rate must be within [0, 1]"
                ));
                return None;
            }
        }
    }

    let mut udp_mode_str = "on";
    if let Some(raw_mode) = src
        .get("udp-mode")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        match raw_mode.to_ascii_lowercase().as_str() {
            "on" => {
                udp_mode_str = "on";
                dst.insert("udp-mode".to_owned(), json!("on"));
            }
            "off" => {
                udp_mode_str = "off";
                dst.insert("udp-mode".to_owned(), json!("off"));
            }
            "force" => {
                udp_mode_str = "force";
                dst.insert("udp-mode".to_owned(), json!("force"));
            }
            other => {
                warnings.push(format!(
                    "proxy {name:?} skipped: unsupported Sudoku udp-mode {other:?}"
                ));
                return None;
            }
        }
    }

    if let Some(conns_val) = src.get("conns") {
        if let Some(c) = conns_val.as_u64() {
            if (1..=64).contains(&c) {
                dst.insert("conns".to_owned(), json!(c));
            } else if c > 64 {
                warnings.push(format!(
                    "proxy {name:?} skipped: Sudoku conns {c} exceeds maximum 64"
                ));
                return None;
            }
        }
    }

    if let Some(tt) = src
        .get("table-type")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        match tt.to_ascii_lowercase().as_str() {
            "prefer_ascii" | "prefer-ascii" | "ascii" => {
                dst.insert("table-type".to_owned(), json!("prefer-ascii"));
            }
            "prefer_entropy" | "prefer-entropy" | "entropy" => {
                dst.insert("table-type".to_owned(), json!("prefer-entropy"));
            }
            "up_ascii_down_entropy" | "up_entropy_down_ascii" => {
                warnings.push(format!(
                    "proxy {name:?} skipped: directional Sudoku v1 table-type {tt:?} is not supported in Sudoku v2"
                ));
                return None;
            }
            other => {
                warnings.push(format!(
                    "proxy {name:?} skipped: unsupported Sudoku table-type {other:?}"
                ));
                return None;
            }
        }
    }

    if let Some(udp) = yaml_bool(src.get("udp")) {
        dst.insert("allow-udp".to_owned(), json!(udp));
    }
    if let Some(tfo) = parse_tfo_value(src.get("tfo")) {
        dst.insert("tfo".to_owned(), tfo);
    }

    if let Some(hm) = src.get("httpmask").and_then(Value::as_object) {
        for v1_hm in ["mode", "path-root", "multiplex"] {
            if hm
                .get(v1_hm)
                .and_then(Value::as_str)
                .is_some_and(|s| !s.trim().is_empty())
            {
                warnings.push(format!(
                    "proxy {name:?} skipped: Sudoku v1 httpmask option {v1_hm:?} is not supported in Sudoku v2"
                ));
                return None;
            }
        }
        let disabled = yaml_bool(hm.get("disable")).unwrap_or(false);
        if !disabled {
            let tls_on = yaml_bool(hm.get("tls")).unwrap_or(false);
            if udp_mode_str == "force" && !tls_on {
                warnings.push(format!(
                    "proxy {name:?} skipped: Sudoku httpmask with udp-mode 'force' requires httpmask.tls"
                ));
                return None;
            }
            let mut mask = Map::new();
            mask.insert("enable".to_owned(), json!(true));
            if tls_on {
                mask.insert("tls".to_owned(), json!(true));
            }
            if let Some(host) = hm
                .get("host")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                if host.contains('/') {
                    warnings.push(format!(
                        "proxy {name:?} skipped: Sudoku httpmask.host must be host or host:port"
                    ));
                    return None;
                }
                mask.insert("host".to_owned(), json!(host));
            }
            dst.insert("httpmask".to_owned(), Value::Object(mask));
        }
    }

    let mut tls = Map::new();
    if let Some(Value::Object(own_tls)) = src.get("tls") {
        tls = own_tls.clone();
    } else {
        if let Some(sni) = src
            .get("sni")
            .or_else(|| src.get("servername"))
            .and_then(scalar_as_string)
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty())
        {
            tls.insert("server-name".to_owned(), json!(sni));
        }
        let skip_cert = yaml_bool(src.get("skip-cert-verify"));
        if let Some(skip) = skip_cert {
            tls.insert("disable-cert-verify".to_owned(), json!(skip));
        }
        if skip_cert != Some(true)
            && let Some(ca) = src
                .get("ca")
                .or_else(|| src.get("ca-file"))
                .and_then(scalar_as_string)
                .map(|s| s.trim().to_owned())
                .filter(|s| !s.is_empty())
        {
            tls.insert("ca-file".to_owned(), json!(ca));
        }
        if let Some(raw_pin) = src
            .get("pin-sha256")
            .or_else(|| src.get("fingerprint"))
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            && let Some(pin) = normalize_hy2_pin(raw_pin)
        {
            tls.insert("pin-sha256".to_owned(), json!(pin));
        }
    }
    if !tls.is_empty() {
        dst.insert("tls".to_owned(), Value::Object(tls));
    }

    copy_common_dialer(src, &mut dst);
    Some(dst)
}

#[cfg(test)]
mod sudoku_convert_tests {
    use crate::{Options, convert};
    use serde_json::json;

    #[test]
    fn converts_clash_sudoku_v2_and_warns_on_v1() {
        let clash = r#"
proxies:
  - name: s-v2
    type: sudoku
    server: sudoku.example.com
    port: 443
    key: AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE
    server-key: AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI
    padding-rate: 0.15
    udp-mode: force
    conns: 4
    table-type: prefer_entropy
    httpmask:
      disable: false
      tls: true
      host: cdn.example.com
  - name: s-v1-missing-srvkey
    type: sudoku
    server: old.example.com
    port: 8443
    key: secret-v1-password
  - name: s-v1-directional
    type: sudoku
    server: old2.example.com
    port: 8443
    key: AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE
    server-key: AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI
    table-type: up_ascii_down_entropy
"#;
        let out = convert(clash, None, &Options::default()).unwrap();
        let nodes = out.config["outbounds"].as_array().unwrap();
        let v2 = nodes.iter().find(|n| n["name"] == "s-v2").unwrap();
        assert_eq!(v2["type"], json!("sudoku"));
        assert_eq!(v2["udp-mode"], json!("force"));
        assert_eq!(v2["conns"], json!(4));
        assert_eq!(v2["table-type"], json!("prefer-entropy"));
        assert_eq!(v2["httpmask"]["enable"], json!(true));
        assert_eq!(v2["httpmask"]["tls"], json!(true));
        assert_eq!(v2["httpmask"]["host"], json!("cdn.example.com"));
        assert!(nodes.iter().all(|n| n["name"] != "s-v1-missing-srvkey"));
        assert!(nodes.iter().all(|n| n["name"] != "s-v1-directional"));
        assert!(
            out.warnings
                .iter()
                .any(|w| w.contains("s-v1-missing-srvkey") && w.contains("Sudoku v1"))
        );
        assert!(
            out.warnings
                .iter()
                .all(|w| !w.contains("secret-v1-password"))
        );
    }

    #[test]
    fn converts_sudoku_share_links() {
        let link = "sudoku://AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI:AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE@203.0.113.7:443?padding-rate=0.1&udp=off&low-entropy=true#hk+sudoku%2601";
        let bad_path_link = "sudoku://AgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI:AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE@203.0.113.7:443?httpht=%7B%22enable%22%3Atrue%2C%22host%22%3A%22https%3A%2F%2Fcdn.example.com%2Fsub%22%7D#bad-path";
        let input = format!("{link}\n{bad_path_link}");
        let out = convert(&input, None, &Options::default()).unwrap();
        let nodes = out.config["outbounds"].as_array().unwrap();
        let node = nodes.iter().find(|n| n["name"] == "hk+sudoku&01").unwrap();
        assert_eq!(node["type"], json!("sudoku"));
        assert_eq!(node["server"], json!("203.0.113.7"));
        assert_eq!(node["port"], json!(443));
        assert_eq!(node["udp-mode"], json!("off"));
        assert_eq!(node["table-type"], json!("prefer-entropy"));
        assert!(nodes.iter().all(|n| n["name"] != "bad-path"));
        assert!(out.warnings.iter().any(|w| w.contains("bad-path")));
    }
}

fn convert_tuic_proxy(
    name: &str,
    src: &Map<String, Value>,
    warnings: &Warnings,
) -> Option<Map<String, Value>> {
    let raw_server = src
        .get("server")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())?;
    let port = yaml_u16(src.get("port")).filter(|&p| p > 0)?;
    let override_ip = src
        .get("ip")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty());

    let uuid = match src
        .get("uuid")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(u) => u,
        None => {
            if src
                .get("token")
                .and_then(scalar_as_string)
                .is_some_and(|s| !s.trim().is_empty())
            {
                warnings.push(format!(
                    "proxy {name:?} skipped: TUIC v4 (token authentication) is not supported"
                ));
            }
            return None;
        }
    };

    let uos_version = src.get("udp-over-stream-version").and_then(Value::as_u64);
    if let Some(ver) = uos_version
        && !matches!(ver, 1 | 2)
    {
        warnings.push(format!(
            "proxy {name:?} skipped: unsupported udp-over-stream-version {ver}"
        ));
        return None;
    }

    let uos = yaml_bool(src.get("udp-over-stream")).unwrap_or(false);
    let relay_mode = src
        .get("udp-relay-mode")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty());

    let mut dst = Map::new();
    dst.insert("name".to_owned(), json!(name));
    dst.insert("type".to_owned(), json!("tuic"));
    dst.insert(
        "server".to_owned(),
        json!(override_ip.unwrap_or(raw_server)),
    );
    dst.insert("port".to_owned(), json!(port));
    dst.insert("uuid".to_owned(), json!(uuid));

    if let Some(pw) = src.get("password").and_then(scalar_as_string)
        && !pw.is_empty()
    {
        dst.insert("password".to_owned(), json!(pw));
    }
    if let Some(udp) = yaml_bool(src.get("udp")) {
        dst.insert("allow-udp".to_owned(), json!(udp));
    }
    // Match Mihomo (`adapter/outbound/tuic.go`): `udp-over-stream: true` takes precedence over `udp-relay-mode`.
    if uos {
        dst.insert("udp-over-stream".to_owned(), json!(true));
        if let Some(ver) = uos_version {
            dst.insert("udp-over-stream-version".to_owned(), json!(ver));
        }
    } else if let Some(mode) = relay_mode {
        match mode.to_ascii_lowercase().as_str() {
            "native" => {
                dst.insert("udp-relay-mode".to_owned(), json!("native"));
            }
            "quic" => {
                dst.insert("udp-relay-mode".to_owned(), json!("quic"));
            }
            other => {
                warnings.push(format!(
                    "proxy {name:?} skipped: unsupported TUIC udp-relay-mode {other}"
                ));
                return None;
            }
        }
    }

    if let Some(cc) = src
        .get("congestion-controller")
        .or_else(|| src.get("congestion-control"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        match cc.to_ascii_lowercase().as_str() {
            "cubic" => {
                dst.insert("congestion-control".to_owned(), json!("cubic"));
            }
            "bbr" => {
                dst.insert("congestion-control".to_owned(), json!("bbr"));
            }
            "new_reno" | "new-reno" | "reno" => {
                dst.insert("congestion-control".to_owned(), json!("new_reno"));
            }
            other => {
                warnings.push(format!(
                    "proxy {name:?}: ignored unsupported TUIC congestion controller {other}"
                ));
            }
        }
    }

    if let Some(zero_rtt) = yaml_bool(
        src.get("reduce-rtt")
            .or_else(|| src.get("zero-rtt-handshake")),
    ) {
        dst.insert("zero-rtt-handshake".to_owned(), json!(zero_rtt));
    }

    match src.get("heartbeat") {
        Some(Value::Number(n)) if n.as_u64().is_some() => {
            dst.insert("heartbeat".to_owned(), json!(n.as_u64().unwrap()));
        }
        Some(Value::String(s)) if !s.trim().is_empty() => {
            dst.insert("heartbeat".to_owned(), json!(s.trim()));
        }
        _ => {
            if let Some(ms) = src
                .get("heartbeat-interval")
                .and_then(Value::as_u64)
                .filter(|&ms| ms > 0)
            {
                dst.insert("heartbeat".to_owned(), json!(format!("{ms}ms")));
            }
        }
    }

    for (src_keys, dst_key) in [
        (&["idle-timeout"][..], "idle-timeout"),
        (&["keep-alive-period"][..], "keep-alive-period"),
        (
            &["stream-receive-window", "recv-window-conn"][..],
            "stream-receive-window",
        ),
        (
            &["connection-receive-window", "recv-window"][..],
            "connection-receive-window",
        ),
    ] {
        let val = src_keys.iter().find_map(|k| src.get(*k));
        match val {
            Some(Value::Number(n)) if n.as_u64().is_some_and(|v| v > 0) => {
                dst.insert(dst_key.to_owned(), json!(n.as_u64().unwrap()));
            }
            Some(Value::String(s)) if !s.trim().is_empty() => {
                dst.insert(dst_key.to_owned(), json!(s.trim()));
            }
            _ => {}
        }
    }

    if let Some(streams) = src
        .get("max-concurrent-streams")
        .or_else(|| src.get("max-open-streams"))
        .and_then(Value::as_u64)
        .filter(|&v| v > 0)
    {
        dst.insert("max-concurrent-streams".to_owned(), json!(streams));
    }
    if let Some(mtu) = src
        .get("initial-packet-size")
        .and_then(Value::as_u64)
        .filter(|&v| v >= 1200)
    {
        dst.insert("initial-packet-size".to_owned(), json!(mtu));
    }
    if let Some(no_pmtud) = yaml_bool(
        src.get("disable-mtu-discovery")
            .or_else(|| src.get("disable-path-mtu-discovery")),
    ) {
        dst.insert("disable-path-mtu-discovery".to_owned(), json!(no_pmtud));
    }

    let mut tls = Map::new();
    if let Some(Value::Object(own_tls)) = src.get("tls") {
        tls = own_tls.clone();
        let _ = crate::sanitize_tls_map(&mut tls, false, "outbound", name, "tls", warnings);
    } else {
        let explicit_sni = src
            .get("sni")
            .or_else(|| src.get("servername"))
            .and_then(scalar_as_string)
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty());
        if let Some(sni) = explicit_sni {
            tls.insert("server-name".to_owned(), json!(sni));
        } else if override_ip.is_some() {
            tls.insert("server-name".to_owned(), json!(raw_server));
        }
        if let Some(disable_sni) = yaml_bool(src.get("disable-sni")) {
            tls.insert("disable-sni".to_owned(), json!(disable_sni));
        }
        let skip_cert = yaml_bool(src.get("skip-cert-verify"));
        if let Some(skip) = skip_cert {
            tls.insert("disable-cert-verify".to_owned(), json!(skip));
        }
        insert_subscription_ca(src, &mut tls, name, skip_cert == Some(true), warnings);
        if let Some(raw_pin) = src
            .get("pin-sha256")
            .or_else(|| src.get("fingerprint"))
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
        {
            if let Some(pin) = normalize_hy2_pin(raw_pin) {
                tls.insert("pin-sha256".to_owned(), json!(pin));
            } else {
                warnings.push(format!(
                    "proxy {name:?}: ignored a certificate pin that is not SHA-256"
                ));
            }
        }
        match src.get("alpn") {
            Some(Value::Array(alpn)) => {
                let items: Vec<Value> = alpn
                    .iter()
                    .filter_map(|v| v.as_str().map(|s| json!(s)))
                    .collect();
                if !items.is_empty() {
                    tls.insert("alpn".to_owned(), Value::Array(items));
                }
            }
            None => {
                // Mihomo defaults TUIC ALPN to ["h3"] when omitted; explicit `alpn: []` disables ALPN.
                tls.insert("alpn".to_owned(), json!(["h3"]));
            }
            _ => {}
        }
        insert_subscription_client_mtls(src, &mut tls, name, warnings);
        if let Some(ech) = extract_mihomo_ech(src, name, warnings) {
            tls.insert("ech-config".to_owned(), json!(ech));
        }
    }
    if !tls.is_empty() {
        dst.insert("tls".to_owned(), Value::Object(tls));
    }

    copy_common_dialer(src, &mut dst);
    Some(dst)
}

fn parse_sip003_plugin_opts(raw: &str) -> Map<String, Value> {
    let mut map = Map::new();
    let mut key = String::new();
    let mut val = String::new();
    let mut in_val = false;
    let mut escaped = false;

    let flush = |map: &mut Map<String, Value>, k: &mut String, v: &mut String, has_v: bool| {
        if k.is_empty() {
            v.clear();
            return;
        }
        let k_owned = std::mem::take(k);
        let v_owned = std::mem::take(v);
        if has_v {
            map.insert(k_owned, Value::String(v_owned));
        } else {
            map.insert(k_owned, Value::Bool(true));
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
                flush(&mut map, &mut key, &mut val, in_val);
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
    flush(&mut map, &mut key, &mut val, in_val);
    map
}

fn v2ray_bool(value: Option<&Value>) -> Option<bool> {
    match value? {
        Value::Bool(b) => Some(*b),
        Value::String(s) => match s.trim().to_ascii_lowercase().as_str() {
            "1" | "true" | "yes" | "y" | "on" => Some(true),
            "0" | "false" | "no" | "n" | "off" => Some(false),
            _ => None,
        },
        _ => None,
    }
}

fn convert_v2ray_plugin_opts(
    name: &str,
    raw_opts: Option<&Value>,
    warnings: &Warnings,
) -> Option<Value> {
    let parsed_string;
    let map = match raw_opts {
        None | Some(Value::Null) => return Some(json!({ "type": "ws-plug-v2ray" })),
        Some(Value::String(s)) if s.trim().is_empty() => {
            return Some(json!({ "type": "ws-plug-v2ray" }));
        }
        Some(Value::Object(map)) => map,
        Some(Value::String(s)) => {
            parsed_string = parse_sip003_plugin_opts(s);
            &parsed_string
        }
        Some(_) => {
            warnings.push(format!(
                "proxy {name:?} skipped: invalid v2ray-plugin options"
            ));
            return None;
        }
    };

    if let Some(mode_val) = map.get("mode").filter(|v| is_set(v)) {
        let Some(mode) = scalar_as_string(mode_val).map(|s| s.trim().to_owned()) else {
            warnings.push(format!("proxy {name:?} skipped: invalid v2ray-plugin mode"));
            return None;
        };
        if !mode.is_empty() && !mode.eq_ignore_ascii_case("websocket") {
            warnings.push(format!(
                "proxy {name:?} skipped: v2ray-plugin mode {mode} is not supported"
            ));
            return None;
        }
    }
    if v2ray_bool(map.get("mux")) == Some(true) {
        warnings.push(format!(
            "proxy {name:?} skipped: v2ray-plugin mux is not supported"
        ));
        return None;
    }
    if v2ray_bool(map.get("v2ray-http-upgrade")) == Some(true) {
        warnings.push(format!(
            "proxy {name:?} skipped: v2ray-plugin http-upgrade is not supported"
        ));
        return None;
    }

    let mut clean = Map::new();
    for (k, v) in map {
        match k.as_str() {
            "mode" => {
                if scalar_as_string(v).is_some_and(|s| !s.trim().is_empty()) {
                    clean.insert("mode".to_owned(), json!("websocket"));
                }
            }
            "mux" => {
                if let Some(b) = v2ray_bool(Some(v)) {
                    clean.insert("mux".to_owned(), json!(b));
                }
            }
            "v2ray-http-upgrade" => {}
            "host" | "path" => {
                if let Some(s) = scalar_as_string(v).filter(|s| !s.is_empty()) {
                    clean.insert(k.clone(), json!(s));
                }
            }
            "tls" => {
                if let Some(b) = v2ray_bool(Some(v)) {
                    clean.insert("tls".to_owned(), json!(b));
                }
            }
            "skip-cert-verify" | "disable-cert-verify" => {
                if let Some(b) = v2ray_bool(Some(v))
                    && (k == "disable-cert-verify" || !clean.contains_key("disable-cert-verify"))
                {
                    clean.insert("disable-cert-verify".to_owned(), json!(b));
                }
            }
            "headers" => {
                if let Some(hdrs) = v.as_object() {
                    let mut clean_hdrs = Map::new();
                    for (hk, hv) in hdrs {
                        if let Some(hs) = scalar_as_string(hv) {
                            clean_hdrs.insert(hk.clone(), json!(hs));
                        }
                    }
                    if !clean_hdrs.is_empty() {
                        clean.insert("headers".to_owned(), Value::Object(clean_hdrs));
                    }
                }
            }
            other => {
                if is_set(v) {
                    warnings.push(format!(
                        "proxy {name:?}: ignored v2ray-plugin option {other}"
                    ));
                }
            }
        }
    }
    Some(json!({ "type": "ws-plug-v2ray", "config": clean }))
}

fn convert_ss_proxy(
    name: &str,
    src: &Map<String, Value>,
    warnings: &Warnings,
) -> Option<Map<String, Value>> {
    let server = src
        .get("server")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())?;
    let port = yaml_u16(src.get("port")).filter(|&p| p > 0)?;
    let cipher = src
        .get("cipher")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())?;
    let is_plain_ss = matches!(cipher, "none" | "plain");
    let password = match src.get("password").and_then(scalar_as_string) {
        Some(s) if !s.is_empty() => s,
        _ if is_plain_ss => String::new(),
        _ => return None,
    };

    let kind = match cipher {
        "none"
        | "plain"
        | "aes-128-gcm"
        | "aes-256-gcm"
        | "chacha20-ietf-poly1305"
        | "chacha8-lite"
        | "chacha8-ietf-poly1305"
        | "chacha12-ietf-poly1305" => "ss",
        "2022-blake3-none"
        | "2022-blake3-aes-128-gcm"
        | "2022-blake3-aes-256-gcm"
        | "2022-blake3-chacha20-poly1305"
        | "2022-blake3-chacha8-lite"
        | "2022-blake3-chacha8-poly1305"
        | "2022-blake3-chacha12-poly1305" => "ss2022",
        other => {
            warnings.push(format!(
                "proxy {name:?} skipped: unsupported cipher {other}"
            ));
            return None;
        }
    };

    let mut dst = Map::new();
    dst.insert("name".to_owned(), json!(name));
    dst.insert("type".to_owned(), json!(kind));
    dst.insert("server".to_owned(), json!(server));
    dst.insert("port".to_owned(), json!(port));
    dst.insert("cipher".to_owned(), json!(cipher));
    dst.insert("password".to_owned(), json!(password));
    if let Some(udp) = yaml_bool(src.get("udp")) {
        dst.insert("allow-udp".to_owned(), json!(udp));
    }
    if let Some(plugin) = find_canon_val(src, &["plugin"])
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let raw_plugin_opts = find_canon_val(src, &["plugin-opts"]);
        let transport_val = match plugin {
            p if matches!(
                p.to_ascii_lowercase().as_str(),
                "obfs" | "simple-obfs" | "obfs-local"
            ) =>
            {
                match raw_plugin_opts {
                    Some(opts) => json!({ "type": "tcp-plug-obfs", "config": opts }),
                    None => json!({ "type": "tcp-plug-obfs" }),
                }
            }
            p if p.eq_ignore_ascii_case("v2ray-plugin") => {
                convert_v2ray_plugin_opts(name, raw_plugin_opts, warnings)?
            }
            other if other.eq_ignore_ascii_case("shadow-tls") => {
                warnings.push(format!(
                    "proxy {name:?} skipped: shadow-tls plugin is not supported"
                ));
                return None;
            }
            other => {
                warnings.push(format!(
                    "proxy {name:?} skipped: unsupported external plugin {other}"
                ));
                return None;
            }
        };
        dst.insert("transport".to_owned(), transport_val);
    }
    if let Some(uot) = src.get("udp-over-tcp") {
        dst.insert("udp-over-tcp".to_owned(), uot.clone());
    }
    if let Some(ver) = src.get("udp-over-tcp-version").and_then(Value::as_u64) {
        dst.insert("udp-over-tcp-version".to_owned(), json!(ver));
    }
    copy_tfo(name, src, &mut dst, warnings);
    copy_common_dialer(src, &mut dst);
    Some(dst)
}

fn convert_basic_proxy(
    name: &str,
    raw_kind: &str,
    src: &Map<String, Value>,
    warnings: &Warnings,
) -> Option<Map<String, Value>> {
    let server = src
        .get("server")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())?;
    let port = yaml_u16(src.get("port")).filter(|&p| p > 0)?;
    let kind = if raw_kind == "http" && yaml_bool(src.get("tls")).unwrap_or(false) {
        "https"
    } else {
        raw_kind
    };

    let mut dst = Map::new();
    dst.insert("name".to_owned(), json!(name));
    dst.insert("type".to_owned(), json!(kind));
    dst.insert("server".to_owned(), json!(server));
    dst.insert("port".to_owned(), json!(port));

    if let Some(Value::Object(auth)) = src.get("auth") {
        let user = auth.get("username").and_then(Value::as_str).unwrap_or("");
        let pass = auth.get("password").and_then(Value::as_str).unwrap_or("");
        if !user.is_empty() && !pass.is_empty() {
            dst.insert(
                "auth".to_owned(),
                json!({ "username": user, "password": pass }),
            );
        }
    } else if let (Some(user), Some(pass)) = (
        src.get("username")
            .and_then(scalar_as_string)
            .filter(|s| !s.is_empty()),
        src.get("password")
            .and_then(scalar_as_string)
            .filter(|s| !s.is_empty()),
    ) {
        dst.insert(
            "auth".to_owned(),
            json!({ "username": user, "password": pass }),
        );
    }

    if kind == "https" {
        let mut tls = Map::new();
        if let Some(sni) = src
            .get("servername")
            .or_else(|| src.get("sni"))
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
        {
            tls.insert("server-name".to_owned(), json!(sni));
        }
        if find_canon_pem_or_str(src, &["ca", "ca-file", "ca-str"]).is_some() {
            warnings.push(format!(
                "proxy {name:?}: ignored custom CA file path in subscription"
            ));
        }
        if !tls.is_empty() {
            dst.insert("tls".to_owned(), Value::Object(tls));
        }
    }

    copy_common_dialer(src, &mut dst);
    Some(dst)
}

#[derive(Clone)]
struct ConvertedGroup {
    name: String,
    kind: String,
    hidden: Option<bool>,
    icon: Option<String>,
    switch_behavior: Option<String>,
    options: Map<String, Value>,
    proxies: Vec<String>,
}

fn compile_mihomo_filters(
    group_name: &str,
    field: &str,
    raw: Option<&str>,
    warnings: &Warnings,
) -> Option<Vec<regex::Regex>> {
    let raw = raw.map(str::trim).filter(|s| !s.is_empty())?;
    let mut out = Vec::new();
    let mut had_pattern = false;
    for pat in raw.split('`').map(str::trim).filter(|s| !s.is_empty()) {
        had_pattern = true;
        match regex::Regex::new(pat) {
            Ok(re) => out.push(re),
            Err(err) => warnings.push(format!(
                "group {group_name:?}: ignored invalid {field} regex {pat:?}: {err}"
            )),
        }
    }
    had_pattern.then_some(out)
}

fn is_valid_probe_url(raw: &str) -> bool {
    let trimmed = raw.trim();
    let without_fragment = trimmed.split('#').next().unwrap_or(trimmed);
    if without_fragment.contains(['\r', '\n']) {
        return false;
    }
    let Ok(url) = url::Url::parse(without_fragment) else {
        return false;
    };
    matches!(url.scheme(), "http" | "https")
        && url.has_host()
        && url.username().is_empty()
        && url.password().is_none()
        && url.port() != Some(0)
}

fn is_valid_expected_status(raw: &str) -> bool {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed == "*" {
        return true;
    }
    for part in trimmed.split(['/', ',']) {
        let token = part.trim();
        if token.is_empty() {
            return false;
        }
        if token == "*" {
            return true;
        }
        if let Some((lo_s, hi_s)) = token.split_once('-') {
            let (Ok(lo), Ok(hi)) = (lo_s.trim().parse::<u16>(), hi_s.trim().parse::<u16>()) else {
                return false;
            };
            if !(100..=599).contains(&lo) || !(100..=599).contains(&hi) || lo > hi {
                return false;
            }
        } else {
            let Ok(code) = token.parse::<u16>() else {
                return false;
            };
            if !(100..=599).contains(&code) {
                return false;
            }
        }
    }
    true
}

fn parse_group_interval_value(value: &Value) -> Option<Value> {
    const MAX_SECS: u64 = 365 * 86_400;
    match value {
        Value::Number(n) => {
            let secs = n.as_u64()?;
            (1..=MAX_SECS).contains(&secs).then_some(json!(secs))
        }
        Value::String(raw) => {
            let s = raw.trim();
            if s.is_empty() {
                return None;
            }
            if s.bytes().all(|b| b.is_ascii_digit()) {
                let secs = s.parse::<u64>().ok()?;
                return (1..=MAX_SECS).contains(&secs).then_some(json!(secs));
            }
            let mut rest = s;
            let mut total: u64 = 0;
            let mut parsed = false;
            while !rest.is_empty() {
                rest = rest.trim_start();
                if rest.is_empty() {
                    break;
                }
                let num_len = rest.bytes().take_while(u8::is_ascii_digit).count();
                if num_len == 0 {
                    return None;
                }
                let val = rest[..num_len].parse::<u64>().ok()?;
                rest = rest[num_len..].trim_start();
                let unit_len = rest.bytes().take_while(u8::is_ascii_alphabetic).count();
                if unit_len == 0 {
                    return None;
                }
                let unit = &rest[..unit_len];
                rest = &rest[unit_len..];
                let factor = if unit.eq_ignore_ascii_case("s")
                    || unit.eq_ignore_ascii_case("sec")
                    || unit.eq_ignore_ascii_case("secs")
                    || unit.eq_ignore_ascii_case("second")
                    || unit.eq_ignore_ascii_case("seconds")
                {
                    1u64
                } else if unit.eq_ignore_ascii_case("m")
                    || unit.eq_ignore_ascii_case("min")
                    || unit.eq_ignore_ascii_case("mins")
                    || unit.eq_ignore_ascii_case("minute")
                    || unit.eq_ignore_ascii_case("minutes")
                {
                    60
                } else if unit.eq_ignore_ascii_case("h")
                    || unit.eq_ignore_ascii_case("hr")
                    || unit.eq_ignore_ascii_case("hrs")
                    || unit.eq_ignore_ascii_case("hour")
                    || unit.eq_ignore_ascii_case("hours")
                {
                    3_600
                } else if unit.eq_ignore_ascii_case("d")
                    || unit.eq_ignore_ascii_case("day")
                    || unit.eq_ignore_ascii_case("days")
                {
                    86_400
                } else if unit.eq_ignore_ascii_case("w")
                    || unit.eq_ignore_ascii_case("week")
                    || unit.eq_ignore_ascii_case("weeks")
                {
                    604_800
                } else {
                    return None;
                };
                total = total.checked_add(val.checked_mul(factor)?)?;
                parsed = true;
            }
            (parsed && (1..=MAX_SECS).contains(&total)).then_some(json!(s))
        }
        _ => None,
    }
}

fn convert_groups(
    value: Option<&Value>,
    valid_outbounds: &HashSet<String>,
    concrete_dialer_nodes: &HashSet<String>,
    converted_proxies: &[(String, String)],
    warnings: &Warnings,
) -> Vec<Value> {
    let Some(items) = value.and_then(Value::as_array) else {
        return Vec::new();
    };
    let mut parsed = Vec::new();
    let mut seen_names = HashSet::new();
    for item in items {
        let Some(group) = item.as_object() else {
            continue;
        };
        let Some(name) = group
            .get("name")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| !s.is_empty())
        else {
            continue;
        };
        if valid_outbounds.contains(name) || !seen_names.insert(name.to_owned()) {
            continue;
        }
        let Some(raw_kind) = group.get("type").and_then(Value::as_str) else {
            continue;
        };
        let kind = match raw_kind.to_ascii_lowercase().as_str() {
            "select" => "select".to_owned(),
            "url-test" | "urltest" => "url-test".to_owned(),
            "fallback" => "fallback".to_owned(),
            "load-balance" => "load-balance".to_owned(),
            "dialer" => "dialer".to_owned(),
            other => {
                warnings.push(format!("group {name:?} skipped: unsupported type {other}"));
                continue;
            }
        };
        let hidden = if kind == "dialer" {
            yaml_bool(group.get("hidden"))
        } else {
            yaml_bool(group.get("hidden")).filter(|&b| b)
        };
        let icon = if kind != "dialer" {
            group
                .get("icon")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_owned)
        } else {
            None
        };
        let switch_behavior = group
            .get("switch-behavior")
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|s| matches!(*s, "reset-conn" | "keep-conn" | "trans-conn"))
            .map(str::to_owned);

        let mut options = Map::new();
        if matches!(kind.as_str(), "url-test" | "fallback" | "load-balance") {
            if let Some(raw_url) = group.get("url").and_then(Value::as_str).map(str::trim)
                && !raw_url.is_empty()
            {
                if is_valid_probe_url(raw_url) {
                    options.insert("url".to_owned(), json!(raw_url));
                } else {
                    warnings.push(format!("group {name:?}: ignored invalid probe url"));
                }
            }
            if let Some(raw_interval) = group.get("interval").filter(|v| is_set(v)) {
                if let Some(mapped) = parse_group_interval_value(raw_interval) {
                    options.insert("interval".to_owned(), mapped);
                } else {
                    warnings.push(format!("group {name:?}: ignored invalid interval"));
                }
            }
            if let Some(raw_timeout) = group.get("timeout").filter(|v| is_set(v)) {
                let parsed_timeout = match raw_timeout {
                    Value::Number(n) => n.as_u64(),
                    Value::String(s) => s.trim().parse::<u64>().ok(),
                    _ => None,
                };
                if let Some(ms) = parsed_timeout.filter(|&ms| (1..=60_000).contains(&ms)) {
                    options.insert("timeout".to_owned(), json!(ms));
                } else {
                    warnings.push(format!("group {name:?}: ignored invalid timeout"));
                }
            }
            if let Some(lazy) = yaml_bool(group.get("lazy")) {
                options.insert("lazy-tester".to_owned(), json!(lazy));
            }
            if let Some(raw_exp) = group.get("expected-status").and_then(scalar_as_string) {
                let trimmed = raw_exp.trim();
                if !trimmed.is_empty() {
                    if is_valid_expected_status(trimmed) {
                        options.insert("expected-status".to_owned(), json!(trimmed));
                    } else {
                        warnings.push(format!(
                            "group {name:?}: ignored invalid expected-status {trimmed:?}"
                        ));
                    }
                }
            }
            if let Some(raw_mft) = group.get("max-failed-times").filter(|v| is_set(v)) {
                let parsed_mft = match raw_mft {
                    Value::Number(n) => n.as_u64(),
                    Value::String(s) => s.trim().parse::<u64>().ok(),
                    _ => None,
                };
                if let Some(n) = parsed_mft.filter(|&n| (1..=1_000).contains(&n)) {
                    options.insert("max-failed-times".to_owned(), json!(n));
                } else {
                    warnings.push(format!("group {name:?}: ignored invalid max-failed-times"));
                }
            }
        }
        if kind == "url-test"
            && let Some(tol) = yaml_u16(group.get("tolerance"))
        {
            options.insert("tolerance".to_owned(), json!(tol));
        }
        if kind == "load-balance" {
            let mut effective_strategy = "round-robin";
            if let Some(raw_strat) = group.get("strategy").and_then(Value::as_str).map(str::trim)
                && !raw_strat.is_empty()
            {
                let lower = raw_strat.to_ascii_lowercase();
                if matches!(
                    lower.as_str(),
                    "round-robin" | "consistent-hashing" | "sticky-sessions"
                ) {
                    effective_strategy = match lower.as_str() {
                        "consistent-hashing" => "consistent-hashing",
                        "sticky-sessions" => "sticky-sessions",
                        _ => "round-robin",
                    };
                    options.insert("strategy".to_owned(), json!(effective_strategy));
                } else {
                    warnings.push(format!(
                        "group {name:?}: unknown load-balance strategy {raw_strat:?}; defaulting to round-robin"
                    ));
                }
            }
            if let Some(raw_hk) = group.get("hash-key").and_then(Value::as_str).map(str::trim)
                && !raw_hk.is_empty()
            {
                if raw_hk.eq_ignore_ascii_case("in-user") {
                    if effective_strategy == "round-robin" {
                        warnings.push(format!(
                            "group {name:?}: ignored hash-key on round-robin load-balance group"
                        ));
                    } else {
                        options.insert("hash-key".to_owned(), json!("in-user"));
                    }
                } else {
                    warnings.push(format!(
                        "group {name:?}: ignored unknown hash-key {raw_hk:?}"
                    ));
                }
            }
        }

        let mut members = Vec::new();
        let mut seen_members = HashSet::new();
        if let Some(list) = group.get("proxies").and_then(Value::as_array) {
            for member in list {
                if let Some(m) = member.as_str().map(str::trim).filter(|s| !s.is_empty())
                    && seen_members.insert(m.to_owned())
                {
                    members.push(m.to_owned());
                }
            }
        }
        let include_all = yaml_bool(group.get("include-all")).unwrap_or(false)
            || yaml_bool(group.get("include-all-proxies")).unwrap_or(false);
        if include_all {
            let filters = compile_mihomo_filters(
                name,
                "filter",
                group.get("filter").and_then(Value::as_str),
                warnings,
            );
            let exclude_filters = compile_mihomo_filters(
                name,
                "exclude-filter",
                group.get("exclude-filter").and_then(Value::as_str),
                warnings,
            );
            let exclude_types: HashSet<String> = group
                .get("exclude-type")
                .and_then(Value::as_str)
                .into_iter()
                .flat_map(|s| s.split('|'))
                .map(normalize_proxy_type)
                .filter(|s| !s.is_empty())
                .collect();
            for (proxy_name, proxy_kind) in converted_proxies {
                if exclude_types.contains(proxy_kind) {
                    continue;
                }
                if let Some(ref res) = filters
                    && !res.iter().any(|re| re.is_match(proxy_name))
                {
                    continue;
                }
                if let Some(ref res) = exclude_filters
                    && res.iter().any(|re| re.is_match(proxy_name))
                {
                    continue;
                }
                if seen_members.insert(proxy_name.clone()) {
                    members.push(proxy_name.clone());
                }
            }
        }
        parsed.push(ConvertedGroup {
            name: name.to_owned(),
            kind,
            hidden,
            icon,
            switch_behavior,
            options,
            proxies: members,
        });
    }

    // Iteratively prune dangling references and empty groups to a fixed point.
    loop {
        let active_groups: HashSet<String> = parsed.iter().map(|g| g.name.clone()).collect();
        let before = parsed.len();
        let mut changed = false;
        for group in &mut parsed {
            let prev_len = group.proxies.len();
            if group.kind == "dialer" {
                group.proxies.retain(|m| concrete_dialer_nodes.contains(m));
            } else {
                group.proxies.retain(|m| {
                    valid_outbounds.contains(m) || (active_groups.contains(m) && m != &group.name)
                });
            }
            if group.proxies.len() != prev_len {
                changed = true;
            }
        }
        parsed.retain(|g| !g.proxies.is_empty());
        if parsed.len() == before && !changed {
            break;
        }
    }

    parsed
        .into_iter()
        .map(|g| {
            let mut obj = Map::new();
            obj.insert("name".to_owned(), json!(g.name));
            obj.insert("type".to_owned(), json!(g.kind));
            obj.insert("proxies".to_owned(), json!(g.proxies));
            if let Some(hidden) = g.hidden {
                obj.insert("hide-and-seek".to_owned(), json!(hidden));
            }
            if let Some(icon) = g.icon {
                obj.insert("icon".to_owned(), json!(icon));
            }
            if let Some(sb) = g.switch_behavior {
                obj.insert("switch-behavior".to_owned(), json!(sb));
            }
            obj.extend(g.options);
            Value::Object(obj)
        })
        .collect()
}

fn convert_rules(
    value: Option<&Value>,
    valid_targets: &HashSet<String>,
    work_dir: Option<&Path>,
    warnings: &Warnings,
) -> Vec<Value> {
    let Some(items) = value.and_then(Value::as_array) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for item in items {
        let Some(raw) = item.as_str().map(str::trim).filter(|s| !s.is_empty()) else {
            continue;
        };
        if let Some(converted) = convert_one_rule(raw, valid_targets, work_dir, warnings) {
            out.push(Value::String(converted));
        }
    }
    out
}

fn convert_one_rule(
    raw: &str,
    valid_targets: &HashSet<String>,
    work_dir: Option<&Path>,
    warnings: &Warnings,
) -> Option<String> {
    let (kind_raw, rest) = raw.split_once(',')?;
    let kind = kind_raw.trim().to_ascii_uppercase();
    let supported = matches!(
        kind.as_str(),
        "MATCH"
            | "DOMAIN"
            | "DOMAIN-SUFFIX"
            | "DOMAIN-KEYWORD"
            | "DOMAIN-REGEX"
            | "DOMAIN-WILDCARD"
            | "IP-SUFFIX"
            | "SRC-IP-SUFFIX"
            | "IP-CIDR"
            | "IP-CIDR6"
            | "SRC-IP-CIDR"
            | "SRC-IP-CIDR6"
            | "GEOIP"
            | "SRC-GEOIP"
            | "GEOSITE"
            | "DST-PORT"
            | "SRC-PORT"
            | "NETWORK"
            | "IN-NAME"
            | "IN-USER"
            | "IN-USER-ID"
            | "UID"
            | "PROCESS-NAME"
            | "PROCESS-PATH"
            | "PROCESS-NAME-REGEX"
            | "PROCESS-PATH-REGEX"
            | "AND"
            | "OR"
            | "NOT"
            | "RULE-SET"
            | "LUA"
    );
    if !supported {
        warnings.push(format!("rule skipped: unsupported type {kind}"));
        return None;
    }

    if kind == "MATCH" {
        let target =
            normalize_rule_target(rest.split(',').next()?.trim(), valid_targets, warnings)?;
        return Some(format!("MATCH,{target}"));
    }

    let mut tail_opts = Vec::new();
    let mut source = false;
    let mut tail = rest.trim();
    let supports_no_resolve = matches!(
        kind.as_str(),
        "IP-CIDR"
            | "IP-CIDR6"
            | "SRC-IP-CIDR"
            | "SRC-IP-CIDR6"
            | "IP-SUFFIX"
            | "SRC-IP-SUFFIX"
            | "GEOIP"
            | "SRC-GEOIP"
            | "RULE-SET"
            | "AND"
            | "OR"
            | "NOT"
    );
    let supports_src = matches!(
        kind.as_str(),
        "IP-CIDR" | "IP-CIDR6" | "SRC-IP-CIDR" | "SRC-IP-CIDR6" | "GEOIP" | "SRC-GEOIP"
    );
    while let Some((head, last)) = tail.rsplit_once(',') {
        let last_trimmed = last.trim();
        let lower = last_trimmed.to_ascii_lowercase();
        if lower == "no-resolve" {
            if supports_no_resolve {
                tail_opts.push(last_trimmed);
            }
            tail = head;
        } else if lower == "src" {
            source |= supports_src;
            tail = head;
        } else {
            break;
        }
    }
    let (payload, target_raw) = tail.rsplit_once(',')?;
    let payload = payload.trim();
    if payload.is_empty() {
        return None;
    }
    if kind == "RULE-SET" {
        let present = work_dir.is_some_and(|dir| dir.join(payload).is_file());
        if !present {
            warnings.push(format!("RULE-SET {payload:?} skipped: no local file"));
            return None;
        }
    } else if kind == "LUA" {
        let parts: Vec<&str> = payload.split(',').map(str::trim).collect();
        let lua_rel = match parts.as_slice() {
            [file] if !file.is_empty() => *file,
            [file, "uid" | "process"] if !file.is_empty() => *file,
            _ => {
                warnings.push("malformed LUA rule skipped".to_owned());
                return None;
            }
        };
        let present = work_dir.is_some_and(|dir| {
            let Ok(canonical_root) = dir.canonicalize() else {
                return false;
            };
            let Ok(canonical_file) = canonical_root.join(lua_rel).canonicalize() else {
                return false;
            };
            canonical_file.starts_with(&canonical_root) && canonical_file.is_file()
        });
        if !present {
            warnings.push(format!("LUA rule skipped: no local script {lua_rel:?}"));
            return None;
        }
    }
    let target = normalize_rule_target(target_raw.trim(), valid_targets, warnings)?;
    let kind = match kind.as_str() {
        "IP-CIDR" | "IP-CIDR6" | "GEOIP" if source => format!("SRC-{kind}"),
        "IP-CIDR" | "IP-CIDR6" | "GEOIP" => format!("DST-{kind}"),
        "AND" | "OR" | "NOT" => return convert_logic(&kind, payload, target, &tail_opts),
        _ => kind,
    };
    tail_opts.reverse();
    if tail_opts.is_empty() {
        Some(format!("{kind},{payload},{target}"))
    } else {
        Some(format!("{kind},{payload},{target},{}", tail_opts.join(",")))
    }
}

/// Clash uses other names for some conditions inside a logical rule.
fn convert_logic(kind: &str, payload: &str, target: &str, options: &[&str]) -> Option<String> {
    let mut out = String::with_capacity(payload.len() + 16);
    let mut rest = payload;
    while let Some(start) = rest.find('(') {
        let (head, tail) = rest.split_at(start + 1);
        out.push_str(head);
        let name = tail.split(',').next().unwrap_or_default().trim();
        if matches!(
            name.to_ascii_uppercase().as_str(),
            "IP-CIDR" | "IP-CIDR6" | "GEOIP"
        ) {
            let end = tail.find(')').unwrap_or(tail.len());
            let condition = tail[..end].trim();
            let without_src = condition
                .split(',')
                .filter(|part| !part.trim().eq_ignore_ascii_case("src"));
            let without_src: Vec<_> = without_src.collect();
            let source = without_src.len() != condition.split(',').count();
            out.push_str(if source { "SRC-" } else { "DST-" });
            out.push_str(&without_src.join(","));
            rest = &tail[end..];
        } else {
            rest = tail;
        }
    }
    out.push_str(rest);
    out.insert_str(0, &format!("{kind},"));
    out.push(',');
    out.push_str(target);
    for option in options.iter().rev() {
        out.push(',');
        out.push_str(option);
    }
    Some(out)
}

fn normalize_rule_target<'a>(
    raw: &'a str,
    valid_targets: &'a HashSet<String>,
    warnings: &Warnings,
) -> Option<&'a str> {
    if valid_targets.contains(raw) {
        return Some(raw);
    }
    match raw.to_ascii_uppercase().as_str() {
        "REJECT-DROP" => Some("REJECT"),
        "COMPATIBLE" => Some("DIRECT"),
        "PASS" => None,
        _ => {
            warnings.push(format!("rule skipped: target {raw:?} does not exist"));
            None
        }
    }
}

fn convert_dns(clash: &Map<String, Value>, opts: &Options) -> Result<Map<String, Value>> {
    let clash_dns = clash.get("dns").and_then(Value::as_object);
    let mut dns = Map::new();

    let enable = clash_dns
        .and_then(|d| yaml_bool(d.get("enable")))
        .unwrap_or(opts.defaults);
    if opts.vpn && !opts.defaults && !enable {
        bail!("VPN needs enabled DNS and nameservers; enable compatibility defaults or supply DNS");
    }
    let enable = if opts.vpn && opts.defaults {
        true
    } else {
        enable
    };
    dns.insert("enable".to_owned(), json!(enable));
    dns.insert("mode".to_owned(), json!("fake-ip"));

    let ipv6 = if !opts.ipv6 {
        false
    } else {
        clash_dns
            .and_then(|d| yaml_bool(d.get("ipv6")))
            .or_else(|| yaml_bool(clash.get("ipv6")))
            .unwrap_or(true)
    };
    dns.insert("ipv6".to_owned(), json!(ipv6));
    dns.insert("hijack-dns".to_owned(), json!(opts.dns_hijack));

    if let Some(raw_listen) = clash_dns
        .and_then(|d| d.get("listen"))
        .and_then(Value::as_str)
    {
        let trimmed = raw_listen.trim();
        let parsed = if let Some(port) = trimmed.strip_prefix(':') {
            format!("127.0.0.1:{port}").parse::<SocketAddr>().ok()
        } else {
            trimmed.parse::<SocketAddr>().ok()
        };
        if let Some(mut addr) = parsed {
            if opts.vpn && addr.port() > 0 && addr.port() < 1024 {
                addr.set_port(1053);
            }
            if addr.port() != 0 {
                dns.insert("listen".to_owned(), json!(addr.to_string()));
            }
        }
    }
    if !dns.contains_key("listen") {
        dns.insert("listen".to_owned(), json!(DEFAULT_DNS_LISTEN));
    }

    let mut fake_ip = Map::new();
    if let Some(range) = clash_dns
        .and_then(|d| d.get("fake-ip-range"))
        .and_then(Value::as_str)
        && let Some(cidr) = normalize_ipv4_cidr(range)
    {
        fake_ip.insert("ipv4-range".to_owned(), json!([cidr]));
    }
    if !ipv6 {
        fake_ip.insert("ipv6-range".to_owned(), json!([]));
    }
    if !fake_ip.is_empty() {
        dns.insert("fake-ip".to_owned(), Value::Object(fake_ip));
    }

    if let Some(filter) = clash_dns
        .and_then(|d| d.get("fake-ip-filter"))
        .and_then(Value::as_array)
    {
        let items: Vec<Value> = filter
            .iter()
            .filter_map(Value::as_str)
            .filter_map(convert_fake_ip_filter_entry)
            .filter(|entry| is_valid_fake_ip_filter_entry(entry))
            .map(|entry| json!(entry))
            .collect();
        if !items.is_empty() {
            dns.insert("fake-ip-filter".to_owned(), Value::Array(items));
        }
    }

    let base_ns = convert_nameservers(clash_dns.and_then(|d| d.get("default-nameserver")), true);

    let mut ns = convert_nameservers(clash_dns.and_then(|d| d.get("direct-nameserver")), false);
    if ns.is_empty() {
        ns = convert_nameservers(clash_dns.and_then(|d| d.get("nameserver")), false);
    }
    if ns.is_empty() && opts.defaults {
        ns = vec![
            json!("https://1.1.1.1/dns-query"),
            json!("https://dns.google/dns-query"),
        ];
    }
    if opts.vpn && ns.is_empty() {
        bail!("VPN needs enabled DNS and ns; enable compatibility defaults or supply DNS");
    }
    if !ns.is_empty() {
        dns.insert("ns".to_owned(), Value::Array(ns));
    }
    if !base_ns.is_empty() {
        dns.insert("base-ns".to_owned(), Value::Array(base_ns));
    } else if opts.defaults && convert_nameservers(dns.get("ns"), true).is_empty() {
        // `base-ns` defaults to `ns`, which needs a server that is not a hostname.
        dns.insert("base-ns".to_owned(), json!(["1.1.1.1", "8.8.8.8"]));
    }

    let mut proxy_ns = convert_nameservers(
        clash_dns.and_then(|d| d.get("proxy-server-nameserver")),
        false,
    );
    if proxy_ns.is_empty() {
        proxy_ns = convert_nameservers(clash_dns.and_then(|d| d.get("proxy-ns")), false);
    }
    if !proxy_ns.is_empty() {
        dns.insert("proxy-ns".to_owned(), Value::Array(proxy_ns));
    }

    if let Some(clash_hosts) = clash.get("hosts").and_then(Value::as_object) {
        let mut entries = Map::new();
        for (host, val) in clash_hosts {
            let clean = host.trim().trim_end_matches('.');
            if clean.is_empty()
                || clean.contains('*')
                || clean.contains('+')
                || clean.parse::<IpAddr>().is_ok()
            {
                continue;
            }
            match val {
                Value::String(s) => {
                    if let Ok(ip) = s.trim().parse::<IpAddr>() {
                        entries.insert(clean.to_owned(), json!(ip.to_string()));
                    }
                }
                Value::Array(arr) => {
                    let ips: Vec<Value> = arr
                        .iter()
                        .filter_map(|v| v.as_str()?.trim().parse::<IpAddr>().ok())
                        .map(|ip| json!(ip.to_string()))
                        .collect();
                    if !ips.is_empty() {
                        entries.insert(clean.to_owned(), Value::Array(ips));
                    }
                }
                _ => {}
            }
        }
        if !entries.is_empty() {
            dns.insert(
                "hosts".to_owned(),
                json!({ "enable": true, "use-config": true, "entries": entries }),
            );
        }
    }

    Ok(dns)
}

fn normalize_ipv4_cidr(raw: &str) -> Option<String> {
    let (ip_str, prefix_str) = raw.trim().split_once('/')?;
    let ip: Ipv4Addr = ip_str.parse().ok()?;
    let prefix: u32 = prefix_str.parse().ok()?;
    if prefix > 30 {
        return None;
    }
    let mask = if prefix == 0 {
        0u32
    } else {
        !0u32 << (32 - prefix)
    };
    let network = Ipv4Addr::from(u32::from(ip) & mask);
    Some(format!("{network}/{prefix}"))
}

/// The DNS servers that the core supports. With `ip_only`, those that are not hostnames.
pub fn convert_nameservers(value: Option<&Value>, ip_only: bool) -> Vec<Value> {
    let Some(items) = value.and_then(Value::as_array) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for item in items {
        let Some(raw) = item.as_str() else {
            continue;
        };
        let stripped = raw.split('#').next().unwrap_or(raw).trim();
        if stripped.is_empty() {
            continue;
        }
        let normalized = if stripped.eq_ignore_ascii_case("dhcp://system") {
            "system"
        } else {
            stripped
        };
        if normalized.eq_ignore_ascii_case("system") || normalized.eq_ignore_ascii_case("local") {
            out.push(json!("system"));
            continue;
        }
        if !normalized.contains("://") {
            let valid = normalized.parse::<IpAddr>().is_ok()
                || normalized
                    .parse::<SocketAddr>()
                    .is_ok_and(|a| a.port() != 0);
            if valid {
                out.push(json!(normalized));
            }
            continue;
        }
        if let Ok(mut url) = url::Url::parse(normalized)
            && matches!(
                url.scheme(),
                "udp" | "tcp" | "tls" | "quic" | "https" | "http"
            )
            && url.has_host()
            && url.username().is_empty()
            && url.password().is_none()
            && (!ip_only
                || url
                    .host_str()
                    .is_some_and(|h| h.trim_matches(['[', ']']).parse::<IpAddr>().is_ok()))
        {
            let _ = crate::strip_dns_url_ca_file(&mut url);
            out.push(json!(url.as_str().trim_end_matches('?')));
        }
    }
    out
}

fn convert_fake_ip_filter_entry(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let pattern = if trimmed.contains(',') {
        let parts: Vec<&str> = trimmed.split(',').map(str::trim).collect();
        if parts.len() != 3 || !parts[2].eq_ignore_ascii_case("real-ip") {
            return None;
        }
        match parts[0].to_ascii_uppercase().as_str() {
            "DOMAIN" | "DOMAIN-WILDCARD" => parts[1].to_owned(),
            "DOMAIN-SUFFIX" => format!("+.{}", parts[1].trim_start_matches('.')),
            _ => return None,
        }
    } else if let Some(rest) = trimmed.strip_prefix('.') {
        format!("+.{rest}")
    } else {
        trimmed.to_owned()
    };
    Some(pattern)
}

fn convert_sniffer(value: Option<&Value>) -> Option<Map<String, Value>> {
    let src = value.and_then(Value::as_object)?;
    let mut dst = Map::new();
    for (src_key, dst_key) in [
        ("enable", "enable"),
        ("parse-pure-ip", "parse-pure-ip"),
        ("force-dns-mapping", "force-dns-mapping"),
        ("override-destination", "override-dest"),
    ] {
        if let Some(b) = yaml_bool(src.get(src_key)) {
            dst.insert(dst_key.to_owned(), json!(b));
        }
    }
    if let Some(timeout) = src.get("timeout").and_then(Value::as_u64) {
        dst.insert("timeout".to_owned(), json!(timeout));
    }
    for key in [
        "force-domain",
        "skip-domain",
        "skip-src-address",
        "skip-dst-address",
    ] {
        if let Some(arr) = src.get(key).and_then(Value::as_array) {
            let items: Vec<Value> = arr
                .iter()
                .filter_map(|v| v.as_str().map(|s| json!(s)))
                .collect();
            if !items.is_empty() {
                dst.insert(key.to_owned(), Value::Array(items));
            }
        }
    }
    if let Some(protocols) = src.get("sniff").and_then(Value::as_object) {
        let mut mapped = Map::new();
        for (proto, cfg) in protocols {
            let key = proto.to_ascii_lowercase();
            if !matches!(key.as_str(), "http" | "tls" | "quic") {
                continue;
            }
            let Some(cfg_obj) = cfg.as_object() else {
                continue;
            };
            let mut proto_dst = Map::new();
            if let Some(ports) = cfg_obj.get("ports").and_then(Value::as_array) {
                let clean_ports: Vec<Value> = ports
                    .iter()
                    .filter(|p| p.is_u64() || p.is_string())
                    .cloned()
                    .collect();
                if !clean_ports.is_empty() {
                    proto_dst.insert("ports".to_owned(), Value::Array(clean_ports));
                }
            }
            if let Some(ov) = yaml_bool(cfg_obj.get("override-destination")) {
                proto_dst.insert("override-dest".to_owned(), json!(ov));
            }
            mapped.insert(key, Value::Object(proto_dst));
        }
        if !mapped.is_empty() {
            dst.insert("sniff".to_owned(), Value::Object(mapped));
        }
    }
    Some(dst)
}

fn is_valid_clash_update_url(raw: &str) -> bool {
    let Ok(url) = url::Url::parse(raw) else {
        return false;
    };
    if !url.username().is_empty() || url.password().is_some() {
        return false;
    }
    url.host_str().is_some_and(|h| !h.is_empty()) && url.scheme() == "https"
}

/// Mirrors the checks of `calibox_config::BindAddresses`.
fn is_valid_bind_address(value: &Value) -> bool {
    let items: Vec<&Value> = match value {
        Value::Array(items) => items.iter().collect(),
        other => vec![other],
    };
    let (mut v4, mut v6) = (0, 0);
    for item in &items {
        let Some(ip) = item.as_str().and_then(|s| s.trim().parse::<IpAddr>().ok()) else {
            return false;
        };
        if ip.is_unspecified() || ip.is_multicast() {
            return false;
        }
        match ip {
            IpAddr::V4(_) => v4 += 1,
            IpAddr::V6(ip) if ip.to_ipv4_mapped().is_none() => v6 += 1,
            IpAddr::V6(_) => return false,
        }
    }
    !items.is_empty() && v4 <= 1 && v6 <= 1
}

/// Mirrors `calibox_dns::is_valid_fake_ip_filter_entry`.
fn is_valid_fake_ip_filter_entry(pattern: &str) -> bool {
    let rule = pattern.strip_suffix('.').unwrap_or(pattern);
    let name = rule.strip_prefix("+.").unwrap_or(rule);
    name.len() <= 253
        && name.parse::<IpAddr>().is_err()
        && name.split('.').all(|label| {
            label == "*"
                || (1..=63).contains(&label.len())
                    && !label.starts_with('-')
                    && !label.ends_with('-')
                    && label
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn converts_clash_rule_names() {
        let targets = HashSet::from(["DIRECT".to_owned()]);
        for (clash, own) in [
            ("GEOIP,CN,DIRECT", "DST-GEOIP,CN,DIRECT"),
            (
                "IP-CIDR6,fd00::/8,DIRECT,no-resolve",
                "DST-IP-CIDR6,fd00::/8,DIRECT,no-resolve",
            ),
            (
                "IP-CIDR,10.0.0.0/8,DIRECT,src",
                "SRC-IP-CIDR,10.0.0.0/8,DIRECT",
            ),
            ("SRC-GEOIP,CN,DIRECT", "SRC-GEOIP,CN,DIRECT"),
            (
                "AND,((IP-CIDR,10.0.0.0/8,src),(NOT,((GEOIP,CN,no-resolve))),(NETWORK,TCP)),DIRECT",
                "AND,((SRC-IP-CIDR,10.0.0.0/8),(NOT,((DST-GEOIP,CN,no-resolve))),(NETWORK,TCP)),DIRECT",
            ),
        ] {
            assert_eq!(
                convert_one_rule(clash, &targets, None, &Warnings::default()).as_deref(),
                Some(own)
            );
        }
    }

    #[test]
    fn converts_singbox_and_clash_anytls_outbounds() {
        let sb = r#"{
            "outbounds": [
                {
                    "type": "anytls",
                    "tag": "anytls-out",
                    "server": "edge.example.com",
                    "server_port": 443,
                    "password": "test-secret-password",
                    "idle_session_check_interval": "45s",
                    "idle_session_timeout": "1m",
                    "min_idle_session": 2,
                    "client_metadata": "custom/1.0",
                    "tcp_fast_open": true,
                    "tls": {
                        "enabled": true,
                        "server_name": "sni.example.com",
                        "alpn": ["h2", "http/1.1"],
                        "insecure": true
                    }
                },
                {
                    "type": "anytls",
                    "tag": "anytls-tfo-auto",
                    "server": "edge2.example.com",
                    "server_port": 443,
                    "password": "test-secret-password",
                    "tcp_fast_open": "auto",
                    "tls": {
                        "enabled": true,
                        "insecure": true
                    }
                }
            ]
        }"#;
        let converted = crate::convert(sb, None, &Options::default()).unwrap();
        assert_eq!(converted.format, crate::Format::SingBox);
        assert!(converted.warnings.is_empty(), "{:?}", converted.warnings);
        let out = &converted.config["outbounds"][0];
        assert_eq!(out["type"], json!("anytls"));
        assert_eq!(out["server"], json!("edge.example.com"));
        assert_eq!(out["port"], json!(443));
        assert_eq!(out["password"], json!("test-secret-password"));
        assert_eq!(out["tfo"], json!(true));
        assert_eq!(out["idle-session-check-interval"], json!(45));
        assert_eq!(out["idle-session-timeout"], json!(60));
        assert_eq!(out["min-idle-session"], json!(2));
        assert_eq!(out["client-metadata"], json!("custom/1.0"));
        assert_eq!(out["tls"]["server-name"], json!("sni.example.com"));
        assert_eq!(out["tls"]["alpn"], json!(["h2", "http/1.1"]));
        assert_eq!(out["tls"]["disable-cert-verify"], json!(true));
        assert_eq!(converted.config["outbounds"][1]["tfo"], json!("auto"));

        let clash_yaml = r#"
proxies:
  - name: anytls-clash
    type: anytls
    server: 198.51.100.10
    port: 8443
    password: test-clash-secret
    sni: cover.example.com
    alpn: [h2]
    skip-cert-verify: false
    fingerprint: "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
    udp: true
    tfo: true
    min-idle-session: 3
    idle-session-timeout: 40
    disable-reuse: true
  - name: anytls-clash-auto
    type: anytls
    server: 198.51.100.11
    port: 8443
    password: test-clash-secret
    tfo: auto
"#;
        let clash_conv = crate::convert(clash_yaml, None, &Options::default()).unwrap();
        assert_eq!(clash_conv.format, crate::Format::Clash);
        assert!(clash_conv.warnings.is_empty(), "{:?}", clash_conv.warnings);
        let node = &clash_conv.config["outbounds"][0];
        assert_eq!(node["type"], json!("anytls"));
        assert_eq!(node["allow-udp"], json!(true));
        assert_eq!(node["tfo"], json!(true));
        assert_eq!(node["min-idle-session"], json!(3));
        assert_eq!(node["idle-session-timeout"], json!(40));
        assert_eq!(node["disable-reuse"], json!(true));
        assert_eq!(node["tls"]["server-name"], json!("cover.example.com"));
        assert_eq!(
            node["tls"]["pin-sha256"],
            json!("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef")
        );
        assert_eq!(clash_conv.config["outbounds"][1]["tfo"], json!("auto"));
    }

    #[test]
    fn hy2_behind_a_dialer_proxy_loses_its_hop_ports() {
        let clash_yaml = r#"
proxies:
  - name: transit
    type: socks5
    server: 192.0.2.1
    port: 1080
    udp: true
  - name: hy2-hop
    type: hysteria2
    server: hy2.example.com
    port: 443
    ports: 20000-20010
    password: secret
    dialer-proxy: transit
  - name: hy2-fixed
    type: hysteria2
    server: hy2.example.com
    port: 443
    password: secret
    dialer-proxy: transit
"#;
        let conv = crate::convert(clash_yaml, None, &Options::default()).unwrap();
        let outbounds = conv.config["outbounds"].as_array().unwrap();
        let hop = outbounds.iter().find(|n| n["name"] == "hy2-hop").unwrap();
        assert_eq!(hop["dialer-proxy"], json!("transit"));
        assert!(hop["ext"].get("hop-ports").is_none());
        let fixed = outbounds.iter().find(|n| n["name"] == "hy2-fixed").unwrap();
        assert_eq!(fixed["dialer-proxy"], json!("transit"));
    }

    #[test]
    fn converts_singbox_and_clash_tuic_outbounds() {
        let sb = r#"{
            "outbounds": [
                {
                    "type": "tuic",
                    "tag": "tuic-out",
                    "server": "tuic.example.com",
                    "server_port": 8443,
                    "uuid": "00000000-0000-0000-0000-000000000001",
                    "password": "tuic-secret",
                    "congestion_control": "bbr",
                    "udp_relay_mode": "quic",
                    "zero_rtt_handshake": true,
                    "heartbeat": "5s",
                    "tls": {
                        "enabled": true,
                        "server_name": "sni.example.com",
                        "insecure": true
                    }
                }
            ]
        }"#;
        let converted = crate::convert(sb, None, &Options::default()).unwrap();
        assert_eq!(converted.format, crate::Format::SingBox);
        let out = &converted.config["outbounds"][0];
        assert_eq!(out["type"], json!("tuic"));
        assert_eq!(out["server"], json!("tuic.example.com"));
        assert_eq!(out["port"], json!(8443));
        assert_eq!(out["uuid"], json!("00000000-0000-0000-0000-000000000001"));
        assert_eq!(out["password"], json!("tuic-secret"));
        assert_eq!(out["congestion-control"], json!("bbr"));
        assert_eq!(out["udp-relay-mode"], json!("quic"));
        assert_eq!(out["zero-rtt-handshake"], json!(true));
        assert_eq!(out["heartbeat"], json!("5s"));
        assert!(out["tls"].get("alpn").is_none());
        assert_eq!(out["tls"]["server-name"], json!("sni.example.com"));
        assert_eq!(out["tls"]["disable-cert-verify"], json!(true));

        let clash_yaml = r#"
proxies:
  - name: tuic-clash
    type: tuic
    server: tuic.example.com
    ip: 198.51.100.20
    port: 443
    uuid: 00000000-0000-0000-0000-000000000002
    congestion-controller: new-reno
    udp-relay-mode: native
    udp-over-stream: true
    udp-over-stream-version: 1
    reduce-rtt: true
    heartbeat-interval: 8000
  - name: tuic-no-alpn
    type: tuic
    server: tuic2.example.com
    port: 443
    uuid: 00000000-0000-0000-0000-000000000003
    alpn: []
"#;
        let clash_conv = crate::convert(clash_yaml, None, &Options::default()).unwrap();
        assert_eq!(clash_conv.format, crate::Format::Clash);
        let node = &clash_conv.config["outbounds"][0];
        assert_eq!(node["type"], json!("tuic"));
        assert_eq!(node["server"], json!("198.51.100.20"));
        assert_eq!(node["tls"]["server-name"], json!("tuic.example.com"));
        assert_eq!(node["tls"]["alpn"], json!(["h3"]));
        assert_eq!(node["congestion-control"], json!("new_reno"));
        assert_eq!(node["udp-over-stream"], json!(true));
        assert_eq!(node["udp-over-stream-version"], json!(1));
        assert!(node.get("udp-relay-mode").is_none());
        assert_eq!(node["zero-rtt-handshake"], json!(true));
        assert_eq!(node["heartbeat"], json!("8000ms"));

        let node2 = &clash_conv.config["outbounds"][1];
        assert!(node2["tls"].get("alpn").is_none());
    }

    #[test]
    fn converts_singbox_clash_and_uri_naive_outbounds() {
        let sb = r#"{
            "outbounds": [
                {
                    "type": "naive",
                    "tag": "naive-sb",
                    "server": "naive.example.com",
                    "server_port": 443,
                    "username": "alice",
                    "password": "secret-password",
                    "insecure_concurrency": 2,
                    "quic": true,
                    "quic_congestion_control": "bbr2",
                    "extra_headers": {
                        "User-Agent": "Chrome/132.0",
                        "X-Custom": ["v1", "v2"]
                    },
                    "udp_over_tcp": {
                        "enabled": true,
                        "version": 2
                    },
                    "tls": {
                        "enabled": true,
                        "server_name": "cdn.example.com",
                        "disable_sni": false
                    }
                }
            ]
        }"#;
        let sb_conv = crate::convert(sb, None, &Options::default()).unwrap();
        assert_eq!(sb_conv.format, crate::Format::SingBox);
        let out = &sb_conv.config["outbounds"][0];
        assert_eq!(out["type"], json!("naive"));
        assert_eq!(out["server"], json!("naive.example.com"));
        assert_eq!(out["port"], json!(443));
        assert_eq!(out["username"], json!("alice"));
        assert_eq!(out["password"], json!("secret-password"));
        assert_eq!(out["insecure-concurrency"], json!(2));
        assert_eq!(out["quic"], json!(true));
        assert_eq!(out["quic-congestion-control"], json!("bbr"));
        assert_eq!(out["udp-over-tcp"], json!(true));
        assert_eq!(out["udp-over-tcp-version"], json!(2));
        assert_eq!(out["extra-headers"]["User-Agent"], json!("Chrome/132.0"));
        assert_eq!(out["extra-headers"]["X-Custom"], json!("v1"));
        assert_eq!(out["tls"]["server-name"], json!("cdn.example.com"));

        let clash_yaml = r#"
proxies:
  - name: naive-clash
    type: naive
    server: naive.example.com
    ip: 198.51.100.42
    port: 8443
    username: bob
    password: pw2
    quic: false
    padding: true
    insecure-concurrency: 3
    udp: true
    tfo: true
    extra-headers:
      X-Tag: hello
"#;
        let clash_conv = crate::convert(clash_yaml, None, &Options::default()).unwrap();
        assert_eq!(clash_conv.format, crate::Format::Clash);
        let cnode = &clash_conv.config["outbounds"][0];
        assert_eq!(cnode["type"], json!("naive"));
        assert_eq!(cnode["server"], json!("198.51.100.42"));
        assert_eq!(cnode["port"], json!(8443));
        assert_eq!(cnode["username"], json!("bob"));
        assert_eq!(cnode["password"], json!("pw2"));
        assert_eq!(cnode["padding"], json!(true));
        assert_eq!(cnode["insecure-concurrency"], json!(3));
        assert_eq!(cnode["allow-udp"], json!(true));
        assert_eq!(cnode["tfo"], json!(true));
        assert_eq!(cnode["tls"]["server-name"], json!("naive.example.com"));

        let links = "naive+https://user1:p%40ss@h2.example.com:443?padding=true&sni=front.example.com&insecure-concurrency=2#H2-Node\n\
                     naive+quic://user2:pw2@[2001:db8::1]:8443?congestion-control=bbr&padding=false#H3-Node";
        let link_conv = crate::convert(links, None, &Options::default()).unwrap();
        assert_eq!(link_conv.format, crate::Format::Clash);
        let l0 = &link_conv.config["outbounds"][0];
        assert_eq!(l0["name"], json!("H2-Node"));
        assert_eq!(l0["type"], json!("naive"));
        assert_eq!(l0["server"], json!("h2.example.com"));
        assert_eq!(l0["port"], json!(443));
        assert_eq!(l0["username"], json!("user1"));
        assert_eq!(l0["password"], json!("p@ss"));
        assert_eq!(l0["padding"], json!(true));
        assert_eq!(l0["insecure-concurrency"], json!(2));
        assert_eq!(l0["tls"]["server-name"], json!("front.example.com"));

        let l1 = &link_conv.config["outbounds"][1];
        assert_eq!(l1["name"], json!("H3-Node"));
        assert_eq!(l1["quic"], json!(true));
        assert_eq!(l1["server"], json!("2001:db8::1"));
        assert_eq!(l1["port"], json!(8443));
        assert_eq!(l1["quic-congestion-control"], json!("bbr"));
        assert_eq!(l1["padding"], json!(false));
    }
}
