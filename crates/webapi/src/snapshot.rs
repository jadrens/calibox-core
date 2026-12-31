//! 限制公开字段，避免运行时误传完整配置时将认证信息、节点凭据等发给面板。

use serde_json::Value;

use super::ControlError;

fn strings(value: &Value) -> bool {
    value
        .as_array()
        .is_some_and(|values| values.iter().all(Value::is_string))
}

// DoH paths and queries can contain private identifiers, and ca-file= is a local path.
fn public_nameserver(value: &Value) -> Option<Value> {
    let raw = value.as_str()?.trim();
    if raw.eq_ignore_ascii_case("local")
        || raw.eq_ignore_ascii_case("system")
        || raw.parse::<std::net::IpAddr>().is_ok()
        || raw.parse::<std::net::SocketAddr>().is_ok()
    {
        return Some(Value::String(raw.to_owned()));
    }
    let (scheme, rest) = raw.split_once("://")?;
    let scheme = scheme.to_ascii_lowercase();
    if !matches!(
        scheme.as_str(),
        "udp" | "tcp" | "tls" | "quic" | "https" | "http"
    ) {
        return None;
    }
    let authority = rest
        .split(['/', '?', '#'])
        .next()?
        .parse::<axum::http::uri::Authority>()
        .ok()?;
    if authority.as_str().contains('@') || authority.host().is_empty() {
        return None;
    }
    Some(Value::String(format!("{scheme}://{authority}")))
}

pub(super) fn configs(mut value: Value) -> Result<Value, ControlError> {
    let config = value.as_object_mut().ok_or(ControlError::Internal)?;
    config.retain(|key, value| match key.as_str() {
        "port"
        | "socks-port"
        | "mixed-port"
        | "redir-port"
        | "tproxy-port"
        | "mitm-port"
        | "routing-mark"
        | "keep-alive-interval"
        | "keep-alive-idle"
        | "persisted-overrides-count"
        | "warnings-count" => value.is_number(),
        "allow-lan"
        | "ipv6"
        | "sniffing"
        | "tcp-concurrent"
        | "unified-delay"
        | "disable-keep-alive"
        | "persist-runtime-config" => value.is_boolean(),
        "mode"
        | "log-level"
        | "interface-name"
        | "bind-address"
        | "find-process"
        | "external-controller" => value.is_string(),
        "mode-switch-behavior" => matches!(value.as_str(), Some("reset-conn" | "keep-conn")),
        "mode-list" => strings(value),
        "dns" => {
            let Some(dns) = value.as_object_mut() else {
                return false;
            };
            dns.retain(|key, value| match key.as_str() {
                "enable" | "dns-hijack" | "ipv6" => value.is_boolean(),
                "ns" | "base-ns" | "proxy-ns" | "update-ns" => {
                    let Some(servers) = value.as_array_mut() else {
                        return false;
                    };
                    *servers = servers.iter().filter_map(public_nameserver).collect();
                    true
                }
                "cache" => {
                    let Some(cache) = value.as_object_mut() else {
                        return false;
                    };
                    cache.retain(|key, value| match key.as_str() {
                        "algorithm" => {
                            matches!(value.as_str(), Some("reject" | "fifo" | "lfu" | "lru"))
                        }
                        "capacity" | "retention" | "ttl" => value.is_u64(),
                        "sliding" => value.is_boolean(),
                        _ => false,
                    });
                    true
                }
                "hosts" => {
                    let Some(hosts) = value.as_object_mut() else {
                        return false;
                    };
                    hosts.retain(|key, value| {
                        matches!(key.as_str(), "enable" | "use-system" | "use-config")
                            && value.is_boolean()
                    });
                    true
                }
                "mode" => value.is_string(),
                "fake-ip" => {
                    let Some(fake) = value.as_object_mut() else {
                        return false;
                    };
                    fake.retain(|key, value| match key.as_str() {
                        "ipv4-range" | "ipv6-range" => strings(value),
                        "mode" => matches!(value.as_str(), Some("random" | "sequential")),
                        _ => false,
                    });
                    true
                }
                "prefer" => matches!(value.as_str(), Some("ipv4" | "ipv6" | "default")),
                _ => false,
            });
            true
        }
        "tun" => {
            let Some(tun) = value.as_object_mut() else {
                return false;
            };
            tun.retain(|key, value| match key.as_str() {
                "enable"
                | "auto-route"
                | "auto-detect-interface"
                | "strict-route"
                | "auto-route-lan"
                | "endpoint-independent-nat" => value.is_boolean(),
                "device" | "stack" | "forward-icmp" => value.is_string(),
                "dns-hijack" | "addresses" | "route-exclude-address" => strings(value),
                "linux" => {
                    let Some(linux) = value.as_object_mut() else {
                        return false;
                    };
                    linux.retain(|key, value| match key.as_str() {
                        "route-mode" => matches!(
                            value.as_str(),
                            Some("black" | "white" | "contra-tun" | "all-tun")
                        ),
                        "auto-redirect" => value.is_boolean(),
                        "include-interface" | "exclude-interface" | "exclude-uid-range" => {
                            strings(value)
                        }
                        "exclude-uid" => value
                            .as_array()
                            .is_some_and(|ids| ids.iter().all(Value::is_u64)),
                        "routing-mark" | "auto-redirect-input-mark" => value.is_u64(),
                        _ => false,
                    });
                    true
                }
                "mtu" | "max-tcp-sessions" | "max-udp-sessions" => value.is_u64(),
                _ => false,
            });
            true
        }
        "stats" => {
            let Some(stats) = value.as_object_mut() else {
                return false;
            };
            stats.retain(|key, value| {
                matches!(
                    key.as_str(),
                    "persist" | "history" | "users" | "connections" | "apps"
                ) && value.is_boolean()
            });
            true
        }
        "perf" => {
            let Some(perf) = value.as_object_mut() else {
                return false;
            };
            let primitive =
                |value: &Value| value.is_string() || value.is_boolean() || value.is_number();
            perf.retain(|key, value| match value.as_object_mut() {
                Some(fields) if key == "linux" || key == "win" => {
                    fields.retain(|_, value| primitive(value));
                    true
                }
                _ => primitive(value),
            });
            true
        }
        "on-unprivileged" => value.is_object(),
        _ => false,
    });
    Ok(value)
}

pub(super) fn proxies(mut value: Value) -> Result<Value, ControlError> {
    let proxies = value.as_object_mut().ok_or(ControlError::Internal)?;
    for proxy in proxies.values_mut() {
        let fields = proxy.as_object_mut().ok_or(ControlError::Internal)?;
        fields.retain(|key, value| match key.as_str() {
            "name" | "type" | "now" | "fixed" | "icon" | "providerName" | "dialer-proxy"
            | "testUrl" | "expectedStatus" | "transport" => value.is_string(),
            "layer" => matches!(value.as_str(), Some("l3" | "l4ut" | "l4t")),
            "switch-behavior" => matches!(
                value.as_str(),
                Some("reset-conn" | "keep-conn" | "trans-conn")
            ),
            "udp" | "xudp" | "tfo" | "alive" | "hidden" | "mptcp" | "smux" => value.is_boolean(),
            "all" => strings(value),
            "history" => {
                let Some(entries) = value.as_array_mut() else {
                    return false;
                };
                entries.retain_mut(|item| {
                    let Some(entry) = item.as_object_mut() else {
                        return false;
                    };
                    entry.retain(|key, value| match key.as_str() {
                        "time" => value.is_string(),
                        "delay" => value.is_number(),
                        _ => false,
                    });
                    true
                });
                true
            }
            _ => false,
        });
    }
    Ok(value)
}

fn sanitize_override_ns(key: &str, value: &mut Value) {
    if matches!(
        key,
        "dns.ns" | "dns.base-ns" | "dns.proxy-ns" | "dns.update-ns"
    ) && let Some(servers) = value.as_array_mut()
    {
        *servers = servers.iter().filter_map(public_nameserver).collect();
    }
}

pub(super) fn config_overrides(mut value: Value) -> Result<Value, ControlError> {
    let root = value.as_object_mut().ok_or(ControlError::Internal)?;
    if let Some(items) = root.get_mut("items").and_then(Value::as_array_mut) {
        for item in items {
            let Some(obj) = item.as_object_mut() else {
                continue;
            };
            let Some(key) = obj.get("key").and_then(Value::as_str).map(str::to_owned) else {
                continue;
            };
            if let Some(v) = obj.get_mut("value") {
                sanitize_override_ns(&key, v);
            }
            if let Some(bv) = obj.get_mut("base_value") {
                sanitize_override_ns(&key, bv);
            }
        }
    }
    Ok(value)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn proxies_whitelist_preserves_valid_switch_behavior() {
        let input = json!({
            "Proxy": {
                "name": "Proxy",
                "type": "Selector",
                "now": "Node-1",
                "all": ["Node-1", "Node-2"],
                "switch-behavior": "trans-conn",
                "testUrl": "https://www.gstatic.com/generate_204",
                "secret": "stripped"
            },
            "Invalid": {
                "name": "Invalid",
                "type": "Selector",
                "switch-behavior": "bogus"
            }
        });
        let out = proxies(input).unwrap();
        assert_eq!(out["Proxy"]["switch-behavior"], "trans-conn");
        assert_eq!(
            out["Proxy"]["testUrl"],
            "https://www.gstatic.com/generate_204"
        );
        assert!(out["Proxy"].get("secret").is_none());
        assert!(out["Invalid"].get("switch-behavior").is_none());
    }

    #[test]
    fn proxies_whitelist_keeps_transport_and_layer() {
        let input = json!({
            "node": { "transport": "adtp-ftcp-tls", "layer": "l4ut" },
            "bad": { "transport": { "type": "ws", "config": {} }, "layer": "l7" }
        });
        let out = proxies(input.clone()).unwrap();
        assert_eq!(out["node"], input["node"]);
        assert_eq!(out["bad"], json!({}));
    }

    #[test]
    fn configs_whitelist_keeps_only_primitive_perf_fields() {
        let input = json!({
            "perf": {
                "profile": "client",
                "linux": { "huge-pages": true, "nested": {} },
                "win": { "precise-timer": true, "list": [] },
                "route-cache-max": 512,
                "nested": { "secret": "strip-me" },
                "list": ["a", "b"],
                "empty": null
            },
            "secret": "stripped"
        });
        let out = configs(input).unwrap();
        assert_eq!(out["perf"]["profile"], "client");
        assert_eq!(out["perf"]["linux"], json!({ "huge-pages": true }));
        assert_eq!(out["perf"]["win"], json!({ "precise-timer": true }));
        assert_eq!(out["perf"]["route-cache-max"], 512);
        assert!(out["perf"].get("nested").is_none());
        assert!(out["perf"].get("list").is_none());
        assert!(out["perf"].get("empty").is_none());
        assert!(out.get("secret").is_none());
    }

    #[test]
    fn configs_whitelist_preserves_valid_mode_switch_behavior() {
        for valid in ["reset-conn", "keep-conn"] {
            let out = configs(json!({ "mode-switch-behavior": valid })).unwrap();
            assert_eq!(out["mode-switch-behavior"], valid);
        }
        for invalid in [json!("trans-conn"), json!("bogus"), json!(123)] {
            let out = configs(json!({ "mode-switch-behavior": invalid })).unwrap();
            assert!(out.get("mode-switch-behavior").is_none());
        }
    }
}
