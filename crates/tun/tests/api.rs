use std::sync::Arc;

use calibox_transport::Handler;
use calibox_tun::{Config, ForwardIcmp, Stack, prepare, serve};
use serde_json::json;

#[test]
fn public_contract() {
    fn check_serve<F: Future<Output = anyhow::Result<()>> + Send + 'static>(
        _: fn(Config, String, Arc<dyn Handler>) -> F,
    ) {
    }
    fn check_prepare<F: Future<Output = anyhow::Result<calibox_tun::Service>> + Send + 'static>(
        _: fn(Config, String, Arc<dyn Handler>) -> F,
    ) {
    }
    check_serve(serve);
    check_prepare(prepare);

    let config: Config = serde_json::from_value(json!({
        "device": "tun0",
        "mtu": 1420,
        "addresses": ["172.19.0.1/30", "fd00::1/126"]
    }))
    .unwrap();
    let Config {
        device,
        mtu,
        addresses,
        stack,
        auto_route,
        strict_route,
        auto_route_lan,
        route_exclude_address,
        linux,
        endpoint_independent_nat,
        forward_icmp,
        max_tcp_sessions,
        max_udp_sessions,
        file_descriptor,
        tcp_buffer_size,
        relay_buffer_size,
        icmp_concurrency,
        user,
        checksum_fn,
        dns_enabled,
        dns_hijack,
        fake_ip_ranges,
        allow_lan,
    } = config;
    assert_eq!(file_descriptor, None);
    assert_eq!(tcp_buffer_size, None);
    assert_eq!(relay_buffer_size, None);
    assert_eq!(icmp_concurrency, None);
    assert_eq!(user, None);
    assert!(checksum_fn.is_none());
    assert!(!dns_enabled);
    assert!(!dns_hijack);
    assert!(fake_ip_ranges.is_empty());
    assert!(!allow_lan);
    assert!(linux.include_interface.is_empty());
    assert_eq!(mtu, 1420);
    assert!(!auto_route);
    assert_eq!(linux.route_mode, calibox_tun::RouteMode::Black);
    assert!(!linux.auto_redirect);
    assert!(!strict_route);
    assert!(!auto_route_lan);
    assert!(route_exclude_address.is_empty());
    assert!(linux.exclude_interface.is_empty());
    assert!(linux.exclude_uid.is_empty());
    assert!(linux.exclude_uid_range.is_empty());
    assert_eq!(linux.routing_mark, 2026);
    assert_eq!(linux.auto_redirect_input_mark, 0x2023);
    assert!(!endpoint_independent_nat);
    assert_eq!(forward_icmp, ForwardIcmp::Blackhole);
    assert_eq!(max_tcp_sessions, 8192);
    assert_eq!(max_udp_sessions, 2048);
    assert_eq!(stack, Stack::Smoltcp);
    assert_eq!(device, "tun0");
    assert_eq!(addresses, ["172.19.0.1/30", "fd00::1/126"]);
}

#[test]
fn supported_stacks_and_validation() {
    for stack in [Stack::Smoltcp, Stack::System, Stack::Mixed] {
        let cfg: Config = serde_json::from_value(json!({"stack": stack})).unwrap();
        assert_eq!(cfg.stack, stack);
        let expected_ok = !cfg!(target_os = "macos") || stack == Stack::Smoltcp;
        assert_eq!(cfg.addresses().is_ok(), expected_ok);
    }
    assert!(serde_json::from_value::<Config>(json!({"stack": "gvisor"})).is_err());

    let cfg: Config = serde_json::from_value(json!({"stack": "mixed", "addresses": []})).unwrap();
    assert!(cfg.addresses().is_err());

    for stack in ["smoltcp", "mixed", "system"] {
        let cfg: Config = serde_json::from_value(json!({
            "stack": stack,
            "fullcone": true
        }))
        .unwrap();
        let expected_ok = !cfg!(target_os = "macos") || stack == "smoltcp";
        assert_eq!(cfg.addresses().is_ok(), expected_ok);
    }
    // MTU validation: 1420 ok, <1280 rejected with IPv6, <576 rejected with IPv4
    let mtu1420: Config = serde_json::from_value(json!({
        "mtu": 1420,
        "addresses": ["172.19.0.1/32", "fd00:19::1/128"]
    }))
    .unwrap();
    assert!(mtu1420.addresses().is_ok());

    let mtu_low_v6: Config = serde_json::from_value(json!({
        "mtu": 1200,
        "addresses": ["172.19.0.1/32", "fd00:19::1/128"]
    }))
    .unwrap();
    assert!(mtu_low_v6.addresses().is_err());

    let mtu_low_v4: Config = serde_json::from_value(json!({
        "mtu": 500,
        "addresses": ["172.19.0.1/32"]
    }))
    .unwrap();
    assert!(mtu_low_v4.addresses().is_err());

    // strict-route requires auto-route
    let bad_strict: Config = serde_json::from_value(json!({
        "strict-route": true
    }))
    .unwrap();
    assert!(bad_strict.addresses().is_err());

    // auto-route-lan requires auto-route or auto-redirect
    let bad_lan: Config = serde_json::from_value(json!({
        "auto-route-lan": true
    }))
    .unwrap();
    assert!(bad_lan.addresses().is_err());

    let ok_lan_route: Config = serde_json::from_value(json!({
        "auto-route": true,
        "auto-route-lan": true,
        "addresses": ["172.19.0.1/24", "fd00:19::1/64"],
        "route-exclude-address": ["172.31.0.1/32", "fd25:a07c:6a30::1/128"]
    }))
    .unwrap();
    assert!(ok_lan_route.auto_route_lan);
    #[cfg(any(target_os = "linux", target_os = "android", target_os = "macos"))]
    assert!(ok_lan_route.addresses().is_ok());

    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        let ok_lan_redirect: Config = serde_json::from_value(json!({
            "linux": { "auto-redirect": true },
            "auto-route-lan": true,
            "route-exclude-address": ["172.31.0.1/32"]
        }))
        .unwrap();
        assert!(ok_lan_redirect.auto_route_lan);
        assert!(ok_lan_redirect.addresses().is_ok());

        // exclude-interface and exclude-uid require auto-route or auto-redirect
        let bad_excl: Config = serde_json::from_value(json!({
            "linux": { "exclude-interface": ["ap0"] }
        }))
        .unwrap();
        assert!(bad_excl.addresses().is_err());

        let ok_excl: Config = serde_json::from_value(json!({
            "auto-route": true,
            "strict-route": true,
            "linux": {
                "auto-redirect": true,
                "include-interface": ["docker0", "virbr0"],
                "exclude-interface": ["ap0", "wlan0"],
                "exclude-uid": [1000],
                "exclude-uid-range": ["2000:2010"]
            }
        }))
        .unwrap();
        assert!(ok_excl.addresses().is_ok());

        // include-interface requires auto-redirect and must not overlap exclude-interface
        let bad_incl_no_redir: Config = serde_json::from_value(json!({
            "auto-route": true,
            "linux": { "include-interface": ["docker0"] }
        }))
        .unwrap();
        assert!(bad_incl_no_redir.addresses().is_err());

        let bad_incl_overlap: Config = serde_json::from_value(json!({
            "linux": {
                "auto-redirect": true,
                "include-interface": ["docker0"],
                "exclude-interface": ["docker0"]
            }
        }))
        .unwrap();
        assert!(bad_incl_overlap.addresses().is_err());
    }

    let custom_mark_ok: Config = serde_json::from_value(json!({
        "linux": { "auto-redirect": true, "routing-mark": 2026, "auto-redirect-input-mark": 8228 }
    }))
    .unwrap();
    assert_eq!(custom_mark_ok.linux.auto_redirect_input_mark, 8228);
    #[cfg(any(target_os = "linux", target_os = "android"))]
    assert!(custom_mark_ok.addresses().is_ok());

    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        let same_mark_bad: Config = serde_json::from_value(json!({
            "linux": { "auto-redirect": true, "routing-mark": 2026, "auto-redirect-input-mark": 2026 }
        }))
        .unwrap();
        assert!(same_mark_bad.addresses().is_err());
    }

    for (raw, expected) in [
        ("blackhole", ForwardIcmp::Blackhole),
        ("local", ForwardIcmp::Local),
        ("route", ForwardIcmp::Route),
    ] {
        let cfg: Config = serde_json::from_value(json!({ "forward-icmp": raw })).unwrap();
        assert_eq!(cfg.forward_icmp, expected);
        assert_eq!(serde_json::to_value(&cfg).unwrap()["forward-icmp"], raw);
    }
    for invalid in ["", "none", "direct", "eth0"] {
        assert!(
            serde_json::from_value::<Config>(json!({ "forward-icmp": invalid })).is_err(),
            "{invalid:?}"
        );
    }

    let peer_wrap_cfg: Config = serde_json::from_value(json!({
        "addresses": ["172.19.0.2/30", "fdfe:dcba:9876::2/126"]
    }))
    .unwrap();
    let dns_ips = peer_wrap_cfg.dns_intercept_ips();
    assert!(dns_ips.contains(&"172.19.0.2".parse().unwrap()));
    assert!(dns_ips.contains(&"172.19.0.1".parse().unwrap()));
    assert!(dns_ips.contains(&"fdfe:dcba:9876::2".parse().unwrap()));
    assert!(dns_ips.contains(&"fdfe:dcba:9876::1".parse().unwrap()));
}

#[test]
fn route_mode_requires_linux_auto_route() {
    use calibox_tun::RouteMode;
    for (name, mode) in [
        ("white", RouteMode::White),
        ("contra-tun", RouteMode::ContraTun),
        ("all-tun", RouteMode::AllTun),
    ] {
        let mut cfg: Config =
            serde_json::from_value(json!({"linux": {"route-mode": name}})).unwrap();
        assert_eq!(cfg.linux.route_mode, mode);
        assert_eq!(
            serde_json::to_value(&cfg).unwrap()["linux"]["route-mode"],
            name
        );
        // Other systems ignore the Linux options.
        let linux = cfg!(any(target_os = "linux", target_os = "android"));
        assert_eq!(cfg.addresses().is_err(), linux);
        cfg.auto_route = true;
        assert_eq!(cfg.addresses().is_ok(), !cfg!(target_os = "android"));
    }
    assert!(serde_json::from_value::<Config>(json!({"linux": {"route-mode": "unknown"}})).is_err());
}

#[test]
fn default_addresses_are_valid() {
    let config = Config::default();
    let ipv6 = calibox_tun::ipv6_available();
    assert_eq!(config.addresses.len(), if ipv6 { 2 } else { 1 });
    assert_eq!(config.addresses().unwrap().len(), config.addresses.len());
}

#[test]
fn linux_options_have_a_block() {
    let config: Config = serde_json::from_value(json!({ "linux": { "routing-mark": 7 } })).unwrap();
    assert_eq!(config.linux.routing_mark, 7);
    assert_eq!(config.linux.auto_redirect_input_mark, 0x2023);
    for old in [
        json!({ "routing-mark": 7 }),
        json!({ "auto-redirect-input-mark": 7 }),
        json!({ "route-mode": "white" }),
        json!({ "exclude-interface": ["ap0"] }),
        json!({ "exclude-uid": [1000] }),
        json!({ "exclude-uid-range": ["1:2"] }),
        json!({ "auto-redirect": true }),
        json!({ "include-interface": ["docker0"] }),
    ] {
        assert!(serde_json::from_value::<Config>(old).is_err());
    }
}
