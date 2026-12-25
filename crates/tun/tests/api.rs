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
        auto_redirect,
        strict_route,
        auto_route_lan,
        route_exclude_address,
        exclude_interface,
        exclude_uid,
        exclude_uid_range,
        routing_mark,
        endpoint_independent_nat,
        forward_icmp,
        max_tcp_sessions,
        max_udp_sessions,
        file_descriptor,
        tcp_buffer_size,
        relay_buffer_size,
        icmp_concurrency,
        checksum_fn,
        dns_enabled,
        dns_hijack,
        fake_ip_ranges,
    } = config;
    assert_eq!(file_descriptor, None);
    assert_eq!(tcp_buffer_size, None);
    assert_eq!(relay_buffer_size, None);
    assert_eq!(icmp_concurrency, None);
    assert!(checksum_fn.is_none());
    assert!(!dns_enabled);
    assert!(!dns_hijack);
    assert!(fake_ip_ranges.is_empty());
    assert_eq!(mtu, 1420);
    assert!(!auto_route);
    assert!(!auto_redirect);
    assert!(!strict_route);
    assert!(!auto_route_lan);
    assert!(route_exclude_address.is_empty());
    assert!(exclude_interface.is_empty());
    assert!(exclude_uid.is_empty());
    assert!(exclude_uid_range.is_empty());
    assert_eq!(routing_mark, 2026);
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
        assert!(cfg.addresses().is_ok());
    }
    assert!(serde_json::from_value::<Config>(json!({"stack": "gvisor"})).is_err());

    let cfg: Config = serde_json::from_value(json!({"stack": "mixed", "addresses": []})).unwrap();
    assert!(cfg.addresses().is_err());

    for stack in ["smoltcp", "mixed", "system"] {
        let cfg: Config = serde_json::from_value(json!({
            "stack": stack,
            "enable-endpoint-independent-nat": true
        }))
        .unwrap();
        assert!(cfg.addresses().is_ok());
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
        "enable-strict-route": true
    }))
    .unwrap();
    assert!(bad_strict.addresses().is_err());

    // enable-auto-route-lan requires auto-route or auto-redirect
    let bad_lan: Config = serde_json::from_value(json!({
        "enable-auto-route-lan": true
    }))
    .unwrap();
    assert!(bad_lan.addresses().is_err());

    let ok_lan_route: Config = serde_json::from_value(json!({
        "enable-auto-route": true,
        "enable-auto-route-lan": true,
        "addresses": ["172.19.0.1/24", "fd00:19::1/64"],
        "route-exclude-address": ["172.31.0.1/32", "fd25:a07c:6a30::1/128"]
    }))
    .unwrap();
    assert!(ok_lan_route.auto_route_lan);
    assert!(ok_lan_route.addresses().is_ok());

    let ok_lan_redirect: Config = serde_json::from_value(json!({
        "enable-auto-redirect": true,
        "enable-auto-route-lan": true,
        "route-exclude-address": ["172.31.0.1/32"]
    }))
    .unwrap();
    assert!(ok_lan_redirect.auto_route_lan);
    assert!(ok_lan_redirect.addresses().is_ok());

    // exclude-interface and exclude-uid require auto-route or auto-redirect
    let bad_excl: Config = serde_json::from_value(json!({
        "exclude-interface": ["ap0"]
    }))
    .unwrap();
    assert!(bad_excl.addresses().is_err());

    let ok_excl: Config = serde_json::from_value(json!({
        "enable-auto-route": true,
        "enable-auto-redirect": true,
        "enable-strict-route": true,
        "exclude-interface": ["ap0", "wlan0"],
        "exclude-uid": [1000],
        "exclude-uid-range": ["2000:2010"]
    }))
    .unwrap();
    assert!(ok_excl.addresses().is_ok());

    for (raw, expected) in [
        ("blackhole", ForwardIcmp::Blackhole),
        ("none", ForwardIcmp::Blackhole),
        ("NONE", ForwardIcmp::Blackhole),
        ("local", ForwardIcmp::Local),
        ("direct", ForwardIcmp::Direct),
        ("wlan0", ForwardIcmp::Device("wlan0".into())),
        ("eth0.10", ForwardIcmp::Device("eth0.10".into())),
    ] {
        let cfg: Config = serde_json::from_value(json!({ "forward-icmp": raw })).unwrap();
        assert_eq!(cfg.forward_icmp, expected);
    }
    #[cfg(not(unix))]
    for raw in ["以太网", "蓝牙网络连接", "Ethernet 2"] {
        let cfg: Config = serde_json::from_value(json!({ "forward-icmp": raw })).unwrap();
        assert_eq!(cfg.forward_icmp, ForwardIcmp::Device(raw.into()));
    }
    let none_cfg: Config = serde_json::from_value(json!({ "forward-icmp": "none" })).unwrap();
    assert_eq!(
        serde_json::to_value(&none_cfg).unwrap()["forward-icmp"],
        json!("blackhole")
    );
    let too_long = "a".repeat(256);
    for invalid in [
        "",
        "..",
        ".",
        " eth0",
        "dev/0",
        "bad\niface",
        too_long.as_str(),
    ] {
        assert!(
            serde_json::from_value::<Config>(json!({ "forward-icmp": invalid })).is_err(),
            "expected invalid forward-icmp {invalid:?} to fail"
        );
    }
    #[cfg(unix)]
    for invalid in ["bad iface", "interface-name-way-too-long"] {
        assert!(
            serde_json::from_value::<Config>(json!({ "forward-icmp": invalid })).is_err(),
            "expected invalid forward-icmp {invalid:?} to fail"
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
