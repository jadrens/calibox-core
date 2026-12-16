use std::sync::Arc;

use calibox_transport::Handler;
use calibox_tun::{Config, Stack, prepare, serve};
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
        route_exclude_address,
        exclude_interface,
        exclude_uid,
        exclude_uid_range,
        routing_mark,
        endpoint_independent_nat,
        icmp,
        max_tcp_sessions,
        max_udp_sessions,
    } = config;
    assert_eq!(mtu, 1420);
    assert!(!auto_route);
    assert!(!auto_redirect);
    assert!(!strict_route);
    assert!(route_exclude_address.is_empty());
    assert!(exclude_interface.is_empty());
    assert!(exclude_uid.is_empty());
    assert!(exclude_uid_range.is_empty());
    assert_eq!(routing_mark, 2022);
    assert!(!endpoint_independent_nat);
    assert!(icmp);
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
            "endpoint-independent-nat": true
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
        "strict-route": true
    }))
    .unwrap();
    assert!(bad_strict.addresses().is_err());

    // exclude-interface and exclude-uid require auto-route or auto-redirect
    let bad_excl: Config = serde_json::from_value(json!({
        "exclude-interface": ["ap0"]
    }))
    .unwrap();
    assert!(bad_excl.addresses().is_err());

    let ok_excl: Config = serde_json::from_value(json!({
        "auto-route": true,
        "auto-redirect": true,
        "strict-route": true,
        "exclude-interface": ["ap0", "wlan0"],
        "exclude-uid": [1000],
        "exclude-uid-range": ["2000:2010"]
    }))
    .unwrap();
    assert!(ok_excl.addresses().is_ok());
}
