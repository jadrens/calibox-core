use serde_json::json;
use std::process::Command;

#[test]
fn only_canonical_fields_and_protocols_are_accepted() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("config.yaml");
    let base = json!({"inbounds":[{"name":"local","type":"socks5","listen":"127.0.0.1:34567"}],"route":["MATCH,DIRECT"]});
    let check = |config: &serde_json::Value| {
        std::fs::write(&path, config.to_string()).unwrap();
        Command::new(env!("CARGO_BIN_EXE_calibox-core"))
            .arg("--check")
            .arg("-c")
            .arg(&path)
            .output()
            .unwrap()
            .status
            .success()
    };
    assert!(check(&base));
    for key in [
        "proxies",
        "proxy-groups",
        "rule",
        "rules",
        "data-dir",
        "external-controller",
        "secret",
        "ui",
        "external-ui",
        "listen",
        "mode",
        "find-process-mode",
        "updates",
        "persist",
    ] {
        let mut config = base.clone();
        config[key] = if key == "updates" {
            json!({})
        } else if key == "persist" {
            json!({ "test-history": true })
        } else if matches!(
            key,
            "data-dir"
                | "external-controller"
                | "secret"
                | "ui"
                | "external-ui"
                | "listen"
                | "mode"
                | "find-process-mode"
        ) {
            json!("x")
        } else {
            json!([])
        };
        assert!(!check(&config), "{key}");
    }
    let mut valid_blocks = base.clone();
    valid_blocks["config"] = json!({
        "mode": "rule",
        "persist": { "runtime-config": false, "test-history": false, "route": false }
    });
    valid_blocks["api"] = json!({
        "enable": true,
        "listen": "127.0.0.1:19090",
        "secret": "test-secret",
        "ui": "./ui"
    });
    assert!(check(&valid_blocks));
    for key in ["external-controller", "secret", "ui"] {
        let mut bad_cfg = base.clone();
        bad_cfg["config"] = json!({ key: "x" });
        assert!(!check(&bad_cfg), "config.{key}");
    }
    let group =
        |key: &str| json!([{"name":"g","type":"select","proxies":["DIRECT"], key: "keep-conn"}]);
    for (key, current, old) in [
        (
            "perf",
            json!({"profile":"client"}),
            json!({"profile":"balanced"}),
        ),
        (
            "perf",
            json!({"profile":"low-mem"}),
            json!({"profile":"low-memory"}),
        ),
        (
            "groups",
            group("switch-behavior"),
            group("switch-behaviour"),
        ),
        (
            "config",
            json!({"on-unprivileged":{"adtp-ftcp":"fallback-udp"}}),
            json!({"on-unprivileged":{"adtp-ftcp":"udp"}}),
        ),
    ] {
        let mut config = base.clone();
        config[key] = current;
        assert!(check(&config), "{config}");
        config[key] = old;
        assert!(!check(&config), "{config}");
    }
    let mut config = base;
    config["outbounds"] = json!([{"name":"test","type":"https","server":"localhost","port":443,"tls":{"server-name":"localhost"}}]);
    assert!(check(&config));
    config["outbounds"][0]["tls"] = json!({"sni":"localhost"});
    assert!(!check(&config));
    config["outbounds"] = json!([{"name":"test","type":"hysteria2","server":"localhost","port":443,"password":dir.path().file_name().unwrap().to_string_lossy()}]);
    assert!(!check(&config));

    // Multi-user-capable inbounds reject single-user fields and single `user:` references.
    for inbound in [
        json!({"name":"bad-http","type":"http","listen":"127.0.0.1:34568","auth":{"username":"u","password":"p"}}),
        json!({"name":"bad-socks","type":"socks5","listen":"127.0.0.1:34568","auth":{"username":"u","password":"p"}}),
        json!({"name":"bad-mixed","type":"mixed","listen":"127.0.0.1:34568","auth":{"username":"u","password":"p"}}),
        json!({"name":"bad-http-ref","type":"http","listen":"127.0.0.1:34568","user":"alice"}),
        json!({"name":"bad-hy2","type":"hy2","listen":"127.0.0.1:34568","password":"p","tls":{"certs":[{"cert-file":"c.pem","key-file":"k.pem"}]}}),
        json!({"name":"bad-hy2-top-cert","type":"hy2","listen":"127.0.0.1:34568","users":[{"auth":"p"}],"cert":"c.pem","key":"k.pem"}),
        json!({"name":"bad-hy2-legacy-certs","type":"hy2","listen":"127.0.0.1:34568","users":[{"auth":"p"}],"tls":{"certificates":[{"certificate-file":"c.pem","key-file":"k.pem"}]}}),
        json!({"name":"bad-vless","type":"vless","listen":"127.0.0.1:34568","uuid":"11111111-1111-1111-1111-111111111111","transport":{"type":"reality","config":{"private-key":"k","server-name":"cover.example","flow":"xtls-rprx-vision","ext":{"enable-dirtls":true,"splice-secret":"s"},"target":"127.0.0.1:443"}}}),
    ] {
        let cfg = json!({
            "users":[{"name":"alice","password":"p"}],
            "inbounds":[inbound],
            "route":["MATCH,DIRECT"]
        });
        assert!(
            !check(&cfg),
            "single-user inbound must be rejected: {}",
            cfg["inbounds"][0]["type"]
        );
    }
}
