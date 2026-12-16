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
        "persist-runtime-config",
        "save-test-history",
    ] {
        let mut config = base.clone();
        config[key] = if key == "updates" {
            json!({})
        } else if matches!(key, "persist-runtime-config" | "save-test-history") {
            json!(true)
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
        "persist-runtime-config": false,
        "save-test-history": false
    });
    valid_blocks["api"] = json!({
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
    let mut config = base;
    config["outbounds"] = json!([{"name":"test","type":"https","server":"localhost","port":443,"tls":{"server-name":"localhost"}}]);
    assert!(check(&config));
    config["outbounds"][0]["tls"] = json!({"sni":"localhost"});
    assert!(!check(&config));
    config["outbounds"] = json!([{"name":"test","type":"hysteria2","server":"localhost","port":443,"password":dir.path().file_name().unwrap().to_string_lossy()}]);
    assert!(!check(&config));
}
