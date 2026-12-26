use calibox_convert::{Conversion, Format, Options, convert, parse_document};
use serde_json::{Value, json};

const XRAY: &str = include_str!("data/xray.json");
const SING_BOX: &str = include_str!("data/sing-box.json");

fn run(text: &str) -> Conversion {
    convert(text, None, &Options::default()).unwrap()
}

fn node<'a>(c: &'a Conversion, section: &str, name: &str) -> &'a Value {
    c.config[section]
        .as_array()
        .unwrap()
        .iter()
        .find(|n| n["name"] == name)
        .unwrap_or_else(|| panic!("{name} missing from {section}"))
}

fn names(c: &Conversion, section: &str) -> Vec<String> {
    let items = c.config[section].as_array().unwrap();
    items
        .iter()
        .map(|n| n["name"].as_str().unwrap().to_owned())
        .collect()
}

fn warned(c: &Conversion, needle: &str) -> bool {
    c.warnings.iter().any(|w| w.contains(needle))
}

fn xray_with(outbound: Value) -> String {
    json!({ "outbounds": [outbound, {
        "tag": "ok", "protocol": "socks", "settings": { "address": "192.0.2.1", "port": 1080 }
    }] })
    .to_string()
}

#[test]
fn detects_formats() {
    let detect = |text: &str| Format::detect(&parse_document(text).unwrap());
    assert_eq!(detect(XRAY), Format::Xray);
    assert_eq!(detect(&format!("[{XRAY}]")), Format::Xray);
    assert_eq!(detect(SING_BOX), Format::SingBox);
    assert_eq!(detect("proxies: []\nrules: []"), Format::Clash);
    let native =
        "inbounds:\n- {name: a, type: mixed, listen: '127.0.0.1:1'}\nroute: ['MATCH,DIRECT']";
    assert_eq!(detect(native), Format::Calibox);
    // A native file with outbounds has `type` like sing-box, but also `name`.
    let native = "inbounds: []\noutbounds: [{name: a, type: direct}]\nroute: []";
    assert_eq!(detect(native), Format::Calibox);
}

#[test]
fn xray_outbounds() {
    let c = run(XRAY);
    assert_eq!(
        names(&c, "outbounds"),
        ["proxy", "ws", "xhttp", "ss", "hy2"]
    );
    let reality = node(&c, "outbounds", "proxy");
    assert_eq!(reality["transport"]["type"], "reality");
    let cfg = &reality["transport"]["config"];
    assert_eq!(
        cfg["public-key"],
        "CQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
    );
    assert_eq!(cfg["flow"], "xtls-rprx-vision");
    assert_eq!(cfg["short-id"], "a1b2");

    let ws = &node(&c, "outbounds", "ws")["transport"];
    assert_eq!(ws["type"], "wss");
    assert_eq!(ws["config"]["path"], "/ws");
    assert_eq!(ws["config"]["max-early-data"], 2048);
    assert_eq!(ws["config"]["headers"]["Host"], "cdn.example");

    let xhttp = &node(&c, "outbounds", "xhttp")["transport"];
    assert_eq!(xhttp["type"], "xhttp");
    assert_eq!(
        xhttp["config"],
        json!({ "path": "/x", "mode": "packet-up", "x-padding-bytes": "100-1000",
            "no-grpc-header": true, "xmux": { "max-concurrency": "16-32" },
            "tls": { "server-name": "xhttp.example" } })
    );

    assert_eq!(node(&c, "outbounds", "ss")["dialer-proxy"], "proxy");
    let hy2 = node(&c, "outbounds", "hy2");
    assert_eq!(hy2["security"]["config"]["password"], "mask-secret");
    assert_eq!(
        hy2["quic"]["brutal"],
        json!({ "up": "50 mbps", "down": "200 mbps" })
    );
    assert!(warned(&c, "\"old\" skipped: unsupported protocol vmess"));
    assert!(warned(&c, "\"behind-old\" skipped: its upstream"));
}

#[test]
fn xray_routing_dns_and_inbounds() {
    let c = run(XRAY);
    assert_eq!(names(&c, "groups"), ["auto", "Proxy"]);
    assert_eq!(
        node(&c, "groups", "auto")["proxies"],
        json!(["ws", "xhttp", "ss"])
    );
    assert_eq!(node(&c, "groups", "Proxy")["proxies"][0], "proxy");
    assert_eq!(
        c.config["route"],
        json!([
            "DOMAIN,ads.example,REJECT",
            "DOMAIN-REGEX,^ad[0-9]{1,3}\\.,REJECT",
            "DOMAIN-KEYWORD,tracker,REJECT",
            "AND,((DOMAIN-SUFFIX,cn.example),(NETWORK,TCP),(DST-PORT,80/443/1000-2000)),DIRECT",
            "DST-GEOIP,LAN,DIRECT,no-resolve",
            "DST-IP-CIDR,198.51.100.0/24,DIRECT,no-resolve",
            "IN-NAME,http-in,auto",
            "DOMAIN-SUFFIX,video.example,Proxy",
            "DST-GEOIP,LAN,DIRECT",
            "DST-IP-CIDR,198.51.100.0/24,DIRECT",
            "MATCH,Proxy"
        ])
    );
    assert!(warned(&c, "unsupported condition protocol"));
    assert_eq!(names(&c, "inbounds"), ["socks-in", "http-in"]);
    let socks = node(&c, "inbounds", "socks-in");
    assert_eq!(socks["type"], "mixed");
    assert_eq!(socks["users"][0]["username"], "alice");
    let dns = &c.config["dns"];
    assert_eq!(
        dns["ns"],
        json!(["https://1.1.1.1/dns-query", "192.0.2.53:5353", "system"])
    );
    assert_eq!(dns["base-ns"], json!(["192.0.2.53:5353", "system"]));
    assert_eq!(dns["enable-ipv6"], false);
    assert_eq!(
        dns["hosts"]["entries"],
        json!({ "router.example": ["192.0.2.1"] })
    );
    assert_eq!(c.config["sniffer"]["enable-override-destination"], false);
    assert_eq!(c.config["config"]["log-level"], "warning");
}

#[test]
fn xray_subscription_list_offers_each_server() {
    let server = |name: &str, ip: &str| {
        json!({ "remarks": name, "outbounds": [
            { "tag": "proxy", "protocol": "shadowsocks", "settings": { "servers": [
                { "address": ip, "port": 1, "method": "aes-128-gcm", "password": "x" }] } },
            { "tag": "direct", "protocol": "freedom" }
        ], "routing": { "rules": [{ "domain": ["full:a.example"], "outboundTag": "proxy" }] } })
    };
    let c = run(&json!([server("HK, 1", "192.0.2.1"), server("JP", "192.0.2.2")]).to_string());
    assert_eq!(names(&c, "outbounds"), ["HK  1", "JP"]);
    assert_eq!(
        node(&c, "groups", "Proxy")["proxies"],
        json!(["HK  1", "JP"])
    );
    assert_eq!(
        c.config["route"],
        json!(["DOMAIN,a.example,Proxy", "MATCH,Proxy"])
    );
}

#[test]
fn xray_nodes_that_would_not_connect_are_skipped() {
    let vless = |stream: Value| {
        xray_with(
            json!({ "tag": "bad", "protocol": "vless", "settings": { "address": "a.example",
            "port": 443, "id": "00000000-0000-4000-8000-000000000001" }, "streamSettings": stream }),
        )
    };
    for (stream, reason) in [
        (
            json!({ "network": "grpc", "security": "tls" }),
            "unsupported transport grpc",
        ),
        (
            json!({ "network": "tcp", "tcpSettings": { "header": { "type": "http" } } }),
            "fake headers",
        ),
    ] {
        let c = run(&vless(stream));
        assert_eq!(names(&c, "outbounds"), ["ok"]);
        assert!(warned(&c, reason), "{:?}", c.warnings);
    }
}

#[test]
fn sing_box_outbounds_and_groups() {
    let c = run(SING_BOX);
    assert_eq!(
        names(&c, "outbounds"),
        ["reality", "ss", "hop", "chained  node"]
    );
    assert_eq!(
        node(&c, "groups", "select")["proxies"],
        json!(["reality", "auto", "hop", "DIRECT"])
    );
    assert_eq!(node(&c, "groups", "auto")["proxies"], json!(["ss", "hop"]));
    // Chaining through a selector needs a dialer group with the nodes themselves.
    assert_eq!(
        node(&c, "outbounds", "chained  node")["dialer-proxy"],
        "select (dialer)"
    );
    let dialer = node(&c, "groups", "select (dialer)");
    assert_eq!(dialer["type"], "dialer");
    assert_eq!(dialer["proxies"], json!(["reality", "ss", "hop", "DIRECT"]));

    let hop = node(&c, "outbounds", "hop");
    assert_eq!(
        (&hop["port"], &hop["ext"]["hop-ports"]),
        (&json!(2080), &json!("2080-3000"))
    );
    assert_eq!(hop["ext"]["hop-interval"], 30);
    let ss = node(&c, "outbounds", "ss");
    assert_eq!(
        (&ss["type"], &ss["enable-udp"]),
        (&json!("ss2022"), &json!(false))
    );
    assert!(warned(&c, "\"behind-tuic\" skipped: its upstream"));
}

#[test]
fn sing_box_routing_dns_and_api() {
    let c = run(SING_BOX);
    assert_eq!(
        c.config["route"],
        json!([
            "DST-GEOIP,LAN,DIRECT,no-resolve",
            "DOMAIN,ads.example,REJECT",
            "AND,((DOMAIN-SUFFIX,ads.example),(NOT,((DOMAIN,ads.example)))),REJECT",
            "AND,((NETWORK,UDP),(PROCESS-NAME,com.example.app),(DST-PORT,0-1023/5000-6000)),chained  node",
            "DST-PORT,853,REJECT",
            "AND,((NETWORK,UDP),(DST-PORT,443)),REJECT",
            "NOT,((AND,((IN-NAME,mixed-in),(SRC-IP-CIDR,203.0.113.7/32),(DOMAIN-KEYWORD,corp)))),select",
            "DOMAIN-SUFFIX,cn.example,DIRECT",
            "DST-IP-CIDR,198.51.100.0/24,DIRECT,no-resolve",
            "MATCH,select"
        ])
    );
    assert!(warned(&c, "\"custom\" is not a geosite or geoip set"));
    assert!(warned(&c, "unsupported condition wifi_ssid"));
    let dns = &c.config["dns"];
    assert_eq!(
        dns["ns"],
        json!(["192.0.2.53", "https://dns.example:8443/dns-query"])
    );
    assert_eq!(dns["base-ns"], json!(["192.0.2.53"]));
    assert_eq!(c.config["api"]["secret"], "api-secret");
    assert_eq!(c.config["sniffer"]["enable"], true);
}

#[test]
fn sing_box_rule_sets_resolve_and_unavailable_default() {
    let base = |route: Value| {
        json!({ "outbounds": [
            { "type": "shadowsocks", "tag": "ss", "server": "192.0.2.1", "server_port": 1,
              "method": "aes-128-gcm", "password": "x" },
            { "type": "trojan", "tag": "gone" }
        ], "route": route })
        .to_string()
    };
    let c = run(&base(json!({
        "rule_set": [
            { "type": "remote", "tag": "s", "url": "https://x.example/geosite-cn.srs" },
            { "type": "local", "tag": "geoip-us", "path": "whatever.srs" }],
        "rules": [{ "action": "resolve" }, { "rule_set": ["s", "geoip-us"], "port": 443, "outbound": "ss" }],
        "final": "gone"
    })));
    assert_eq!(
        c.config["route"],
        json!([
            "AND,((DST-PORT,443),(OR,((GEOSITE,cn),(DST-GEOIP,us)))),ss",
            "MATCH,REJECT"
        ])
    );
    assert!(warned(&c, "unmatched traffic is rejected"));
}

#[test]
fn clash_listeners() {
    let text = "
proxies: [{name: a, type: socks5, server: 192.0.2.1, port: 1080}]
listeners:
- {name: open, type: mixed, port: 7001, listen: 0.0.0.0}
- {name: fixed, type: socks, port: 7002, proxy: a}
- {name: low, type: http, port: 80}
";
    let c = run(text);
    assert_eq!(names(&c, "inbounds"), ["open", "low"]);
    assert_eq!(c.config["inbounds"][0]["listen"], "0.0.0.0:7001");
    let vpn = Options {
        vpn: true,
        ..Options::default()
    };
    let c = convert(text, None, &vpn).unwrap();
    assert_eq!(names(&c, "inbounds"), ["open"]);
    assert_eq!(c.config["inbounds"][0]["listen"], "127.0.0.1:7001");
}

#[test]
fn clash_tfo_goes_into_the_transport() {
    let ss = "type: ss, server: 192.0.2.1, port: 1, cipher: aes-128-gcm, password: p, tfo: true";
    let c = run(&format!(
        "proxies:\n- {{name: plain, {ss}}}\n- {{name: obfs, {ss}, plugin: obfs, plugin-opts: {{mode: tls}}}}\n\
         - {{name: other, {ss}, plugin: some-plugin}}\n\
         - {{name: vless, type: vless, server: 192.0.2.1, port: 1, tls: true, tfo: true, \
         uuid: 11111111-1111-4111-8111-111111111111}}\nrules: ['MATCH,DIRECT']"
    ));
    for (name, kind) in [
        ("plain", "tcp"),
        ("obfs", "tcp-plug-obfs"),
        ("vless", "tls"),
    ] {
        let outbound = node(&c, "outbounds", name);
        assert_eq!(outbound["transport"]["type"], kind);
        assert_eq!(
            outbound["transport"]["config"]["enable-tfo"], true,
            "{name}"
        );
        assert!(outbound.get("enable-tfo").is_none());
    }
    let v2ray = "plugin: v2ray-plugin, plugin-opts: {tls: true, skip-cert-verify: true}";
    let v2ray = run(&format!(
        "proxies: [{{name: a, {ss}, {v2ray}}}]\nrules: ['MATCH,DIRECT']"
    ));
    let config = &node(&v2ray, "outbounds", "a")["transport"]["config"];
    assert_eq!(
        *config,
        json!({ "tls": true, "disable-cert-verify": true, "enable-tfo": true })
    );

    let other = &node(&c, "outbounds", "other")["transport"]["config"];
    assert!(other.get("enable-tfo").is_none());
    assert!(warned(&c, "ignored tfo"));
}

#[test]
fn output_is_yaml_and_warnings_hold_no_credentials() {
    for text in [XRAY, SING_BOX] {
        let c = run(text);
        assert_eq!(
            parse_document(&c.to_yaml()).unwrap(),
            Value::Object(c.config.clone())
        );
        let log = c.warnings.join("\n");
        assert!(
            !log.contains("secret") && !log.contains("00000000-0000"),
            "{log}"
        );
    }
}

#[test]
fn bad_input_is_an_error() {
    for text in [
        "",
        "{",
        "[]",
        "just text",
        r#"{"outbounds":[{"protocol":"vmess"}]}"#,
    ] {
        assert!(
            convert(text, None, &Options::default()).is_err(),
            "{text:?}"
        );
    }
}

#[test]
fn clash_mihomo_groups_and_filters() {
    let text = r#"
proxies:
  - { name: hk-ss, type: ss, server: 192.0.2.1, port: 8388, cipher: aes-128-gcm, password: p }
  - { name: hk-hy2, type: hy2, server: 192.0.2.2, port: 443, password: p }
  - { name: us-ss, type: ss, server: 192.0.2.3, port: 8388, cipher: aes-128-gcm, password: p }
  - { name: jp-socks, type: socks5, server: 192.0.2.4, port: 1080 }
proxy-groups:
  - name: auto-hk
    type: url-test
    url: http://www.gstatic.com/generate_204
    interval: 120
    timeout: 3000
    tolerance: 50
    lazy: true
    expected-status: 204
    max-failed-times: 3
    include-all: true
    filter: "^hk-"
    exclude-type: hysteria2
    icon: "https://example.com/hk.png"
    hidden: true
  - name: fb
    type: fallback
    interval: 5m
    proxies: [hk-ss, us-ss]
  - name: lb-hash
    type: load-balance
    strategy: consistent-hashing
    hash-key: in-user
    include-all-proxies: true
    exclude-filter: "^jp-`^hk-hy2$"
  - name: lb-rr
    type: load-balance
    strategy: round-robin
    hash-key: in-user
    proxies: [hk-ss, us-ss]
rules:
  - MATCH,auto-hk
"#;
    let c = run(text);
    let auto = node(&c, "groups", "auto-hk");
    assert_eq!(auto["type"], "url-test");
    assert_eq!(auto["proxies"], json!(["hk-ss"]));
    assert_eq!(auto["url"], "http://www.gstatic.com/generate_204");
    assert_eq!(auto["interval"], 120);
    assert_eq!(auto["timeout"], 3000);
    assert_eq!(auto["tolerance"], 50);
    assert_eq!(auto["enable-lazy"], true);
    assert_eq!(auto["expected-status"], "204");
    assert_eq!(auto["max-failed-times"], 3);
    assert_eq!(auto["icon"], "https://example.com/hk.png");
    assert_eq!(auto["enable-hidden"], true);

    let fb = node(&c, "groups", "fb");
    assert_eq!(fb["type"], "fallback");
    assert_eq!(fb["interval"], "5m");
    assert_eq!(fb["proxies"], json!(["hk-ss", "us-ss"]));

    let lb_hash = node(&c, "groups", "lb-hash");
    assert_eq!(lb_hash["type"], "load-balance");
    assert_eq!(lb_hash["strategy"], "consistent-hashing");
    assert_eq!(lb_hash["hash-key"], "in-user");
    assert_eq!(lb_hash["proxies"], json!(["hk-ss", "us-ss"]));

    let lb_rr = node(&c, "groups", "lb-rr");
    assert_eq!(lb_rr["type"], "load-balance");
    assert_eq!(lb_rr["strategy"], "round-robin");
    assert!(lb_rr.get("hash-key").is_none());
    assert!(warned(&c, "ignored hash-key on round-robin"));

    // Verify sing-box urltest and Xray balancer types are preserved.
    let sb = run(SING_BOX);
    assert_eq!(node(&sb, "groups", "auto")["type"], "url-test");
    let xr = run(XRAY);
    assert_eq!(node(&xr, "groups", "auto")["type"], "load-balance");
    assert_eq!(node(&xr, "groups", "auto")["strategy"], "round-robin");

    // Verify exclude-type aliases (shadowsocks, socks) and fail-closed invalid filter.
    let edge = r#"
proxies:
  - { name: s1, type: ss, server: 192.0.2.1, port: 8388, cipher: aes-128-gcm, password: p }
  - { name: s2, type: socks5, server: 192.0.2.2, port: 1080 }
  - { name: h1, type: hy2, server: 192.0.2.3, port: 443, password: p }
proxy-groups:
  - name: only-hy2
    type: select
    include-all: true
    exclude-type: "shadowsocks|socks"
  - name: bad-filter
    type: select
    include-all: true
    filter: "[unclosed"
rules:
  - MATCH,only-hy2
"#;
    let ec = run(edge);
    assert_eq!(node(&ec, "groups", "only-hy2")["proxies"], json!(["h1"]));
    assert!(
        !names(&ec, "groups").contains(&"bad-filter".to_owned()),
        "group with all-invalid filter must fail closed and be pruned"
    );
    assert!(warned(&ec, "ignored invalid filter regex"));
}

#[test]
fn reality_without_vision() {
    let xray = json!({ "tag": "plain", "protocol": "vless", "settings": { "address": "a.example",
        "port": 443, "id": "00000000-0000-4000-8000-000000000001" }, "streamSettings": {
        "security": "reality", "realitySettings": { "publicKey": "x", "serverName": "b.example",
            "enable-ech-splice": true, "spliceSecret": "0123456789abcdef" } } });
    let c = run(&xray_with(xray));
    let transport = &node(&c, "outbounds", "plain")["transport"];
    assert_eq!(transport["type"], "reality");
    assert!(transport["config"].get("flow").is_none());
    assert_eq!(transport["config"]["ext"]["enable-dirtls"], false);

    let clash = |flow: &str| {
        run(&format!(
            "proxies:\n- {{name: a, type: vless, server: a.example, port: 443, \
             uuid: 00000000-0000-4000-8000-000000000001, servername: b.example, flow: {flow}, \
             reality-opts: {{public-key: x, ech-splice-secret: 0123456789abcdef}}}}\n\
             - {{name: ok, type: socks5, server: 192.0.2.1, port: 1080}}\nrules: []"
        ))
    };
    let c = clash("xtls-rprx-vision");
    let config = &node(&c, "outbounds", "a")["transport"]["config"];
    assert_eq!(
        config["ext"],
        json!({ "enable-dirtls": true, "splice-secret": "0123456789abcdef" })
    );
    assert!(warned(&clash("xtls-rprx-direct"), "unsupported flow"));
}
