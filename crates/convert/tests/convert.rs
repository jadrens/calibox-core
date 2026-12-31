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
    assert_eq!(
        hy2["security"]["config"],
        json!({ "type": "salamander", "password": "mask-secret", "header": "srtp" })
    );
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
    assert_eq!(dns["ipv6"], false);
    assert_eq!(
        dns["hosts"]["entries"],
        json!({ "router.example": ["192.0.2.1"] })
    );
    assert_eq!(c.config["sniffer"]["override-dest"], false);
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
        (&ss["type"], &ss["allow-udp"]),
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
        assert_eq!(outbound["transport"]["config"]["tfo"], true, "{name}");
        assert!(outbound.get("tfo").is_none());
    }
    let v2ray = "plugin: v2ray-plugin, plugin-opts: {tls: true, skip-cert-verify: true}";
    let v2ray = run(&format!(
        "proxies: [{{name: a, {ss}, {v2ray}}}]\nrules: ['MATCH,DIRECT']"
    ));
    let config = &node(&v2ray, "outbounds", "a")["transport"]["config"];
    assert_eq!(
        *config,
        json!({ "tls": true, "disable-cert-verify": true, "tfo": true })
    );

    assert!(!names(&c, "outbounds").contains(&"other".to_owned()));
    assert!(warned(
        &c,
        "\"other\" skipped: unsupported external plugin some-plugin"
    ));
}

#[test]
fn output_is_yaml_and_warnings_hold_no_credentials() {
    for text in [XRAY, SING_BOX] {
        let c = run(text);
        assert_eq!(
            parse_document(c.to_yaml().strip_prefix("version: 1\n").unwrap()).unwrap(),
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
    assert_eq!(auto["lazy-tester"], true);
    assert_eq!(auto["expected-status"], "204");
    assert_eq!(auto["max-failed-times"], 3);
    assert_eq!(auto["icon"], "https://example.com/hk.png");
    assert_eq!(auto["hide-and-seek"], true);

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
    assert_eq!(transport["config"]["ext"]["dirtls"]["enable"], false);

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
        json!({ "dirtls": { "enable": true, "secret": "0123456789abcdef" } })
    );
    assert!(warned(&clash("xtls-rprx-direct"), "unsupported flow"));
}

#[test]
fn unquoted_reality_short_ids_stay_verbatim_strings() {
    let profile = r#"
x-reality-base: &rbase
  public-key: CQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
  short-id: 0123

proxies:
  - name: leading-zero
    type: vless
    server: 192.0.2.10
    port: 443
    uuid: 00000000-0000-0000-0000-000000000001
    tls: true
    servername: example.com
    flow: xtls-rprx-vision
    reality-opts:
      <<: *rbase

  - name: all-zeros
    type: vless
    server: 192.0.2.11
    port: 443
    uuid: 00000000-0000-0000-0000-000000000001
    tls: true
    servername: example.com
    flow: xtls-rprx-vision
    reality-opts:
      public-key: CQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
      short-id: 00

  - name: sci-hex-even
    type: vless
    server: 192.0.2.12
    port: 443
    uuid: 00000000-0000-0000-0000-000000000001
    tls: true
    servername: example.com
    flow: xtls-rprx-vision
    reality-opts:
      public-key: CQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
      short-id: 1e04

  - name: sci-hex-odd
    type: vless
    server: 192.0.2.13
    port: 443
    uuid: 00000000-0000-0000-0000-000000000001
    tls: true
    servername: example.com
    flow: xtls-rprx-vision
    reality-opts: { public-key: CQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA, short-id: 1e5 }

  - name: eight-digits
    type: vless
    server: 192.0.2.14
    port: 443
    uuid: 00000000-0000-0000-0000-000000000001
    tls: true
    servername: example.com
    flow: xtls-rprx-vision
    reality-opts:
      public-key: CQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
      short-id: 01234567

  - name: quoted-digits
    type: vless
    server: 192.0.2.15
    port: 443
    uuid: 00000000-0000-0000-0000-000000000001
    tls: true
    servername: example.com
    flow: xtls-rprx-vision
    reality-opts:
      public-key: CQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
      short-id: "0189"

  - name: hex-alpha
    type: vless
    server: 192.0.2.16
    port: 443
    uuid: 00000000-0000-0000-0000-000000000001
    tls: true
    servername: example.com
    flow: xtls-rprx-vision
    reality-opts:
      public-key: CQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
      short-id: 0a1b

  - name: empty-short-id
    type: vless
    server: 192.0.2.17
    port: 443
    uuid: 00000000-0000-0000-0000-000000000001
    tls: true
    servername: example.com
    flow: xtls-rprx-vision
    reality-opts:
      public-key: CQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
      short-id: ""
"#;

    let c = run(profile);
    for (node_name, expected) in [
        ("leading-zero", Some("0123")),
        ("all-zeros", Some("00")),
        ("sci-hex-even", Some("1e04")),
        ("sci-hex-odd", Some("1e5")),
        ("eight-digits", Some("01234567")),
        ("quoted-digits", Some("0189")),
        ("hex-alpha", Some("0a1b")),
        ("empty-short-id", None),
    ] {
        let cfg = &node(&c, "outbounds", node_name)["transport"]["config"];
        assert_eq!(
            cfg.get("short-id").and_then(Value::as_str),
            expected,
            "{node_name}"
        );
    }

    let rendered = c.to_yaml();
    for expected in [
        "short-id: \"0123\"",
        "short-id: \"00\"",
        "short-id: \"1e04\"",
        "short-id: \"1e5\"",
        "short-id: \"01234567\"",
    ] {
        assert!(
            rendered.contains(expected),
            "{expected} missing:\n{rendered}"
        );
    }
    let reparsed = parse_document(rendered.strip_prefix("version: 1\n").unwrap()).unwrap();
    assert_eq!(reparsed, Value::Object(c.config.clone()));

    let doc = parse_document(
        r#"
port: 7890
short-id: 0012
short-ids:
  - 0123
  - 00
  - 1e04
  - ~
short_id: 1e5
short_ids:
  - 0042
  - 2e3
shortId: 0007
nested: { shortIds: [0099, 1e2], retries: 03 }
"#,
    )
    .unwrap();
    assert_eq!(doc["port"], json!(7890));
    assert_eq!(doc["short-id"], json!("0012"));
    assert_eq!(doc["short-ids"], json!(["0123", "00", "1e04", null]));
    assert_eq!(doc["short_id"], json!("1e5"));
    assert_eq!(doc["short_ids"], json!(["0042", "2e3"]));
    assert_eq!(doc["shortId"], json!("0007"));
    assert_eq!(doc["nested"]["shortIds"], json!(["0099", "1e2"]));
    assert_eq!(doc["nested"]["retries"], json!(3));
}

#[test]
fn ss_v2ray_plugin_and_shadow_tls_filtering() {
    let profile = r#"
proxies:
  - name: v2-obj-ok
    type: ss
    server: 192.0.2.10
    port: 8388
    cipher: aes-128-gcm
    password: secret-obj-ok-canary
    plugin: v2ray-plugin
    plugin-opts:
      mode: websocket
      mux: false
      v2ray-http-upgrade: false
      host: cdn.example.test
      path: /ws
      tls: true
      skip-cert-verify: true
      headers:
        X-Num: 123
      unknown-opt: secret-unknown-val-canary

  - name: v2-str-ok
    type: ss
    server: 192.0.2.11
    port: 8388
    cipher: aes-128-gcm
    password: secret-str-ok-canary
    plugin: v2ray-plugin
    plugin-opts: "tls;host=ws.example.test;path=/s;skip-cert-verify=1;extra-flag;extra-kv=secret-extra-val-canary"

  - name: v2-mux-skip
    type: ss
    server: 192.0.2.12
    port: 8388
    cipher: aes-128-gcm
    password: secret-mux-canary
    plugin: v2ray-plugin
    plugin-opts: { mode: websocket, mux: true }

  - name: v2-quic-skip
    type: ss
    server: 192.0.2.13
    port: 8388
    cipher: aes-128-gcm
    password: secret-quic-canary
    plugin: v2ray-plugin
    plugin-opts: { mode: quic }

  - name: v2-upgrade-skip
    type: ss
    server: 192.0.2.14
    port: 8388
    cipher: aes-128-gcm
    password: secret-upgrade-canary
    plugin: v2ray-plugin
    plugin-opts: { mode: websocket, v2ray-http-upgrade: true }

  - name: v2-str-mux-skip
    type: ss
    server: 192.0.2.15
    port: 8388
    cipher: aes-128-gcm
    password: secret-strmux-canary
    plugin: v2ray-plugin
    plugin-opts: "tls;mux"

  - name: v2-str-mux1-skip
    type: ss
    server: 192.0.2.16
    port: 8388
    cipher: aes-128-gcm
    password: secret-strmux1-canary
    plugin: v2ray-plugin
    plugin-opts: "tls;mux=1"

  - name: v2-str-quic-skip
    type: ss
    server: 192.0.2.17
    port: 8388
    cipher: aes-128-gcm
    password: secret-strquic-canary
    plugin: v2ray-plugin
    plugin-opts: "mode=quic"

  - name: v2-str-upgrade-skip
    type: ss
    server: 192.0.2.18
    port: 8388
    cipher: aes-128-gcm
    password: secret-strupgrade-canary
    plugin: v2ray-plugin
    plugin-opts: "tls;v2ray-http-upgrade"

  - name: shadow-tls-lower
    type: ss
    server: 192.0.2.19
    port: 8388
    cipher: aes-128-gcm
    password: secret-stls-canary
    plugin: shadow-tls
    plugin-opts: { host: example.com, password: secret-stls-pw-canary }

  - name: shadow-tls-mixed
    type: ss
    server: 192.0.2.20
    port: 8388
    cipher: aes-128-gcm
    password: secret-stls2-canary
    plugin: Shadow-TLS

proxy-groups:
  - name: Main
    type: select
    include-all: true
"#;

    let c = run(profile);
    assert_eq!(names(&c, "outbounds"), ["v2-obj-ok", "v2-str-ok"]);
    assert_eq!(
        node(&c, "groups", "Main")["proxies"],
        json!(["v2-obj-ok", "v2-str-ok"])
    );

    assert_eq!(
        node(&c, "outbounds", "v2-obj-ok")["transport"],
        json!({
            "type": "ws-plug-v2ray",
            "config": {
                "mode": "websocket",
                "mux": false,
                "host": "cdn.example.test",
                "path": "/ws",
                "tls": true,
                "disable-cert-verify": true,
                "headers": { "X-Num": "123" }
            }
        })
    );
    assert_eq!(
        node(&c, "outbounds", "v2-str-ok")["transport"],
        json!({
            "type": "ws-plug-v2ray",
            "config": {
                "host": "ws.example.test",
                "path": "/s",
                "tls": true,
                "disable-cert-verify": true
            }
        })
    );

    assert!(warned(
        &c,
        "\"v2-obj-ok\": ignored v2ray-plugin option unknown-opt"
    ));
    assert!(warned(
        &c,
        "\"v2-str-ok\": ignored v2ray-plugin option extra-flag"
    ));
    assert!(warned(
        &c,
        "\"v2-str-ok\": ignored v2ray-plugin option extra-kv"
    ));
    assert!(warned(&c, "\"v2-mux-skip\" skipped: v2ray-plugin mux"));
    assert!(warned(
        &c,
        "\"v2-quic-skip\" skipped: v2ray-plugin mode quic"
    ));
    assert!(warned(
        &c,
        "\"v2-upgrade-skip\" skipped: v2ray-plugin http-upgrade"
    ));
    assert!(warned(&c, "\"v2-str-mux-skip\" skipped: v2ray-plugin mux"));
    assert!(warned(&c, "\"v2-str-mux1-skip\" skipped: v2ray-plugin mux"));
    assert!(warned(
        &c,
        "\"v2-str-quic-skip\" skipped: v2ray-plugin mode quic"
    ));
    assert!(warned(
        &c,
        "\"v2-str-upgrade-skip\" skipped: v2ray-plugin http-upgrade"
    ));
    assert!(warned(&c, "\"shadow-tls-lower\" skipped: shadow-tls"));
    assert!(warned(&c, "\"shadow-tls-mixed\" skipped: shadow-tls"));

    let log = c.warnings.join("\n");
    for secret in [
        "secret-obj-ok-canary",
        "secret-unknown-val-canary",
        "secret-str-ok-canary",
        "secret-extra-val-canary",
        "secret-mux-canary",
        "secret-quic-canary",
        "secret-upgrade-canary",
        "secret-strmux-canary",
        "secret-strmux1-canary",
        "secret-strquic-canary",
        "secret-strupgrade-canary",
        "secret-stls-canary",
        "secret-stls-pw-canary",
        "secret-stls2-canary",
    ] {
        assert!(!log.contains(secret), "warning leaked {secret}: {log}");
    }
}

#[test]
fn dialer_proxy_topology_cycles_depth_and_dangling_chains() {
    let mut proxies = String::from(
        r#"proxies:
  - { name: ok-node, type: socks5, server: 192.0.2.1, port: 1080 }
  - { name: self-loop, type: socks5, server: 192.0.2.2, port: 1080, dialer-proxy: self-loop }
  - { name: cycle-a, type: socks5, server: 192.0.2.3, port: 1080, dialer-proxy: cycle-b }
  - { name: cycle-b, type: socks5, server: 192.0.2.4, port: 1080, dialer-proxy: cycle-a }
  - { name: behind-cycle, type: socks5, server: 192.0.2.5, port: 1080, dialer-proxy: cycle-a }
  - { name: missing-up, type: socks5, server: 192.0.2.6, port: 1080, dialer-proxy: does-not-exist }
  - { name: reject-up, type: socks5, server: 192.0.2.7, port: 1080, dialer-proxy: REJECT }
  - { name: sip003-chained, type: ss, server: 192.0.2.8, port: 8388, cipher: aes-128-gcm, password: p, plugin: custom-plugin, dialer-proxy: ok-node }
  - { name: behind-dg, type: socks5, server: 192.0.2.9, port: 1080, dialer-proxy: dg-partial }
  - { name: self-via-dg, type: socks5, server: 192.0.2.10, port: 1080, dialer-proxy: dg-self }
  - { name: hop-1, type: socks5, server: 192.0.2.101, port: 1080 }
"#,
    );
    for i in 2..=17 {
        proxies.push_str(&format!(
            "  - {{ name: hop-{i}, type: socks5, server: 192.0.2.{}, port: 1080, dialer-proxy: hop-{} }}\n",
            100 + i,
            i - 1
        ));
    }
    proxies.push_str(
        r#"proxy-groups:
  - { name: dg-partial, type: dialer, proxies: [ok-node, cycle-a] }
  - { name: dg-self, type: dialer, proxies: [ok-node, self-via-dg] }
  - { name: all-dead, type: select, proxies: [cycle-a, cycle-b, hop-17, missing-up] }
  - { name: main, type: select, include-all: true }
rules:
  - MATCH,main
"#,
    );

    let c = run(&proxies);
    let mut expected = vec!["ok-node".to_owned(), "behind-dg".to_owned()];
    for i in 1..=16 {
        expected.push(format!("hop-{i}"));
    }
    assert_eq!(names(&c, "outbounds"), expected);
    assert_eq!(node(&c, "groups", "main")["proxies"], json!(expected));
    assert_eq!(
        node(&c, "groups", "dg-partial")["proxies"],
        json!(["ok-node"])
    );
    assert_eq!(node(&c, "groups", "dg-self")["proxies"], json!(["ok-node"]));
    assert!(!names(&c, "groups").contains(&"all-dead".to_owned()));

    for skipped in [
        "self-loop",
        "cycle-a",
        "cycle-b",
        "behind-cycle",
        "missing-up",
        "reject-up",
        "self-via-dg",
        "hop-17",
    ] {
        assert!(
            warned(&c, &format!("\"{skipped}\" skipped: its upstream")),
            "expected warning for {skipped}: {:?}",
            c.warnings
        );
    }
    assert!(
        warned(
            &c,
            "\"sip003-chained\" skipped: unsupported external plugin custom-plugin"
        ),
        "expected warning for sip003-chained: {:?}",
        c.warnings
    );
}

#[test]
fn chained_hy2_strips_hop_ports_and_keeps_dialer_proxy() {
    let profile = r#"
proxies:
  - { name: hop-up, type: socks5, server: 192.0.2.1, port: 1080 }
  - name: hy2-direct
    type: hysteria2
    server: hy2.example.test
    port: 443
    ports: 20000-20010
    hop-interval: 45
    password: secret-hy2-direct-canary
  - name: hy2-chained-plain
    type: hy2
    server: hy2-plain.example.test
    port: 443
    ports: 21000-21010
    hop-interval: 30
    password: secret-hy2-plain-canary
    dialer-proxy: hop-up
  - name: hy2-chained-brutal
    type: hy2
    server: hy2-brutal.example.test
    port: 443
    ports: 22000-22010
    hop-interval: 30
    up: 50
    down: 200
    password: secret-hy2-brutal-canary
    dialer-proxy: hop-up
rules:
  - MATCH,DIRECT
"#;

    let c = run(profile);

    let direct = node(&c, "outbounds", "hy2-direct");
    assert_eq!(direct["ext"]["hop-ports"], "20000-20010");
    assert_eq!(direct["ext"]["hop-interval"], 45);

    let plain = node(&c, "outbounds", "hy2-chained-plain");
    assert_eq!(plain["dialer-proxy"], "hop-up");
    assert!(plain.get("ext").is_none());
    assert!(plain.get("ports").is_none());

    let brutal = node(&c, "outbounds", "hy2-chained-brutal");
    assert_eq!(brutal["dialer-proxy"], "hop-up");
    assert!(brutal.get("ext").is_none());
    assert_eq!(
        brutal["quic"]["brutal"],
        json!({ "up": "50 mbps", "down": "200 mbps" })
    );

    for name in ["hy2-chained-plain", "hy2-chained-brutal"] {
        assert!(
            warned(
                &c,
                &format!("proxy \"{name}\": port hopping is off behind an upstream hop")
            ),
            "missing warning for {name}: {:?}",
            c.warnings
        );
    }
    let log = c.warnings.join("\n");
    for secret in [
        "secret-hy2-direct-canary",
        "secret-hy2-plain-canary",
        "secret-hy2-brutal-canary",
    ] {
        assert!(!log.contains(secret), "warning leaked {secret}: {log}");
    }
}

#[test]
fn subscription_sanitization_handles_anchors_casing_inline_keys_and_cascades() {
    let native = r#"
version: 1
config:
  DATA_DIR: /var/lib/custom
  UPDATES:
    geoip:
      url: https://updates.example.com/geoip.dat
api:
  enable: true
  listen: 127.0.0.1:19090
  UI: /srv/dashboard
MITM:
  enable: true
CAPTURE:
  enable: true
inbounds:
  - name: sip-in
    type: ss
    listen: 127.0.0.1:8388
    cipher: aes-128-gcm
    password: secret
    transport:
      type: TCP_PLUG_SIP003
      config:
        plugin: helper-bin
  - name: v2ray-str-in
    type: ss
    listen: 127.0.0.1:8389
    cipher: aes-128-gcm
    password: secret
    transport:
      type: ws-plug-v2ray
      config: "tls;host=ws.example.com;cert=-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----;key=-----BEGIN PRIVATE KEY-----\nMIIE\n-----END PRIVATE KEY-----"
outbounds:
  - name: anchor-src
    type: hy2
    server: 192.0.2.10
    port: 443
    auth: pw
    security:
      type: masque
      config:
        type: file
        dir: /srv/www
    tls: &tls_tpl
      server-name: hy2.example.com
      CA_FILE: /etc/ssl/ca.pem
      CLIENT_CERT_FILE: /etc/ssl/client.crt
      client-key:
        - "-----BEGIN PRIVATE KEY-----\nMIIE\n-----END PRIVATE KEY-----"
      ca:
        - "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----"
  - name: ts-out
    type: tailscale
    STATE_DIR: /var/lib/tailscale-custom
    CA_FILE: /etc/ssl/ts.pem
    tls:
      <<: *tls_tpl
  - name: ftcp-out
    type: vless
    server: 192.0.2.11
    port: 443
    uuid: 11111111-1111-4111-8111-111111111111
    transport:
      type: adtp-ftcp
      config:
        psk: 0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef
        EBPF_OBJECT: /opt/custom.o
  - name: ext-out
    type: ss
    server: 192.0.2.12
    port: 8388
    cipher: aes-128-gcm
    password: secret
    transport:
      type: tcp-plug-sip003
      config:
        plugin: obfs-helper
  - name: detour-over-ext
    type: socks5
    server: 192.0.2.13
    port: 1080
    dialer-proxy: ext-out
groups:
  - name: PrunedDialer
    type: dialer
    proxies: [ext-out]
  - name: PrunedSelect
    type: select
    proxies: [ext-out, detour-over-ext]
  - name: MainSelect
    type: select
    proxies: [detour-over-ext, anchor-src]
route:
  - "IN-NAME,sip-in,MainSelect"
  - "DOMAIN,one.example.com,PrunedSelect"
  - "MATCH,PrunedSelect"
"#;

    let c = run(native);
    assert_eq!(c.format, Format::Calibox);
    assert!(c.sanitized);
    assert!(c.config.get("MITM").is_none());
    assert!(c.config.get("CAPTURE").is_none());
    assert!(c.config["config"].get("DATA_DIR").is_none());
    assert!(c.config["config"].get("UPDATES").is_none());
    assert!(c.config["api"].get("UI").is_none());

    assert_eq!(names(&c, "inbounds"), ["v2ray-str-in"]);
    let v2_in_cfg = c.config["inbounds"][0]["transport"]["config"]
        .as_str()
        .unwrap();
    assert!(v2_in_cfg.contains("-----BEGIN CERTIFICATE-----"));
    assert!(v2_in_cfg.contains("-----BEGIN PRIVATE KEY-----"));

    assert_eq!(names(&c, "outbounds"), ["anchor-src", "ts-out", "ftcp-out"]);
    let hy2 = node(&c, "outbounds", "anchor-src");
    assert!(hy2.get("security").is_none());
    assert!(hy2["tls"].get("CA_FILE").is_none());
    assert!(hy2["tls"].get("CLIENT_CERT_FILE").is_none());
    assert!(hy2["tls"].get("client-key").is_none());
    assert!(hy2["tls"].get("ca").is_some());

    let ts = node(&c, "outbounds", "ts-out");
    assert!(ts.get("STATE_DIR").is_none());
    assert!(ts.get("CA_FILE").is_none());
    assert!(ts["tls"].get("CA_FILE").is_none());

    let ftcp = node(&c, "outbounds", "ftcp-out");
    assert!(ftcp["transport"]["config"].get("EBPF_OBJECT").is_none());

    assert_eq!(names(&c, "groups"), ["MainSelect"]);
    assert_eq!(
        node(&c, "groups", "MainSelect")["proxies"],
        json!(["anchor-src"])
    );
    assert_eq!(c.config["route"], json!(["MATCH,MainSelect"]));
}

#[test]
fn a_controller_without_a_host_listens_on_both_families() {
    let listen = |yaml: &str| {
        let c = run(&format!("{yaml}\nproxies: []\nrules: ['MATCH,DIRECT']\n"));
        c.config["api"]["listen"].clone()
    };
    let open = "external-controller: ':9091'\nsecret: x";
    assert_eq!(listen(open), "[::]:9091");
    assert_eq!(listen("external-controller: ':9091'"), "127.0.0.1:9091");
    let ipv4 = "external-controller: '0.0.0.0:9091'\nsecret: x";
    assert_eq!(listen(ipv4), "0.0.0.0:9091");
}

#[test]
fn share_links() {
    let key = "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE";
    let id = "11111111-1111-4111-8111-111111111111";
    let text = format!(
        "# mixed\n\
         vless://{id}@[2001:db8::1]:443?encryption=none&security=reality&type=tcp&sni=a.test&fp=chrome&pbk={key}&sid=00e1&flow=xtls-rprx-vision#R%20%E9%A6%99%E6%B8%AF\n\
         VLESS://{id}@ws.test:443?security=tls&type=ws&path=%2Fp%3Fed%3D2048&host=h.test&sni=s.test&alpn=h2,http%2F1.1#ws\n\
         vless://{id}@x.test:443?security=tls&type=xhttp&path=%2Fx&mode=packet-up&extra=%7B%22xPaddingBytes%22%3A%22100-200%22%7D#ws\n\
         hy2://p%40ss:w@h.test:443,5000-6000/?insecure=1&obfs=salamander&obfs-password=o%2Bo+o#hop\n\
         hysteria2://pw@h.test?sni=s.test#default-port\n\
         tuic://{id}:p%3Aw@t.test:443?congestion_control=bbr&udp_relay_mode=native&alpn=h3&sni=s.test#tuic\n\
         anytls://pw@a.test:443/?sni=s.test#any\n\
         ss://YWVzLTEyOC1nY206cHc@s.test:8388/?plugin=obfs-local%3Bobfs%3Dhttp%3Bobfs-host%3Dc.test#sip002\n\
         ss://2022-blake3-aes-128-gcm:AAAAAAAAAAAAAAAAAAAAAA%3D%3D@s.test:8388#ss2022\n\
         ss://YWVzLTEyOC1nY206cHdAcy50ZXN0OjgzODg=#legacy\n\
         tsubasa://pw@t.test:443?look=quic&sni=c.test#tsu\n\
         tsubasa://pw@t.test:443?look=quic&ports=8443,9000-9001#tsu-ports\n\
         trojan://pw@t.test:443#no\n\
         vless://{id}@g.test:443?type=grpc#grpc\n\
         vless://{id}@g.test:0#port\n"
    );
    let c = run(&text);
    assert_eq!(
        names(&c, "outbounds"),
        [
            "R 香港",
            "ws",
            "ws 2",
            "hop",
            "default-port",
            "tuic",
            "any",
            "sip002",
            "ss2022",
            "legacy",
            "tsu",
            "tsu-ports"
        ]
    );
    let reality = node(&c, "outbounds", "R 香港");
    assert_eq!(reality["server"], "2001:db8::1");
    assert_eq!(
        reality["transport"],
        json!({ "type": "reality", "config": {
            "server-name": "a.test", "public-key": key, "short-id": "00e1",
            "flow": "xtls-rprx-vision", "client-fingerprint": "chrome"
        }})
    );
    assert_eq!(
        node(&c, "outbounds", "ws")["transport"],
        json!({ "type": "wss", "config": {
            "path": "/p", "max-early-data": 2048, "headers": { "Host": "h.test" },
            "tls": { "server-name": "s.test", "alpn": ["h2", "http/1.1"] }
        }})
    );
    let xhttp = &node(&c, "outbounds", "ws 2")["transport"]["config"];
    assert_eq!(xhttp["mode"], "packet-up");
    assert_eq!(xhttp["x-padding-bytes"], "100-200");
    let hop = node(&c, "outbounds", "hop");
    assert_eq!(hop["password"], "p@ss:w");
    assert_eq!(hop["port"], 443);
    assert_eq!(hop["ext"]["hop-ports"], "443,5000-6000");
    assert_eq!(hop["security"]["config"]["password"], "o+o+o");
    assert_eq!(hop["tls"]["disable-cert-verify"], true);
    assert_eq!(node(&c, "outbounds", "default-port")["port"], 443);
    assert_eq!(node(&c, "outbounds", "tuic")["password"], "p:w");
    assert_eq!(
        node(&c, "outbounds", "sip002")["transport"],
        json!({ "type": "tcp-plug-obfs", "config": { "mode": "http", "host": "c.test" } })
    );
    assert_eq!(node(&c, "outbounds", "ss2022")["type"], "ss2022");
    assert_eq!(node(&c, "outbounds", "legacy")["server"], "s.test");
    assert_eq!(node(&c, "outbounds", "tsu")["pq"], false);
    let ports = node(&c, "outbounds", "tsu-ports");
    assert_eq!(ports["port"], 8443);
    assert_eq!(ports["servers"], json!(["t.test:9000", "t.test:9001"]));
    assert!(ports.get("look-name").is_none());
    assert!(warned(&c, "does not support trojan"));
    assert!(warned(&c, "unsupported VLESS network grpc"));
    assert!(warned(&c, "invalid port"));
    assert!(!c.warnings.iter().any(|w| w.contains(id)));
}

const WG_KEY: &str = "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=";
const WG_PEER: &str = "/+8CAgICAgICAgICAgICAgICAgICAgICAgICAgICAgI=";
const WG_SHARED: &str = "AwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwMDAwM=";

/// What every format gives for the same node.
fn wireguard_node(name: &str) -> Value {
    json!({
        "name": name, "type": "wireguard", "server": "192.0.2.7", "port": 51820,
        "private-key": WG_KEY, "public-key": WG_PEER, "preshared-key": WG_SHARED,
        "addresses": ["10.0.0.2", "fd00::2"], "reserved": [1, 2, 3], "mtu": 1408,
        "persistent-keepalive": 25
    })
}

#[test]
fn wireguard_from_every_format() {
    let peer = json!({
        "address": "192.0.2.7", "port": 51820, "public_key": WG_PEER,
        "pre_shared_key": WG_SHARED, "allowed_ips": ["0.0.0.0/0", "::/0"],
        "persistent_keepalive_interval": 25, "reserved": [1, 2, 3]
    });
    let clash = json!({ "proxies": [
        { "name": "wg", "type": "wireguard", "server": "192.0.2.7", "port": 51820,
          "ip": "10.0.0.2/32", "ipv6": "fd00::2", "private-key": WG_KEY, "public-key": WG_PEER,
          "pre-shared-key": WG_SHARED, "reserved": "AQID", "mtu": 1408,
          "persistent-keepalive": 25 },
        { "name": "peers", "type": "wireguard", "ip": "10.0.0.2", "ipv6": "fd00::2",
          "private-key": WG_KEY, "mtu": 1408, "persistent-keepalive": 25,
          "peers": [{ "server": "192.0.2.7", "port": 51820, "public-key": WG_PEER,
            "pre-shared-key": WG_SHARED, "allowed-ips": ["0.0.0.0/0"], "reserved": [1, 2, 3] }] }
    ]});
    let c = run(&clash.to_string());
    assert_eq!(node(&c, "outbounds", "wg"), &wireguard_node("wg"));
    assert_eq!(node(&c, "outbounds", "peers"), &wireguard_node("peers"));

    let sing_box = json!({
        "outbounds": [
            { "type": "wireguard", "tag": "old", "server": "192.0.2.7", "server_port": 51820,
              "local_address": ["10.0.0.2/32", "fd00::2/128"], "private_key": WG_KEY,
              "peer_public_key": WG_PEER, "pre_shared_key": WG_SHARED, "reserved": [1, 2, 3],
              "mtu": 1408, "persistent_keepalive_interval": 25 }
        ],
        "endpoints": [
            { "type": "wireguard", "tag": "wg", "address": ["10.0.0.2/32", "fd00::2/128"],
              "private_key": WG_KEY, "mtu": 1408, "peers": [peer] },
            { "type": "tailscale", "tag": "ts" }
        ],
        "route": { "final": "wg" }
    });
    let c = run(&sing_box.to_string());
    assert_eq!(node(&c, "outbounds", "old"), &wireguard_node("old"));
    assert_eq!(node(&c, "outbounds", "wg"), &wireguard_node("wg"));
    assert_eq!(c.config["route"], json!(["MATCH,wg"]));
    assert!(warned(&c, "unsupported type tailscale"));

    let c = run(&xray_with(json!({
        "tag": "wg", "protocol": "wireguard", "settings": {
            "secretKey": WG_KEY, "address": ["10.0.0.2/32", "fd00::2/128"],
            "reserved": [1, 2, 3], "mtu": 1408, "peers": [{
                "endpoint": "192.0.2.7:51820", "publicKey": WG_PEER, "preSharedKey": WG_SHARED,
                "keepAlive": 25, "allowedIPs": ["0.0.0.0/0", "::/0"] }]
        }
    })));
    assert_eq!(node(&c, "outbounds", "wg"), &wireguard_node("wg"));

    // With and without percent-encoded keys.
    let encoded = WG_PEER.replace('/', "%2F").replace('+', "%2B");
    for (scheme, peer) in [("wireguard", WG_PEER), ("wg", encoded.as_str())] {
        let c = run(&format!(
            "{scheme}://{WG_KEY}@192.0.2.7:51820?publickey={peer}&presharedkey={WG_SHARED}\
             &address=10.0.0.2/32,fd00::2/128&reserved=1,2,3&mtu=1408&keepalive=25#wg"
        ));
        assert_eq!(node(&c, "outbounds", "wg"), &wireguard_node("wg"));
        assert!(c.warnings.is_empty(), "{:?}", c.warnings);
    }
}

#[test]
fn wireguard_nodes_the_core_would_refuse_are_skipped() {
    let base = json!({
        "type": "wireguard", "server": "192.0.2.7", "port": 51820, "ip": "10.0.0.2",
        "private-key": WG_KEY, "public-key": WG_PEER
    });
    let with = |name: &str, change: Value| {
        let mut proxy = base.clone();
        proxy["name"] = json!(name);
        for (key, value) in change.as_object().unwrap() {
            proxy[key] = value.clone();
        }
        proxy
    };
    let c = run(&json!({ "proxies": [
        with("short-key", json!({ "public-key": "c2hvcnQ=" })),
        with("no-key", json!({ "private-key": null })),
        with("no-address", json!({ "ip": null })),
        with("bad-shared", json!({ "pre-shared-key": "x" })),
        with("bad-reserved", json!({ "reserved": [1, 2, 300] })),
        with("two-peers", json!({ "peers": [{}, {}] })),
        with("amnezia", json!({ "amnezia-wg-option": { "jc": 5 } })),
        with("changed", json!({
            "ip": ["10.0.0.2/32", "10.0.0.3/32"], "mtu": 1200, "udp": false,
            "allowed-ips": ["10.0.0.0/8"], "remote-dns-resolve": true,
            "dns": ["system", "10.0.0.1", "fd00::1", "tls://[fd00::1]", "https://dns.test/dns-query"]
        })),
    ]}).to_string());
    assert_eq!(names(&c, "outbounds"), ["changed"]);
    let node = node(&c, "outbounds", "changed");
    assert_eq!(node["addresses"], json!(["10.0.0.2"]));
    assert_eq!(node["mtu"], 1280);
    assert_eq!(node["allow-udp"], false);
    assert_eq!(
        node["dns"],
        json!(["10.0.0.1", "https://dns.test/dns-query"])
    );
    for text in [
        "10.0.0.3",
        "mtu 1200",
        "allowed-ips",
        "several peers",
        "AmneziaWG",
    ] {
        assert!(warned(&c, text), "{text}: {:?}", c.warnings);
    }
    assert!(
        !c.warnings
            .iter()
            .any(|w| w.contains(WG_KEY) || w.contains(WG_PEER))
    );
}
