use std::path::{Path, PathBuf};

use calibox_transport::privilege::Capabilities;
use serde_json::json;

use crate::*;

/// `file` as the config stores it, with the separator of this system.
fn beside(dir: &str, file: &str) -> String {
    Path::new(dir).join(file).to_str().unwrap().to_owned()
}

#[test]
fn version_is_only_allowed_in_the_first_line() {
    let parse = |text: &str| Config::parse(Path::new("cfg.yaml"), text);
    let rest =
        "inbounds:\n  - { name: a, type: mixed, listen: '127.0.0.1:1' }\nroute: ['MATCH,DIRECT']\n";
    for head in ["", "version: 1\n", "\n\r\nversion: 2 # x\n"] {
        parse(&format!("{head}{rest}")).unwrap();
    }
    for bad in [
        format!("# a\nversion: 1\n{rest}"),
        format!("{rest}version: 1\n"),
        format!("version: 1\nversion: 1\n{rest}"),
        format!("version: 3\n{rest}"),
        format!("version: a\n{rest}"),
    ] {
        assert!(parse(&bad).is_err(), "{bad}");
    }
    let error = parse("version: 1\nroute: []\nbad: 1\n").err().unwrap();
    assert!(error.to_string().contains("line 3"), "{error}");
}

#[test]
fn version_1_may_have_the_linux_options_of_tun_in_their_old_place() {
    let text = "\
inbounds:
  - { name: a, type: mixed, listen: '127.0.0.1:1' }
proxy:
  tun:
    inbound: a
    auto-route: true
    route-mode: white
route: ['MATCH,DIRECT']
";
    let parse = |text: &str| Config::parse_unvalidated(Path::new("cfg.yaml"), text);
    for head in ["", "version: 1\n"] {
        let config = parse(&format!("{head}{text}")).unwrap();
        let options = config.proxy.tun.unwrap().options;
        assert_eq!(options.linux.route_mode, calibox_tun::RouteMode::White);
    }
    let error = parse(&format!("version: 2\n{text}")).err().unwrap();
    assert!(error.to_string().contains("route-mode"), "{error}");
}

#[test]
fn core_config_block_parses_all_fields_and_rejects_stray_top_level_keys() {
    let base = |extra: &str| {
        format!(
            r#"
inbounds:
  - {{ name: local, type: socks5, listen: '127.0.0.1:17891' }}
route:
  - 'MATCH,DIRECT'
{extra}
"#
        )
    };

    let minimal = Config::parse(Path::new("cfg.yaml"), &base("")).unwrap();
    assert_eq!(minimal.config.mode, Mode::Rule);
    assert_eq!(
        minimal.config.mode_switch_behavior,
        ModeSwitchBehavior::ResetConn
    );
    assert!(!minimal.config.persist.runtime_config);
    assert!(!minimal.config.persist.test_history);
    assert!(minimal.config.persist.route && minimal.mitm.persist && minimal.capture.persist);
    assert!(!minimal.api.enable);
    assert!(!minimal.api.manage);
    assert!(minimal.api.redact_logs);
    assert_eq!(minimal.api.listen, "127.0.0.1:19090".parse().unwrap());
    assert!(minimal.api.ui.is_none());

    let full = Config::parse(
        Path::new("dir/cfg.yaml"),
        &base(
            r#"
config:
  data-dir: ./state
  mode: global
  mode-switch-behavior: keep-conn
  persist:
    test-history: true
    runtime-config: true
  updates:
    core: { url: 'https://updates.example.org/core' }
api:
  enable: true
  listen: '127.0.0.1:19090'
  secret: test-secret
  ui: ./dashboard
"#,
        ),
    )
    .unwrap();
    assert_eq!(full.config.data_dir, Some(PathBuf::from("dir/./state")));
    assert!(full.api.enable);
    assert_eq!(full.api.listen, "127.0.0.1:19090".parse().unwrap());
    assert_eq!(full.api.secret.as_deref(), Some("test-secret"));
    assert_eq!(full.api.ui, Some(PathBuf::from("dir/./dashboard")));
    assert_eq!(full.config.mode, Mode::Global);
    assert_eq!(
        full.config.mode_switch_behavior,
        ModeSwitchBehavior::KeepConn
    );
    assert_eq!(
        Config::parse(
            Path::new("cfg.yaml"),
            &base("config:\n  mode-switch-behavior: reset-conn")
        )
        .unwrap()
        .config
        .mode_switch_behavior,
        ModeSwitchBehavior::ResetConn
    );
    for invalid in ["trans-conn", "bogus"] {
        assert!(
            Config::parse(
                Path::new("cfg.yaml"),
                &base(&format!("config:\n  mode-switch-behavior: {invalid}"))
            )
            .is_err(),
            "expected invalid mode-switch-behavior {invalid:?} to fail"
        );
    }
    assert!(full.config.persist.runtime_config);
    assert!(full.config.persist.test_history);
    assert!(full.config.updates.core.is_some());
    assert_eq!(full.config.updates.schedules().count(), 1);
    assert!(
        Config::parse(
            Path::new("cfg.yaml"),
            &base("config:\n  updates:\n    core: { url: 'https://updates.example.org/core', sha256: 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa' }")
        )
        .is_err()
    );

    let auto_updates = Config::parse(
        Path::new("cfg.yaml"),
        &base(
            r#"
config:
  updates:
    core:
      url: 'https://updates.example.org/core'
      interval: 0
    geoip:
      url: 'https://updates.example.org/geoip.dat'
    geosite:
      url: 'https://updates.example.org/geosite.dat'
      interval: 3600
    asn:
      url: 'https://updates.example.org/ASN.mmdb'
      interval: 7d
    ui:
      url: 'https://updates.example.org/ui.zip'
      interval: 1d12h
"#,
        ),
    )
    .unwrap();
    let schedules: Vec<_> = auto_updates
        .config
        .updates
        .schedules()
        .map(|(kind, interval)| (kind, interval.as_secs()))
        .collect();
    assert_eq!(
        schedules,
        [
            ("geoip", 86_400),
            ("geosite", 3600),
            ("asn", 604_800),
            ("ui", 129_600)
        ]
    );

    for bad_updates in [
        "config:\n  updates:\n    interval: 24h",
        "config:\n  updates:\n    ui: { url: 'https://updates.example.org/ui.zip', interval: -10 }",
        "config:\n  updates:\n    ui: { url: 'https://updates.example.org/ui.zip', interval: '' }",
        "config:\n  updates:\n    ui: { url: 'https://updates.example.org/ui.zip', interval: 10ms }",
        "config:\n  updates:\n    ui: { url: 'https://updates.example.org/ui.zip', interval: 366d }",
        "config:\n  updates:\n    enable-auto: true",
    ] {
        assert!(
            Config::parse(Path::new("cfg.yaml"), &base(bad_updates)).is_err(),
            "expected error for: {bad_updates}"
        );
    }

    let api_default_listen =
        Config::parse(Path::new("cfg.yaml"), &base("api: { enable: true }")).unwrap();
    assert!(api_default_listen.api.enable);
    assert!(api_default_listen.api.redact_logs);
    assert_eq!(
        api_default_listen.api.listen,
        "127.0.0.1:19090".parse().unwrap()
    );

    let api_no_redact =
        Config::parse(Path::new("cfg.yaml"), &base("api: { redact-logs: false }")).unwrap();
    assert!(!api_no_redact.api.redact_logs);

    let api_manage_ok = Config::parse(
        Path::new("cfg.yaml"),
        &base("api: { enable: true, secret: 's3cr3t', manage: true }"),
    )
    .unwrap();
    assert!(api_manage_ok.api.manage);

    let api_manage_disabled_ok = Config::parse(
        Path::new("cfg.yaml"),
        &base("api: { enable: false, secret: 's3cr3t', manage: true }"),
    )
    .unwrap();
    assert!(api_manage_disabled_ok.api.manage);

    for bad_manage in [
        "api: { manage: true }",
        "api: { enable: true, manage: true }",
        "api: { enable: true, secret: '', manage: true }",
        "api: { enable: true, secret: '   ', manage: true }",
    ] {
        let err = Config::parse(Path::new("cfg.yaml"), &base(bad_manage))
            .err()
            .unwrap();
        assert!(
            format!("{err:#}").contains("api.manage requires api.secret"),
            "unexpected error for {bad_manage}: {err:#}"
        );
    }

    for bad_secret_type in [
        "api: { secret: [secret_item_987654321] }",
        "api: { secret: { token: secret_item_987654321 } }",
    ] {
        let err = Config::parse(Path::new("cfg.yaml"), &base(bad_secret_type))
            .err()
            .unwrap();
        assert!(
            !format!("{err:#}").contains("987654321"),
            "secret type error must not echo value: {err:#}"
        );
    }

    let api_disabled_nonloopback = Config::parse(
        Path::new("cfg.yaml"),
        &base("api: { listen: '0.0.0.0:19090' }"),
    )
    .unwrap();
    assert!(!api_disabled_nonloopback.api.enable);

    let api_disabled_explicit = Config::parse(
        Path::new("cfg.yaml"),
        &base("api: { enable: false, listen: '0.0.0.0:19090' }"),
    )
    .unwrap();
    assert!(!api_disabled_explicit.api.enable);

    let api_disabled_conflict = Config::parse(
        Path::new("cfg.yaml"),
        &base("api: { enable: false, listen: '127.0.0.1:17891' }"),
    )
    .unwrap();
    assert!(!api_disabled_conflict.api.enable);

    assert!(
        Config::parse(
            Path::new("cfg.yaml"),
            &base("api: { enable: true, listen: '0.0.0.0:19090' }"),
        )
        .is_err()
    );
    assert!(
        Config::parse(
            Path::new("cfg.yaml"),
            &base("api: { enable: true, listen: '127.0.0.1:0' }"),
        )
        .is_err()
    );
    assert!(
        Config::parse(
            Path::new("cfg.yaml"),
            &base("api: { enable: true, listen: '127.0.0.1:17891' }"),
        )
        .is_err()
    );

    assert!(Config::parse(Path::new("cfg.yaml"), &base("api: { ui: '' }")).is_err());

    for stray in [
        "data-dir: .",
        "external-controller: '127.0.0.1:19090'",
        "secret: s",
        "ui: ./dashboard",
        "external-ui: ./dashboard",
        "listen: '127.0.0.1:19090'",
        "mode: rule",
        "persist: {test-history: true}",
        "config:\n  find-process-mode: always",
        "config:\n  enable-persist-runtime-config: true",
        "config:\n  enable-save-test-history: true",
        "perf:\n  route: {find-process: strict}",
        "perf:\n  route: {find-socket: true}",
        "perf:\n  find-process: always",
        "updates: {}",
        "unknown-top-key: 1",
        "config:\n  external-controller: '127.0.0.1:19090'",
        "config:\n  secret: s",
        "config:\n  ui: ./dashboard",
    ] {
        assert!(
            Config::parse(Path::new("cfg.yaml"), &base(stray)).is_err(),
            "stray/misplaced key must fail: {stray}"
        );
    }
}

#[test]
fn tcp_and_udp_listeners_can_share_a_port_without_conflicting_within_protocol() {
    let parse = |yaml: &str| Config::parse(Path::new("cfg.yaml"), yaml);

    assert!(
        parse(
            r#"
inbounds:
  - { name: vless-in, type: vless, listen: '[::]:54443' }
  - { name: hy2-in, type: hy2, listen: '[::]:54443' }
route:
  - 'MATCH,DIRECT'
"#
        )
        .is_ok()
    );

    let tcp_conflict = parse(
        r#"
inbounds:
  - { name: vless-in, type: vless, listen: '[::]:54443' }
  - { name: http-in, type: http, listen: '[::]:54443' }
route:
  - 'MATCH,DIRECT'
"#,
    )
    .err()
    .unwrap();
    assert!(
        tcp_conflict
            .to_string()
            .contains("conflicting listen address"),
        "{tcp_conflict:#}"
    );

    let udp_conflict = parse(
        r#"
inbounds:
  - { name: hy2-a, type: hy2, listen: '[::]:54443' }
  - { name: hy2-b, type: hy2, listen: '[::]:54443' }
route:
  - 'MATCH,DIRECT'
"#,
    )
    .err()
    .unwrap();
    assert!(
        udp_conflict
            .to_string()
            .contains("conflicting listen address"),
        "{udp_conflict:#}"
    );

    let ss_udp_conflict = parse(
        r#"
inbounds:
  - { name: hy2-in, type: hy2, listen: '[::]:54443' }
  - { name: ss-in, type: ss2022, listen: '[::]:54443', allow-udp: true }
route:
  - 'MATCH,DIRECT'
"#,
    )
    .err()
    .unwrap();
    assert!(
        ss_udp_conflict
            .to_string()
            .contains("conflicting listen address"),
        "{ss_udp_conflict:#}"
    );

    assert!(
        parse(
            r#"
inbounds:
  - { name: hy2-in, type: hy2, listen: '[::]:54443' }
  - { name: ss-in, type: ss2022, listen: '[::]:54443', allow-udp: false }
route:
  - 'MATCH,DIRECT'
"#
        )
        .is_ok()
    );

    assert!(
        parse(
            r#"
api:
  enable: true
  listen: '127.0.0.1:19090'
inbounds:
  - { name: hy2-in, type: hy2, listen: '127.0.0.1:19090' }
route:
  - 'MATCH,DIRECT'
"#
        )
        .is_ok()
    );

    assert!(
        parse(
            r#"
api:
  enable: true
  listen: '127.0.0.1:19090'
inbounds:
  - { name: socks-in, type: socks5, listen: '127.0.0.1:19090' }
route:
  - 'MATCH,DIRECT'
"#
        )
        .is_err()
    );

    let min_yaml = "inbounds:\n  - { name: socks-in, type: socks5, listen: '127.0.0.1:1080' }\nroute:\n  - 'MATCH,DIRECT'\n";
    assert!(Config::parse(Path::new("config.test.yaml.12345.new"), min_yaml).is_ok());
    assert!(Config::parse(Path::new("config.yml.abc.new"), min_yaml).is_ok());
    assert!(Config::parse(Path::new("config.txt.123.new"), min_yaml).is_err());

    let v2ray_cfg = Config::parse(
        Path::new("/etc/calibox/config.yaml"),
        r#"
inbounds:
  - name: ss-in
    type: ss
    listen: '127.0.0.1:17895'
    cipher: aes-128-gcm
    password: secret
    transport:
      type: ws-plug-v2ray
      config:
        mode: websocket
        tls: true
        certificate: ./certs/site.pem
        private-key: "-----BEGIN PRIVATE KEY-----\ninline\n-----END PRIVATE KEY-----"
route:
  - 'MATCH,DIRECT'
"#,
    )
    .unwrap();
    let opts = v2ray_cfg.inbounds[0].node.options["transport"]["config"]
        .as_object()
        .unwrap();
    assert_eq!(
        opts["certificate"],
        beside("/etc/calibox", "./certs/site.pem")
    );
    assert!(
        opts["private-key"]
            .as_str()
            .unwrap()
            .starts_with("-----BEGIN")
    );
}

#[test]
fn yaml_parse_error_reports_human_readable_location_and_unknown_field_name() {
    let err = Config::parse(
        Path::new("cfg.yaml"),
        "inbounds:\n  - { name: local, type: socks5, listen: '127.0.0.1:17891' }\nroute:\n  - 'MATCH,DIRECT'\nconfig:\n  bogus-field: true\n",
    )
    .err()
    .unwrap();
    let msg = err.to_string();
    assert!(msg.contains("invalid YAML configuration at line "), "{msg}");
    assert!(msg.contains(", column "), "{msg}");
    assert!(!msg.contains("Some(("), "{msg}");
    assert!(msg.contains("bogus-field"), "{msg}");
}

#[test]
fn parentless_config_path_and_empty_paths_are_handled_safely() {
    let cfg = Config::parse(
        Path::new("config.yaml"),
        r#"
config:
  data-dir: ""
inbounds:
  - name: https-in
    type: https
    listen: '127.0.0.1:17892'
    tls:
      certs: [{ cert-file: "", key-file: ./a.key }]
  - name: ss-in
    type: ss
    listen: '127.0.0.1:17895'
    cipher: aes-128-gcm
    password: secret
    transport:
      type: ws-plug-v2ray
      config:
        mode: websocket
        tls: true
        certificate: ""
        private-key: ""
route:
  - 'MATCH,DIRECT'
"#,
    )
    .unwrap();
    assert_eq!(cfg.config.data_dir, Some(PathBuf::from(".")));
    let tls = cfg.inbounds[0].node.options["tls"].as_object().unwrap();
    assert_eq!(tls["certs"][0]["cert-file"], "");
    assert_eq!(tls["certs"][0]["key-file"], beside(".", "./a.key"));
    let plugin_opts = cfg.inbounds[1].node.options["transport"]["config"]
        .as_object()
        .unwrap();
    assert_eq!(plugin_opts["certificate"], "");
    assert_eq!(plugin_opts["private-key"], "");
}

#[test]
fn reality_http_target_paths_are_beside_the_config() {
    let cfg = Config::parse(
        Path::new("/etc/calibox/cfg.yaml"),
        r#"
inbounds:
  - name: vless-in
    type: vless
    listen: '127.0.0.1:17893'
    users: [{ uuid: 00000000-0000-0000-0000-000000000001 }]
    transport:
      type: reality
      config:
        private-key: k
        server-name: cover.example
        ext:
          http-target: { dest: '127.0.0.1:8080', cert-file: ./c.crt, key-file: /abs/c.key }
route:
  - 'MATCH,DIRECT'
"#,
    )
    .unwrap();
    let http = &cfg.inbounds[0].node.options["transport"]["config"]["ext"]["http-target"];
    assert_eq!(http["cert-file"], beside("/etc/calibox", "./c.crt"));
    assert_eq!(http["key-file"], "/abs/c.key");
}

#[test]
fn wildcard_collisions_hy2_hop_ports_and_sip003_string_paths() {
    let parse = |yaml: &str| Config::parse(Path::new("/etc/calibox/cfg.yaml"), yaml);

    // Wildcard 0.0.0.0 vs specific 127.0.0.1 on same protocol conflicts
    assert!(
        parse(
            r#"
inbounds:
  - { name: a, type: socks5, listen: '0.0.0.0:17891' }
  - { name: b, type: http, listen: '127.0.0.1:17891' }
route: ['MATCH,DIRECT']
"#
        )
        .is_err()
    );
    // Dual-stack wildcard [::] vs 127.0.0.1 on same protocol conflicts
    assert!(
        parse(
            r#"
inbounds:
  - { name: a, type: socks5, listen: '[::]:17891' }
  - { name: b, type: http, listen: '127.0.0.1:17891' }
route: ['MATCH,DIRECT']
"#
        )
        .is_err()
    );
    // HY2 hop-ports colliding with another UDP listener conflicts
    assert!(
        parse(
            r#"
inbounds:
  - { name: hy2-in, type: hy2, listen: '0.0.0.0:54443', ext: { hop-ports: '20000-20010,54443' } }
  - { name: ss-in, type: ss2022, listen: '127.0.0.1:20005', allow-udp: true }
route: ['MATCH,DIRECT']
"#
        )
        .is_err()
    );
    // HY2 hop-ports including its own listen port does not self-conflict
    assert!(
        parse(
            r#"
inbounds:
  - { name: hy2-in, type: hy2, listen: '0.0.0.0:54443', ext: { hop-ports: '20000-20010,54443' } }
route: ['MATCH,DIRECT']
"#
        )
        .is_ok()
    );
    let escaped = |file| beside("/etc/calibox", file).replace('\\', r"\\");
    // String-form SIP003 config under ws-plug-v2ray resolves relative cert/key paths
    let sip_cfg = parse(
        r#"
inbounds:
  - name: ss-in
    type: ss
    listen: '127.0.0.1:17895'
    cipher: aes-128-gcm
    password: secret
    transport:
      type: ws-plug-v2ray
      config: 'server;tls;cert=./certs/a.pem;key=./certs/a.key;host=example.com'
route: ['MATCH,DIRECT']
"#,
    )
    .unwrap();
    assert_eq!(
        sip_cfg.inbounds[0].node.options["transport"]["config"],
        format!(
            "server;tls;cert={};key={};host=example.com",
            escaped("./certs/a.pem"),
            escaped("./certs/a.key")
        )
    );
    // FindMode and LogLevel
    let core_cfg = parse(
        r#"
config:
  log-level: warn
perf:
  route: { find-process: off, find-socket: always, load-geoip: off, geosite-load-mode: low-mem }
inbounds:
  - { name: local, type: socks5, listen: '127.0.0.1:17891' }
route: ['MATCH,DIRECT']
"#,
    )
    .unwrap();
    let expected = RoutePerfConfig {
        find_process: FindMode::Off,
        find_socket: FindMode::Always,
        load_geoip: FindMode::Off,
        geosite_load_mode: ProfileOr::Set(LoadMode::LowMem),
        ..Default::default()
    };
    assert_eq!(core_cfg.perf.route, expected);
    assert_eq!(core_cfg.perf.resolve().route, expected);
    assert_eq!(core_cfg.config.log_level, LogLevel::Warning);
}

#[test]
fn adtp_inbounds_reserve_carrier_ports_and_resolve_ebpf_object() {
    let parse = |yaml: &str| Config::parse(Path::new("/etc/calibox/cfg.yaml"), yaml);

    // VLESS over adtp-udp shares port with TCP VLESS (UDP vs TCP);
    // adtp-ftcp resolves custom ebpf-object paths while preserving 'built-in'.
    let ok = parse(
        r#"
inbounds:
  - { name: vless-tcp, type: vless, listen: '[::]:54443' }
  - name: vless-adtp-udp
    type: vless
    listen: '[::]:54443'
    transport:
      type: adtp-udp
  - name: vless-mimic-custom
    type: vless
    listen: '[::]:54447'
    transport:
      type: adtp-ftcp
      config:
        ftcp-mode: driver
        ebpf-object: ./bpf/adtp_mimic.o
  - name: vless-mimic-builtin
    type: vless
    listen: '[::]:54448'
    transport:
      type: adtp-ftcp
      config:
        ftcp-mode: driver
        ebpf-object: built-in
route: ['MATCH,DIRECT']
"#,
    )
    .unwrap();
    assert!(!ok.inbounds[0].node.uses_adtp_transport());
    assert!(ok.inbounds[1].node.uses_adtp_transport());
    assert_eq!(
        ok.inbounds[2].node.options["transport"]["config"]["ebpf-object"],
        beside("/etc/calibox", "./bpf/adtp_mimic.o")
    );
    assert_eq!(
        ok.inbounds[3].node.options["transport"]["config"]["ebpf-object"],
        "built-in"
    );

    // SS2022 over adtp-udp shares port with TCP HTTP; so does ftcp-mode tun with UDP HY2
    assert!(
        parse(
            r#"
inbounds:
  - { name: http-in, type: http, listen: '127.0.0.1:54444' }
  - name: ss-adtp
    type: ss2022
    listen: '127.0.0.1:54444'
    transport: { type: adtp-udp }
  - { name: hy2-in, type: hy2, listen: '127.0.0.1:54449' }
  - name: ss-ftcp-tun
    type: ss2022
    listen: '127.0.0.1:54449'
    transport: { type: adtp-ftcp, config: { ftcp-mode: tun } }
route: ['MATCH,DIRECT']
"#
        )
        .is_ok()
    );

    // ftcp-mode raw takes the TCP port only: HY2 may share it, HTTP may not
    for (other, ok) in [("hy2", true), ("http", false)] {
        let parsed = parse(&format!(
            r#"
inbounds:
  - {{ name: other-in, type: {other}, listen: '127.0.0.1:54450' }}
  - name: ss-ftcp-raw
    type: ss2022
    listen: '127.0.0.1:54450'
    transport: {{ type: adtp-ftcp, config: {{ ftcp-mode: raw }} }}
route: ['MATCH,DIRECT']
"#
        ));
        assert_eq!(parsed.is_ok(), ok, "{other}");
    }

    // A mode that has to work takes its ports. `auto` does without the driver instead.
    for (modes, ok) in [
        ("driver", false),
        ("[raw, driver]", false),
        ("[raw, tun]", true),
        ("auto", true),
    ] {
        let parsed = parse(&format!(
            r#"
inbounds:
  - {{ name: hy2-in, type: hy2, listen: '127.0.0.1:54450' }}
  - name: ss-ftcp
    type: ss2022
    listen: '127.0.0.1:54450'
    transport: {{ type: adtp-ftcp, config: {{ ftcp-mode: {modes} }} }}
route: ['MATCH,DIRECT']
"#
        ));
        assert_eq!(parsed.is_ok(), ok, "{modes}");
    }

    // adtp-udp-quic takes the UDP port only
    for (other, ok) in [("hy2", false), ("http", true)] {
        let parsed = parse(&format!(
            r#"
inbounds:
  - {{ name: other-in, type: {other}, listen: '127.0.0.1:54451' }}
  - name: vless-quic
    type: vless
    listen: '127.0.0.1:54451'
    transport: {{ type: adtp-udp-quic }}
route: ['MATCH,DIRECT']
"#
        ));
        assert_eq!(parsed.is_ok(), ok, "{other}");
    }

    // adtp-udp-obfs takes the UDP port only
    for (other, ok) in [("hy2", false), ("http", true)] {
        let parsed = parse(&format!(
            r#"
inbounds:
  - {{ name: other-in, type: {other}, listen: '127.0.0.1:54451' }}
  - name: ss-obfs
    type: ss2022
    listen: '127.0.0.1:54451'
    transport: {{ type: adtp-udp-obfs, config: {{ obfs-password: test-password }} }}
route: ['MATCH,DIRECT']
"#
        ));
        assert_eq!(parsed.is_ok(), ok, "{other}");
    }

    // VLESS over adtp-udp conflicts with HY2 on the same UDP port
    assert!(
        parse(
            r#"
inbounds:
  - { name: hy2-in, type: hy2, listen: '127.0.0.1:54445' }
  - name: vless-adtp
    type: vless
    listen: '127.0.0.1:54445'
    transport: { type: adtp-udp }
route: ['MATCH,DIRECT']
"#
        )
        .is_err()
    );

    // SS over adtp-udp conflicts with VLESS over adtp-udp on the same UDP port
    assert!(
        parse(
            r#"
inbounds:
  - name: ss-adtp
    type: ss
    listen: '127.0.0.1:54446'
    transport: { type: adtp-udp }
  - name: vless-adtp
    type: vless
    listen: '127.0.0.1:54446'
    transport: { type: adtp-udp }
route: ['MATCH,DIRECT']
"#
        )
        .is_err()
    );
}

#[test]
fn inbound_and_outbound_interface_and_bind_address_validation() {
    let parse = |yaml: &str| Config::parse(Path::new("/etc/calibox/cfg.yaml"), yaml);

    // Distinct interface-name allows binding the same wildcard port on separate NICs
    let multi_nic = parse(
        r#"
inbounds:
  - { name: lan-a, type: mixed, listen: '0.0.0.0:17890', interface-name: eth0 }
  - { name: lan-b, type: mixed, listen: '0.0.0.0:17890', interface-name: wg0 }
outbounds:
  - { name: wan-v4, type: direct, interface-name: eth1, bind-address: '198.51.100.2' }
  - { name: wan-dual, type: socks5, server: 198.51.100.9, port: 1080, interface-name: ppp0, bind-address: ['198.51.100.3', '2001:db8::3'] }
route: ['MATCH,wan-v4']
"#,
    )
    .unwrap();
    assert_eq!(
        multi_nic.inbounds[0].node.interface_name.as_deref(),
        Some("eth0")
    );
    assert_eq!(
        multi_nic.inbounds[1].node.interface_name.as_deref(),
        Some("wg0")
    );
    assert_eq!(
        multi_nic.outbounds[0].interface_name.as_deref(),
        Some("eth1")
    );
    assert_eq!(
        multi_nic.outbounds[0].bind_address,
        Some(BindAddresses {
            ipv4: Some("198.51.100.2".parse().unwrap()),
            ipv6: None,
        })
    );
    assert_eq!(
        multi_nic.outbounds[1].bind_address,
        Some(BindAddresses {
            ipv4: Some("198.51.100.3".parse().unwrap()),
            ipv6: Some("2001:db8::3".parse().unwrap()),
        })
    );

    // Same interface-name on the same wildcard port still conflicts
    assert!(
        parse(
            r#"
inbounds:
  - { name: lan-a, type: mixed, listen: '0.0.0.0:17890', interface-name: eth0 }
  - { name: lan-b, type: http, listen: '0.0.0.0:17890', interface-name: eth0 }
route: ['MATCH,DIRECT']
"#
        )
        .is_err()
    );

    // Unbound wildcard conflicts with interface-bound wildcard on the same port
    assert!(
        parse(
            r#"
inbounds:
  - { name: all, type: mixed, listen: '0.0.0.0:17890' }
  - { name: lan, type: http, listen: '0.0.0.0:17890', interface-name: eth0 }
route: ['MATCH,DIRECT']
"#
        )
        .is_err()
    );

    // bind-address on inbound is rejected
    assert!(
        parse(
            r#"
inbounds:
  - { name: bad-in, type: socks5, listen: '0.0.0.0:17890', bind-address: '127.0.0.1' }
route: ['MATCH,DIRECT']
"#
        )
        .is_err()
    );

    // interface-name / bind-address on reject outbound is rejected
    assert!(
        parse(
            r#"
inbounds:
  - { name: in0, type: socks5, listen: '127.0.0.1:17890' }
outbounds:
  - { name: bad-rej, type: reject, interface-name: eth0 }
route: ['MATCH,DIRECT']
"#
        )
        .is_err()
    );

    // Invalid bind-address variants: unspecified, duplicate family, empty list, mapped IPv6, oversized interface name
    let limit = if cfg!(windows) { 255 } else { 15 };
    let long_name = format!("interface-name: '{}'", "x".repeat(limit + 1));
    for bad in [
        "bind-address: '0.0.0.0'",
        "bind-address: '::'",
        "bind-address: ['192.0.2.1', '192.0.2.2']",
        "bind-address: []",
        "bind-address: '::ffff:192.0.2.1'",
        long_name.as_str(),
        "interface-name: ''",
        "routing-mark: 0",
    ] {
        assert!(
            parse(&format!(
                "inbounds:\n  - {{ name: in0, type: socks5, listen: '127.0.0.1:17890' }}\noutbounds:\n  - {{ name: d, type: direct, {bad} }}\nroute: ['MATCH,d']\n"
            ))
            .is_err(),
            "expected error for {bad}"
        );
    }

    // Valid outbound routing-mark parses; inbound and reject outbound routing-mark are rejected.
    let ok_mark = parse(
        r#"
inbounds:
  - { name: in0, type: socks5, listen: '127.0.0.1:17890' }
outbounds:
  - { name: cap, type: direct, interface-name: card4g, routing-mark: 17217 }
route: ['MATCH,cap']
"#,
    )
    .unwrap();
    assert_eq!(ok_mark.outbounds[0].routing_mark, Some(17217));

    assert!(
        parse(
            r#"
inbounds:
  - { name: in0, type: socks5, listen: '127.0.0.1:17890', routing-mark: 17217 }
route: ['MATCH,DIRECT']
"#
        )
        .is_err()
    );
    assert!(
        parse(
            r#"
inbounds:
  - { name: in0, type: socks5, listen: '127.0.0.1:17890' }
outbounds:
  - { name: bad-rej, type: reject, routing-mark: 17217 }
route: ['MATCH,DIRECT']
"#
        )
        .is_err()
    );
}

#[test]
fn adtp_ftcp_tun_conflicts_with_proxy_tun_are_rejected() {
    let parse = |yaml: &str| Config::parse(Path::new("/etc/calibox/cfg.yaml"), yaml);
    let base_tun = |tun_addrs: &str, inbounds_extra: &str, outbounds_extra: &str| {
        format!(
            r#"
proxy:
  tun:
    inbound: local
    device: calibox0
    addresses: [{tun_addrs}]
inbounds:
  - {{ name: local, type: socks5, listen: '127.0.0.1:17890' }}
{inbounds_extra}
outbounds:
{outbounds_extra}
route: ['MATCH,DIRECT']
"#
        )
    };

    // Inbound tun-name matches proxy.tun.device.
    let err = parse(&base_tun(
        "'172.19.0.1/32'",
        r#"
  - name: adtp-in
    type: vless
    listen: '0.0.0.0:8443'
    transport:
      type: adtp-ftcp
      config:
        ftcp-mode: tun
        tun-name: calibox0
"#,
        "",
    ))
    .err()
    .expect("expected inbound tun-name conflict");
    assert!(format!("{err:#}").contains("tun-name"));

    // Outbound tun-name matches proxy.tun.device.
    let err = parse(&base_tun(
        "'172.19.0.1/32'",
        "",
        r#"
  - name: adtp-out
    type: vless
    server: 198.51.100.1
    port: 443
    transport:
      type: adtp-ftcp
      config:
        ftcp-mode: tun
        tun-name: calibox0
"#,
    ))
    .err()
    .expect("expected outbound tun-name conflict");
    assert!(format!("{err:#}").contains("tun-name"));

    // Inbound tun-ip overlaps proxy.tun address (172.19.0.1/30 vs 172.19.0.1/32).
    let err = parse(&base_tun(
        "'172.19.0.1/32'",
        r#"
  - name: adtp-in
    type: ss2022
    listen: '0.0.0.0:8444'
    transport:
      type: adtp-ftcp
      config:
        ftcp-mode: tun
        tun-ip: '172.19.0.1/30'
"#,
        "",
    ))
    .err()
    .expect("expected inbound tun-ip overlap");
    assert!(format!("{err:#}").contains("tun-ip"));

    // Outbound tun-ip overlaps proxy.tun address (100.127.40.1/30 vs 100.127.40.2/30).
    let err = parse(&base_tun(
        "'100.127.40.2/30'",
        "",
        r#"
  - name: adtp-out
    type: ss2022
    server: 198.51.100.2
    port: 443
    transport:
      type: adtp-ftcp
      config:
        ftcp-mode: tun
        tun-ip: '100.127.40.1/30'
"#,
    ))
    .err()
    .expect("expected outbound tun-ip overlap");
    assert!(format!("{err:#}").contains("tun-ip"));

    // Non-conflicting names and CIDRs pass validation.
    assert!(
        parse(&base_tun(
            "'172.19.0.1/32'",
            r#"
  - name: adtp-in
    type: vless
    listen: '0.0.0.0:8443'
    transport:
      type: adtp-ftcp
      config:
        ftcp-mode: tun
        tun-name: adtps8443
        tun-ip: '100.127.50.1/30'
"#,
            r#"
  - name: adtp-out
    type: vless
    server: 198.51.100.1
    port: 443
    transport:
      type: adtp-ftcp
      config:
        ftcp-mode: tun
        tun-name: adtpc1
        tun-ip: '100.127.51.1/30'
"#,
        ))
        .is_ok()
    );
}

fn ftcp_modes(node: &Node) -> Vec<&'static str> {
    let modes = node.ftcp_modes().unwrap().unwrap();
    modes.candidates().iter().map(|m| m.name()).collect()
}

#[test]
fn ftcp_modes_are_checked_with_their_settings() {
    let parse = |config: &str| {
        Config::parse(
            Path::new("/etc/calibox/cfg.yaml"),
            &format!(
                r#"
inbounds:
  - {{ name: local, type: socks5, listen: '127.0.0.1:17890' }}
outbounds:
  - name: out
    type: vless
    server: 198.51.100.1
    port: 443
    transport: {{ type: adtp-ftcp, config: {{ {config} }} }}
route: ['MATCH,DIRECT']
"#
            ),
        )
    };
    for (config, modes) in [
        ("", &["raw", "driver", "tun"][..]),
        (
            "ftcp-mode: auto, tun-name: a, driver-iface: b",
            &["raw", "driver", "tun"],
        ),
        ("ftcp-mode: [tun, raw], tun-name: a", &["tun", "raw"]),
        ("ftcp-mode: driver, allow-udp-fallback: true", &["driver"]),
    ] {
        let parsed = parse(config).unwrap();
        assert_eq!(ftcp_modes(&parsed.outbounds[0]), modes, "{config}");
    }
    for (config, expected) in [
        ("ftcp-mode: []", "empty"),
        ("ftcp-mode: [raw, raw]", "twice"),
        ("ftcp-mode: [auto]", "cannot be in a list"),
        ("ftcp-mode: tcp", "unknown ftcp-mode"),
        ("ftcp-mode: raw, tun-ip: 100.127.1.1/30", "can be tun"),
        ("ftcp-mode: [raw, tun], driver-type: ebpf", "can be driver"),
        ("ftcp-mode: tun, ebpf-object: a.o", "can be driver"),
        ("allow-udp-fallback: true", "needs ftcp-mode: driver"),
        (
            "ftcp-mode: [driver, raw], allow-udp-fallback: true",
            "needs ftcp-mode: driver",
        ),
    ] {
        let error = format!("{:#}", parse(config).err().expect(config));
        assert!(
            error.contains("outbound out") && error.contains(expected),
            "{config}: {error}"
        );
    }
}

#[test]
fn settling_ftcp_modes_respects_privileges_and_the_rest_of_the_config() {
    let config = |port: u16, modes: &str, extra: &str| {
        Config::parse(
            Path::new("/etc/calibox/cfg.yaml"),
            &format!(
                r#"
proxy:
  tun: {{ inbound: local, device: calibox0, addresses: ['172.19.0.1/30'] }}
inbounds:
  - {{ name: local, type: socks5, listen: '127.0.0.1:17890' }}
  - {{ name: hy2-in, type: hy2, listen: '0.0.0.0:443' }}
  - name: ftcp-in
    type: vless
    listen: '0.0.0.0:{port}'
    transport: {{ type: adtp-ftcp, config: {{ ftcp-mode: {modes}{extra} }} }}
route: ['MATCH,DIRECT']
"#
            ),
        )
        .unwrap()
    };
    let all = Capabilities::all();
    let no_raw = Capabilities {
        net_raw: false,
        ..all
    };
    let only_driver = Capabilities {
        tun_device: false,
        ..no_raw
    };

    for (caps, port, modes, extra, expected) in [
        (all, 8443, "auto", "", &["raw", "driver", "tun"][..]),
        (no_raw, 8443, "auto", "", &["driver", "tun"]),
        (no_raw, 8443, "[tun, raw]", "", &["tun"]),
        // HY2 has UDP port 443.
        (all, 443, "auto", "", &["raw", "tun"]),
        // proxy.tun has the name and the subnet.
        (
            all,
            8443,
            "auto",
            ", tun-name: calibox0",
            &["raw", "driver"],
        ),
        (
            all,
            8443,
            "auto",
            ", tun-ip: 172.19.0.2/30",
            &["raw", "driver"],
        ),
    ] {
        let mut cfg = config(port, modes, extra);
        let notes = cfg.settle_ftcp_modes(&caps).unwrap();
        assert_eq!(
            ftcp_modes(&cfg.inbounds[2].node),
            expected,
            "{modes}{extra}"
        );
        assert_eq!(notes.is_empty(), expected.len() == 3);
        cfg.validate().unwrap();
        // The settings of a mode go with it.
        let left = cfg.inbounds[2].node.options["transport"]["config"].clone();
        assert!(expected.contains(&"tun") || left.get("tun-name").is_none());
        assert_eq!(cfg.settle_ftcp_modes(&caps).unwrap(), Vec::<String>::new());
    }

    let error = config(443, "auto", "").settle_ftcp_modes(&only_driver);
    let error = error.unwrap_err().to_string();
    for part in ["ftcp-in", "raw: needs", "driver: another listener", "tun: "] {
        assert!(error.contains(part), "{error}");
    }
}

#[test]
fn auto_gives_way_to_a_node_that_insists_on_its_tun() {
    let mut cfg = Config::parse(
        Path::new("/etc/calibox/cfg.yaml"),
        r#"
inbounds:
  - { name: local, type: socks5, listen: '127.0.0.1:17890' }
outbounds:
  - name: easy
    type: vless
    server: 198.51.100.1
    port: 443
    transport: { type: adtp-ftcp, config: { tun-name: adtp0 } }
  - name: strict
    type: vless
    server: 198.51.100.2
    port: 443
    transport: { type: adtp-ftcp, config: { ftcp-mode: tun, tun-name: adtp0 } }
route: ['MATCH,DIRECT']
"#,
    )
    .unwrap();
    cfg.settle_ftcp_modes(&Capabilities::all()).unwrap();
    assert_eq!(ftcp_modes(&cfg.outbounds[0]), ["raw", "driver"]);
    assert_eq!(ftcp_modes(&cfg.outbounds[1]), ["tun"]);
}

// ---- H1 regression tests ----

fn node_from_json(value: serde_json::Value) -> Node {
    serde_json::from_value(value).expect("valid test node")
}

#[test]
fn h1_node_server_port_and_host_if_missing() {
    let mut node = node_from_json(json!({
        "name": "adtp-only-addr",
        "type": "vless",
        "transport": {
            "type": "adtp-ftcp",
            "config": { "server-addr": "198.51.100.10:443" }
        }
    }));

    // Unconditionally inserts port even when previously absent.
    assert_eq!(node.server_port(), None);
    assert!(node.set_server_port(8443));
    assert_eq!(node.server_port(), Some(8443));
    assert!(node.set_server_port(9443));
    assert_eq!(node.server_port(), Some(9443));

    // Inserts host when missing, rejects empty host, does not overwrite existing host.
    assert!(!node.set_server_host_if_missing("   "));
    assert!(node.set_server_host_if_missing("198.51.100.10"));
    assert_eq!(
        node.option("server").and_then(|v| v.as_str()),
        Some("198.51.100.10")
    );
    assert!(!node.set_server_host_if_missing("203.0.113.1"));
    assert_eq!(
        node.option("server").and_then(|v| v.as_str()),
        Some("198.51.100.10")
    );

    // Replaces empty/null server field when missing.
    let mut empty_host = node_from_json(json!({
        "name": "empty-host",
        "type": "vless",
        "server": "  "
    }));
    assert!(empty_host.set_server_host_if_missing("example.com"));
    assert_eq!(
        empty_host.option("server").and_then(|v| v.as_str()),
        Some("example.com")
    );
}

#[test]
fn h1_node_outer_tls_reality_and_protocol_encryption() {
    // ADTP transport.config.tls / reality MUST NOT count as outer TLS/REALITY because
    // set_transport_tcp() drops transport.config.
    let adtp_with_inner_tls = node_from_json(json!({
        "name": "vless-adtp-inner-tls",
        "type": "vless",
        "transport": {
            "type": "adtp-ftcp",
            "config": { "tls": { "server-name": "example.com" }, "reality": true }
        }
    }));
    assert!(!adtp_with_inner_tls.has_outer_tls_or_reality());
    assert!(!adtp_with_inner_tls.has_transport_or_protocol_encryption());

    // Non-ADTP transports count TLS/REALITY properly.
    for val in [
        json!({"name": "a", "type": "vless", "transport": {"type": "tls"}}),
        json!({"name": "b", "type": "vless", "transport": {"type": "wss"}}),
        json!({"name": "c", "type": "vless", "transport": {"type": "reality"}}),
        json!({"name": "e", "type": "vless", "transport": {"type": "xhttp", "config": {"tls": {"server-name": "a.test"}}}}),
        json!({"name": "f", "type": "vless", "tls": true, "transport": {"type": "adtp-ftcp"}}),
        json!({"name": "g", "type": "vless", "security": {"type": "reality"}}),
    ] {
        let n = node_from_json(val);
        assert!(
            n.has_outer_tls_or_reality(),
            "expected outer TLS/REALITY for {}",
            n.name
        );
        assert!(
            n.has_transport_or_protocol_encryption(),
            "expected encryption for {}",
            n.name
        );
    }

    // Explicitly disabled TLS object does not count.
    let disabled_tls = node_from_json(json!({
        "name": "disabled-tls",
        "type": "vless",
        "tls": { "enable": false },
        "transport": { "type": "tcp" }
    }));
    assert!(!disabled_tls.has_outer_tls_or_reality());
    assert!(!disabled_tls.has_transport_or_protocol_encryption());

    // VLESS encryption field.
    let vless_enc = node_from_json(json!({
        "name": "vless-enc",
        "type": "vless",
        "encryption": "mlkem768x25519plus.native.0rtt.key",
        "transport": { "type": "adtp-ftcp" }
    }));
    assert!(!vless_enc.has_outer_tls_or_reality());
    assert!(vless_enc.has_transport_or_protocol_encryption());

    let vless_none = node_from_json(json!({
        "name": "vless-none",
        "type": "vless",
        "encryption": "none",
        "transport": { "type": "tcp" }
    }));
    assert!(!vless_none.has_transport_or_protocol_encryption());

    // Shadowsocks ciphers.
    for (kind, cipher, expected) in [
        ("ss", "aes-128-gcm", true),
        ("ss", "chacha20-ietf-poly1305", true),
        ("ss2022", "2022-blake3-aes-256-gcm", true),
        ("ss", "none", false),
        ("ss", "plain", false),
        ("ss2022", "2022-blake3-none", false),
        ("ss", "", false),
    ] {
        let n = node_from_json(json!({
            "name": format!("{kind}-{cipher}"),
            "type": kind,
            "cipher": cipher,
            "transport": { "type": "adtp-ftcp" }
        }));
        assert_eq!(
            n.has_transport_or_protocol_encryption(),
            expected,
            "kind={kind} cipher={cipher}"
        );
    }

    // Inherently encrypted protocols.
    for kind in ["hy2", "wireguard", "tailscale"] {
        let n = node_from_json(json!({"name": kind, "type": kind}));
        assert!(n.has_transport_or_protocol_encryption(), "kind={kind}");
    }

    // Unknown protocol: only encrypted if outer TLS/REALITY.
    assert!(
        !node_from_json(json!({"name": "custom-plain", "type": "custom-proto"}))
            .has_transport_or_protocol_encryption()
    );
    assert!(
        node_from_json(json!({"name": "custom-tls", "type": "custom-proto", "tls": true}))
            .has_transport_or_protocol_encryption()
    );
}

#[test]
fn ebpf_congestion_is_the_default_of_dirtls_only() {
    let uses = |ext: serde_json::Value, congestion: serde_json::Value| {
        node_from_json(json!({
            "name": "a",
            "type": "vless",
            "transport": {"type": "reality", "config": {"ext": ext, "tcp-congestion": congestion}}
        }))
        .uses_ebpf_congestion()
    };
    let dirtls = json!({"dirtls": { "enable": true, "secret": "s" }});
    assert!(uses(dirtls.clone(), json!(null)));
    assert!(!uses(json!({}), json!(null)));
    assert!(!uses(json!(null), json!(null)));
    assert!(!uses(json!({"dirtls": {"secret": "s"}}), json!(null)));
    assert!(uses(json!({}), json!({"algorithm": "bbr"})));
    assert!(!uses(dirtls.clone(), json!({"algorithm": "system"})));
    assert!(!uses(dirtls, json!({"prefer": "kernel"})));
    assert!(
        node_from_json(json!({
            "name": "a",
            "type": "direct",
            "tcp-congestion": {"algorithm": "brutal", "brutal-rate": "10 Mbps"}
        }))
        .uses_ebpf_congestion()
    );
}

#[test]
fn h1_node_tcp_congestion_helpers() {
    // Top-level string forms.
    let mut top_bbr = node_from_json(json!({
        "name": "top-bbr",
        "type": "vless",
        "tcp-congestion": "bbr"
    }));
    assert!(top_bbr.has_tcp_congestion());
    assert!(top_bbr.tcp_congestion_requires_ebpf());
    assert!(top_bbr.clear_tcp_congestion());
    assert!(!top_bbr.has_tcp_congestion());
    assert!(!top_bbr.tcp_congestion_requires_ebpf());
    assert!(!top_bbr.clear_tcp_congestion());

    let top_cubic = node_from_json(json!({
        "name": "top-cubic",
        "type": "vless",
        "tcp-congestion": "cubic"
    }));
    assert!(top_cubic.has_tcp_congestion());
    assert!(!top_cubic.tcp_congestion_requires_ebpf());

    let top_system = node_from_json(json!({
        "name": "top-sys",
        "type": "vless",
        "tcp-congestion": "system"
    }));
    assert!(!top_system.has_tcp_congestion());
    assert!(!top_system.tcp_congestion_requires_ebpf());

    // transport.config.tcp-congestion object forms matching crates/dirtls/src/config.rs.
    let mut dirtls_brutal = node_from_json(json!({
        "name": "dirtls-brutal",
        "type": "vless",
        "transport": {
            "type": "reality",
            "config": {
                "ext": {"dirtls": { "enable": true, "secret": "s" }},
                "tcp-congestion": {
                    "algorithm": "brutal",
                    "brutal-rate": "100 Mbps"
                }
            }
        }
    }));
    assert!(dirtls_brutal.has_tcp_congestion());
    assert!(dirtls_brutal.tcp_congestion_requires_ebpf());
    assert!(dirtls_brutal.clear_tcp_congestion());
    assert!(!dirtls_brutal.has_tcp_congestion());
    assert!(!dirtls_brutal.tcp_congestion_requires_ebpf());
    assert_eq!(
        dirtls_brutal.options["transport"]["config"]["tcp-congestion"],
        json!({ "algorithm": "system" })
    );
    assert!(!dirtls_brutal.clear_tcp_congestion());

    // prefer: kernel does not require eBPF.
    let mut reality_kernel = node_from_json(json!({
        "name": "reality-kernel",
        "type": "vless",
        "transport": {
            "type": "reality",
            "config": {
                "tcp-congestion": {
                    "algorithm": "bbr",
                    "prefer": "kernel"
                }
            }
        }
    }));
    assert!(reality_kernel.has_tcp_congestion());
    assert!(!reality_kernel.tcp_congestion_requires_ebpf());
    assert!(reality_kernel.clear_tcp_congestion());
    assert!(!reality_kernel.has_tcp_congestion());
    assert!(
        reality_kernel.options["transport"]["config"]
            .get("tcp-congestion")
            .is_none()
    );

    // Omitted algorithm in object form defaults to BBR + eBPF.
    let default_obj = node_from_json(json!({
        "name": "default-obj",
        "type": "vless",
        "transport": {
            "type": "reality",
            "config": {
                "tcp-congestion": { "bbr-profile": "aggressive" }
            }
        }
    }));
    assert!(default_obj.has_tcp_congestion());
    assert!(default_obj.tcp_congestion_requires_ebpf());

    // Explicit algorithm: system is inactive.
    let system_obj = node_from_json(json!({
        "name": "system-obj",
        "type": "vless",
        "transport": {
            "type": "reality",
            "config": {
                "tcp-congestion": { "algorithm": "system" }
            }
        }
    }));
    assert!(!system_obj.has_tcp_congestion());
    assert!(!system_obj.tcp_congestion_requires_ebpf());

    // Implicit DirTLS default and explicitly written DirTLS default match on every helper.
    for congestion in [
        None,
        Some(json!({})),
        Some(json!({ "algorithm": "bbr" })),
        Some(json!({
            "algorithm": "bbr",
            "prefer": "ebpf",
            "bbr-profile": "standard",
            "warm-start": true,
            "ecn": "auto"
        })),
    ] {
        let mut cfg_map = serde_json::Map::from_iter([(
            "ext".to_owned(),
            json!({"dirtls": { "enable": true, "secret": "s" }}),
        )]);
        if let Some(c) = congestion {
            cfg_map.insert("tcp-congestion".to_owned(), c);
        }
        let mut node = node_from_json(json!({
            "name": "dirtls-default",
            "type": "vless",
            "transport": { "type": "reality", "config": cfg_map }
        }));
        assert!(node.has_tcp_congestion());
        assert!(node.tcp_congestion_requires_ebpf());
        assert!(node.uses_ebpf_congestion());
        assert!(node.has_default_dirtls_tcp_congestion());
        assert!(node.clear_tcp_congestion());
        assert!(!node.has_tcp_congestion());
        assert!(!node.uses_ebpf_congestion());
        assert!(!node.has_default_dirtls_tcp_congestion());
        assert_eq!(
            node.options["transport"]["config"]["tcp-congestion"],
            json!({ "algorithm": "system" })
        );
        assert!(!node.clear_tcp_congestion());
    }
}

// ---- H10 regression tests ----

#[test]
fn h10_adtp_ftcp_tun_pairwise_conflicts_without_proxy_tun_malformed_and_ipv4_mapped() {
    let parse = |yaml: &str| Config::parse(Path::new("/etc/calibox/cfg.yaml"), yaml);

    // Pairwise duplicate tun-name across inbound and outbound WITHOUT proxy.tun.
    let err = parse(
        r#"
inbounds:
  - name: adtp-in
    type: vless
    listen: '0.0.0.0:8443'
    transport:
      type: adtp-ftcp
      config:
        ftcp-mode: tun
        tun-name: adtp-dup
outbounds:
  - name: adtp-out
    type: ss2022
    server: 198.51.100.1
    port: 443
    transport:
      type: adtp-ftcp
      config:
        ftcp-mode: tun
        tun-name: adtp-dup
route: ['MATCH,DIRECT']
"#,
    )
    .err()
    .expect("expected pairwise duplicate tun-name error without proxy.tun");
    assert!(format!("{err:#}").contains("tun-name"), "{err:#}");

    // Pairwise overlapping tun-ip across two outbounds WITHOUT proxy.tun.
    let err = parse(
        r#"
inbounds:
  - { name: local, type: socks5, listen: '127.0.0.1:17890' }
outbounds:
  - name: adtp-a
    type: vless
    server: 198.51.100.1
    port: 443
    transport:
      type: adtp-ftcp
      config:
        ftcp-mode: tun
        tun-ip: '100.127.60.1/30'
  - name: adtp-b
    type: vless
    server: 198.51.100.2
    port: 443
    transport:
      type: adtp-ftcp
      config:
        ftcp-mode: tun
        tun-ip: '100.127.60.2/30'
route: ['MATCH,DIRECT']
"#,
    )
    .err()
    .expect("expected pairwise overlapping tun-ip error without proxy.tun");
    assert!(format!("{err:#}").contains("overlaps"), "{err:#}");

    // Malformed string tun-ip must be rejected (not silently ignored).
    let err = parse(
        r#"
inbounds:
  - name: adtp-in
    type: vless
    listen: '0.0.0.0:8443'
    transport:
      type: adtp-ftcp
      config:
        ftcp-mode: tun
        tun-ip: 'not-a-cidr'
route: ['MATCH,DIRECT']
"#,
    )
    .err()
    .expect("expected malformed tun-ip to fail");
    assert!(format!("{err:#}").contains("tun-ip"), "{err:#}");

    // Non-string tun-ip must be rejected (not silently ignored).
    let err = parse(
        r#"
inbounds:
  - name: adtp-in
    type: vless
    listen: '0.0.0.0:8443'
    transport:
      type: adtp-ftcp
      config:
        ftcp-mode: tun
        tun-ip: 12345
route: ['MATCH,DIRECT']
"#,
    )
    .err()
    .expect("expected non-string tun-ip to fail");
    assert!(format!("{err:#}").contains("tun-ip"), "{err:#}");

    // IPv4-mapped IPv6 CIDR (::ffff:a.b.c.d/126) overlaps IPv4 CIDR (a.b.c.d/30).
    let err = parse(
        r#"
inbounds:
  - name: adtp-in
    type: vless
    listen: '0.0.0.0:8443'
    transport:
      type: adtp-ftcp
      config:
        ftcp-mode: tun
        tun-ip: '100.127.70.1/30'
outbounds:
  - name: adtp-out
    type: vless
    server: 198.51.100.1
    port: 443
    transport:
      type: adtp-ftcp
      config:
        ftcp-mode: tun
        tun-ip: '::ffff:100.127.70.2/126'
route: ['MATCH,DIRECT']
"#,
    )
    .err()
    .expect("expected IPv4-mapped IPv6 overlap to fail");
    assert!(format!("{err:#}").contains("overlaps"), "{err:#}");

    // Non-overlapping IPv4-mapped IPv6 CIDR passes.
    assert!(
        parse(
            r#"
inbounds:
  - name: adtp-in
    type: vless
    listen: '0.0.0.0:8443'
    transport:
      type: adtp-ftcp
      config:
        ftcp-mode: tun
        tun-ip: '100.127.70.1/30'
outbounds:
  - name: adtp-out
    type: vless
    server: 198.51.100.1
    port: 443
    transport:
      type: adtp-ftcp
      config:
        ftcp-mode: tun
        tun-ip: '::ffff:100.127.71.1/126'
route: ['MATCH,DIRECT']
"#
        )
        .is_ok()
    );
}

// ---- H11 regression tests ----

#[test]
fn h11_adtp_node_perf_inheritance_and_validation() {
    let parse = |yaml: &str| Config::parse(Path::new("/etc/calibox/cfg.yaml"), yaml);

    // Global max-throughput (stream_window = 4 MiB) + small node conn-window (512 KiB) fails.
    let err = parse(
        r#"
perf:
  profile: max-throughput
inbounds:
  - { name: local, type: socks5, listen: '127.0.0.1:17890' }
outbounds:
  - name: adtp-out
    type: vless
    server: 198.51.100.1
    port: 443
    transport:
      type: adtp-udp
      config:
        perf:
          conn-window: 524288
route: ['MATCH,DIRECT']
"#,
    )
    .err()
    .expect("expected inherited stream_window > conn_window error");
    let msg = format!("{err:#}");
    assert!(msg.contains("adtp-out"), "{msg}");
    assert!(msg.contains("stream-window"), "{msg}");

    // Global low-mem (conn_window = 1 MiB) + large node stream-window (2 MiB) fails.
    let err = parse(
        r#"
perf:
  profile: low-mem
inbounds:
  - name: adtp-in
    type: ss2022
    listen: '0.0.0.0:8443'
    transport:
      type: adtp-ftcp
      config:
        ftcp-mode: driver
        perf:
          stream-window: 2097152
route: ['MATCH,DIRECT']
"#,
    )
    .err()
    .expect("expected stream_window > inherited conn_window error");
    let msg = format!("{err:#}");
    assert!(msg.contains("adtp-in"), "{msg}");
    assert!(msg.contains("stream-window"), "{msg}");

    // Non-object perf (string, number, bool, array) must be rejected naming the node.
    for bad_perf in ["'max-throughput'", "123", "true", "[1, 2]"] {
        let err = parse(&format!(
            r#"
inbounds:
  - name: bad-adtp-node
    type: vless
    listen: '0.0.0.0:8443'
    transport:
      type: adtp-ftcp
      config:
        ftcp-mode: tun
        perf: {bad_perf}
route: ['MATCH,DIRECT']
"#
        ))
        .err()
        .unwrap_or_else(|| panic!("expected error for non-object perf: {bad_perf}"));
        let msg = format!("{err:#}");
        assert!(msg.contains("bad-adtp-node"), "{msg}");
    }

    // Unknown field, wrong type, invalid profile, and boundary violations must be rejected.
    for bad_obj in [
        "unknown-field: 1",
        "profile: 42",
        "profile: turbo",
        "conn-window: 65535",
        "stream-window: 16383",
        "fec-max-window: 0",
        "fec-max-window: 65",
        "replay-window-packets: 63",
    ] {
        assert!(
            parse(&format!(
                r#"
inbounds:
  - name: bad-obj
    type: vless
    listen: '0.0.0.0:8443'
    transport:
      type: adtp-udp
      config:
        perf:
          {bad_obj}
route: ['MATCH,DIRECT']
"#
            ))
            .is_err(),
            "expected error for perf object: {bad_obj}"
        );
    }

    // Valid node profiles (low-memory, balanced, max-throughput) and null perf pass.
    for ok_perf in [
        "perf: null",
        "perf: { profile: low-memory }",
        "perf: { profile: low-memory, conn-window: 524288 }",
        "perf: { profile: balanced, gf256-fec: simd, checksum: scalar }",
        "perf: { profile: max-throughput, fec-max-window: 64, replay-window-packets: 64 }",
    ] {
        assert!(
            parse(&format!(
                r#"
perf:
  profile: max-throughput
inbounds:
  - name: ok-adtp
    type: vless
    listen: '0.0.0.0:8443'
    transport:
      type: adtp-udp
      config:
        {ok_perf}
route: ['MATCH,DIRECT']
"#
            ))
            .is_ok(),
            "expected valid perf config to pass: {ok_perf}"
        );
    }
}

#[test]
fn allow_lan_moves_only_local_proxy_inbounds() {
    let mut cfg = Config::parse_unvalidated(
        std::path::Path::new("config.yaml"),
        r#"
inbounds:
  - { name: v4, type: mixed, listen: "127.0.0.1:1001" }
  - { name: v6, type: socks5, listen: "[::1]:1002" }
  - { name: lan, type: http, listen: "192.0.2.1:1003" }
  - { name: redirect, type: tproxy, listen: "127.0.0.1:1004" }
  - { name: server, type: vless, listen: "0.0.0.0:1005" }
route: ['MATCH,DIRECT']
"#,
    )
    .unwrap();
    let listens = |cfg: &Config| -> Vec<String> {
        cfg.inbounds.iter().map(|i| i.listen.to_string()).collect()
    };
    assert_eq!(cfg.allow_lan(), Some(true));
    cfg.set_allow_lan(true);
    assert_eq!(
        listens(&cfg),
        [
            "0.0.0.0:1001",
            "[::]:1002",
            "192.0.2.1:1003",
            "127.0.0.1:1004",
            "0.0.0.0:1005"
        ]
    );
    cfg.set_allow_lan(false);
    assert_eq!(cfg.allow_lan(), Some(false));
    assert_eq!(
        listens(&cfg),
        [
            "127.0.0.1:1001",
            "[::1]:1002",
            "127.0.0.1:1003",
            "127.0.0.1:1004",
            "0.0.0.0:1005"
        ]
    );
    cfg.inbounds.retain(|i| i.node.name == "server");
    assert_eq!(cfg.allow_lan(), None);
}

#[test]
fn an_inbound_can_listen_on_several_ports() {
    let parse = |listen: &str, more: &str| {
        let text = format!(
            "inbounds: [{{name: a, type: mixed, listen: {listen}}}{more}]\n\
             outbounds: [{{name: direct, type: direct}}]\nroute: ['MATCH,direct']"
        );
        Config::parse(std::path::Path::new("test.yaml"), &text)
    };
    let list = "['127.0.0.1:1080/2000-2002', '[::1]:1080']";
    let cfg = parse(list, "").unwrap();
    let listen: Vec<_> = cfg.inbounds.iter().map(|i| i.listen.to_string()).collect();
    assert_eq!(
        listen,
        [
            "127.0.0.1:1080",
            "127.0.0.1:2000",
            "127.0.0.1:2001",
            "127.0.0.1:2002",
            "[::1]:1080"
        ]
    );
    assert!(cfg.inbounds.iter().all(|i| i.node.name == "a"));
    assert_eq!(cfg.inbound("a").unwrap().listen.port(), 1080);
    assert_eq!(parse("'127.0.0.1:1080'", "").unwrap().inbounds.len(), 1);
    for bad in [
        "[]",
        "'127.0.0.1'",
        "'127.0.0.1:1080/'",
        "'127.0.0.1:20-10'",
        "'127.0.0.1:0'",
        "'127.0.0.1:1000-9000'",
        "'127.0.0.1:1080/1080'",
    ] {
        assert!(parse(bad, "").is_err(), "{bad}");
    }
    assert!(parse(list, ", {name: a, type: mixed, listen: '127.0.0.1:9'}").is_err());
    assert!(parse(list, ", {name: b, type: mixed, listen: '127.0.0.1:2001'}").is_err());
}

#[test]
fn app_statistics_are_on_by_default_only_if_every_process_is_found() {
    let find = |find_socket, find_process| RoutePerfConfig {
        find_socket,
        find_process,
        ..Default::default()
    };
    let default = StatsConfig::default();
    for (api, find, apps) in [
        (true, find(FindMode::OnDemand, FindMode::Always), true),
        (false, find(FindMode::OnDemand, FindMode::Always), false),
        (true, find(FindMode::OnDemand, FindMode::OnDemand), false),
        (true, find(FindMode::OnDemand, FindMode::Off), false),
        (true, find(FindMode::Off, FindMode::Always), false),
    ] {
        assert_eq!(
            default.resolve(api, false, find).apps,
            apps,
            "{api} {find:?}"
        );
        for wanted in [true, false] {
            let stats = StatsConfig {
                apps: Some(wanted),
                ..default
            };
            assert_eq!(stats.resolve(api, false, find).apps, wanted);
        }
    }
}

#[test]
fn ss_tcp_congestion_node_helpers() {
    let ss_key = "MTIzNDU2Nzg5MDEyMzQ1Ng==";
    for kind in ["ss", "ss2022"] {
        let mut active = node_from_json(json!({
            "name": "ss-bbr",
            "type": kind,
            "tcp-congestion": { "bbr-profile": "aggressive" }
        }));
        assert!(active.has_tcp_congestion());
        assert!(active.tcp_congestion_requires_ebpf());
        assert!(active.uses_ebpf_congestion());
        assert!(active.clear_tcp_congestion());
        assert!(!active.has_tcp_congestion());
        assert!(!active.tcp_congestion_requires_ebpf());
        assert!(!active.uses_ebpf_congestion());
        assert!(!active.clear_tcp_congestion());

        let kernel_only = node_from_json(json!({
            "name": "ss-kernel",
            "type": kind,
            "tcp-congestion": { "algorithm": "bbr", "prefer": "kernel" }
        }));
        assert!(kernel_only.has_tcp_congestion());
        assert!(!kernel_only.tcp_congestion_requires_ebpf());
        assert!(!kernel_only.uses_ebpf_congestion());

        let system = node_from_json(json!({
            "name": "ss-sys",
            "type": kind,
            "tcp-congestion": { "algorithm": "system" }
        }));
        assert!(!system.has_tcp_congestion());
        assert!(!system.uses_ebpf_congestion());
    }

    let parse = |yaml: &str| Config::parse(Path::new("/etc/calibox/cfg.yaml"), yaml);

    for transport in [
        "",
        "transport: { type: tcp }",
        "transport: { type: tcp-plug-obfs, config: { mode: http } }",
        "transport: { type: ws-plug-v2ray, config: { path: /ws } }",
    ] {
        let ok_yaml = format!(
            r#"
inbounds:
  - name: ss-in
    type: ss2022
    listen: 127.0.0.1:18388
    cipher: 2022-blake3-aes-128-gcm
    password: '{ss_key}'
    tcp-congestion:
      algorithm: bbr
      bbr-profile: standard
    {transport}
outbounds:
  - name: ss-out
    type: ss2022
    server: 127.0.0.1
    port: 18388
    cipher: 2022-blake3-aes-128-gcm
    password: '{ss_key}'
    tcp-congestion:
      algorithm: brutal
      brutal-rate: 50 Mbps
    {transport}
route:
  - MATCH,ss-out
"#
        );
        let cfg = parse(&ok_yaml).expect(transport);
        assert!(cfg.inbounds[0].node.has_tcp_congestion());
        assert!(cfg.inbounds[0].node.uses_ebpf_congestion());
        assert!(cfg.outbounds[0].has_tcp_congestion());
        assert!(cfg.outbounds[0].uses_ebpf_congestion());
    }
}

#[test]
fn stats_record_options() {
    let parse =
        |yaml: &str| serde_yaml_ng::from_str::<StatsConfig>(yaml).map(|s| (s, s.validate()));
    let (default, valid) = parse("{}").unwrap();
    assert!(valid.is_ok() && !default.history);
    let record = default.record();
    assert_eq!(record.interval.as_secs(), 15);
    assert_eq!(record.retention.minutes.secs(), Some(2 * 86_400));
    assert_eq!(record.retention.hours.secs(), Some(90 * 86_400));
    assert_eq!(record.retention.days.secs(), None);

    let (custom, valid) =
        parse("{history: true, record-interval: 1m, retention: {5m: 12h, 1h: forever, 1d: 730d}}")
            .unwrap();
    assert!(valid.is_ok() && custom.history);
    let record = custom.record();
    assert_eq!(record.interval.as_secs(), 60);
    assert_eq!(record.retention.minutes.secs(), Some(43_200));
    assert_eq!(record.retention.hours.secs(), None);
    assert_eq!(record.retention.days.secs(), Some(730 * 86_400));

    for bad in [
        "{record-interval: 6m}",
        "{record-interval: 0}",
        "{retention: {5m: never}}",
        "{retention: {2h: 1d}}",
    ] {
        assert!(parse(bad).is_err(), "{bad}");
    }
    assert!(parse("{retention: {1h: 30m}}").unwrap().1.is_err());
}

#[test]
fn adtp_ftcp_tls_validates_fields_resolves_ebpf_and_rejects_removed_look_key() {
    let parse = |yaml: &str| Config::parse(Path::new("/etc/calibox/cfg.yaml"), yaml);
    let psk = "22".repeat(32);

    let ok_yaml = format!(
        r#"
inbounds:
  - name: local
    type: socks5
    listen: 127.0.0.1:17890
  - name: hy2-udp
    type: hy2
    listen: 0.0.0.0:8443
  - name: ftcp-tls-in
    type: vless
    listen: 0.0.0.0:8443
    transport:
      type: adtp-ftcp-tls
      config:
        target: www.example.com:443
        cipher: auto
        psks: ['{psk}']
outbounds:
  - name: ftcp-tls-out
    type: ss2022
    server: 198.51.100.10
    port: 8443
    transport:
      type: adtp-ftcp-tls
      config:
        sni: www.example.com
        cipher: auto
        psk: '{psk}'
        ftcp-mode: [driver, raw]
        ebpf-object: ./bpf/custom_mimic.o
route: ['MATCH,ftcp-tls-out']
"#
    );
    let mut cfg = parse(&ok_yaml).expect("valid adtp-ftcp-tls config");
    assert!(cfg.inbounds[2].node.is_adtp_ftcp_tls());
    assert!(cfg.outbounds[0].is_adtp_ftcp_tls());
    assert_eq!(cfg.inbounds[2].node.listen_networks(), (true, false));
    assert_eq!(
        cfg.outbounds[0].options["transport"]["config"]["ebpf-object"],
        beside("/etc/calibox", "./bpf/custom_mimic.o")
    );
    cfg.settle_ftcp_modes(&Capabilities::all()).unwrap();
    assert_eq!(ftcp_modes(&cfg.inbounds[2].node), ["raw"]);
    assert_eq!(ftcp_modes(&cfg.outbounds[0]), ["driver", "raw"]);

    // Removed `look` field must be rejected on both `adtp-ftcp` and `adtp-ftcp-tls`,
    // and invalid `adtp-ftcp-tls` combinations must fail `Config::validate()`.
    for bad_inbound in [
        "type: adtp-ftcp, config: { look: tls, target: www.example.com:443, cipher: auto }",
        "type: adtp-ftcp-tls, config: { look: tls, target: www.example.com:443, cipher: auto }",
        "type: adtp-ftcp-tls",
        "type: adtp-ftcp-tls, config: { target: www.example.com:443, cipher: none }",
        "type: adtp-ftcp-tls, config: { cipher: auto }",
        "type: adtp-ftcp-tls, config: { target: www.example.com:443, cipher: auto, ftcp-mode: driver }",
        "type: adtp-ftcp-tls, config: { target: www.example.com:443, cipher: auto, tfo: true }",
        "type: adtp-ftcp-tls, config: { target: www.example.com:443, cipher: auto, sni: www.example.com }",
        "type: adtp-ftcp, config: { target: www.example.com:443 }",
    ] {
        let yaml = format!(
            "inbounds: [{{ name: a, type: vless, listen: '0.0.0.0:8443', transport: {{ {bad_inbound} }} }}]\nroute: ['MATCH,DIRECT']"
        );
        assert!(
            parse(&yaml).is_err(),
            "expected inbound error: {bad_inbound}"
        );
    }

    for bad_outbound in [
        "type: adtp-ftcp, config: { look: tls, sni: www.example.com, cipher: auto }",
        "type: adtp-ftcp-tls, config: { look: none, sni: www.example.com, cipher: auto }",
        "type: adtp-ftcp-tls",
        "type: adtp-ftcp-tls, config: { sni: www.example.com, cipher: none }",
        "type: adtp-ftcp-tls, config: { cipher: auto }",
        "type: adtp-ftcp-tls, config: { sni: www.example.com, cipher: auto, tfo: true }",
        "type: adtp-ftcp-tls, config: { sni: www.example.com, cipher: auto, target: www.example.com:443 }",
        "type: adtp-ftcp, config: { sni: www.example.com }",
    ] {
        let yaml = format!(
            "inbounds: [{{ name: s, type: socks5, listen: '127.0.0.1:1080' }}]\noutbounds: [{{ name: o, type: vless, server: 198.51.100.1, port: 443, transport: {{ {bad_outbound} }} }}]\nroute: ['MATCH,o']"
        );
        assert!(
            parse(&yaml).is_err(),
            "expected outbound error: {bad_outbound}"
        );
    }
}

#[test]
fn adtp_and_tsubasa_http_target_paths_and_validation() {
    let parse = |yaml: &str| Config::parse(Path::new("/etc/calibox/cfg.yaml"), yaml);

    let cfg = parse(
        r#"
inbounds:
  - name: vless-quic
    type: vless
    listen: '0.0.0.0:18443'
    users: [{ uuid: 00000000-0000-0000-0000-000000000001 }]
    transport:
      type: adtp-udp-quic
      config:
        cipher: auto
        psks: ['1111111111111111111111111111111111111111111111111111111111111111']
        http-target: { dest: '127.0.0.1:8080', cert-file: ./quic.crt, key-file: /abs/quic.key }
  - name: ss-ftcp-tls
    type: ss
    listen: '0.0.0.0:18444'
    cipher: 2022-blake3-aes-128-gcm
    password: 'pass'
    transport:
      type: adtp-ftcp-tls
      config:
        cipher: auto
        psks: ['1111111111111111111111111111111111111111111111111111111111111111']
        http-target: { dest: 8081, host: site.example, cert-file: certs/tls.crt, key-file: certs/tls.key }
  - name: tsubasa-quic
    type: tsubasa
    listen: '0.0.0.0:18445'
    password: 'secret'
    look: quic
    http-target: { dest: '127.0.0.1:8082', cert-file: ./tsu.crt, key-file: ./tsu.key }
route:
  - 'MATCH,DIRECT'
"#,
    )
    .expect("valid adtp and tsubasa http-target configs");

    let q_http = &cfg.inbounds[0].node.options["transport"]["config"]["http-target"];
    assert_eq!(q_http["cert-file"], beside("/etc/calibox", "./quic.crt"));
    assert_eq!(q_http["key-file"], "/abs/quic.key");

    let s_http = &cfg.inbounds[1].node.options["transport"]["config"]["http-target"];
    assert_eq!(s_http["cert-file"], beside("/etc/calibox", "certs/tls.crt"));
    assert_eq!(s_http["key-file"], beside("/etc/calibox", "certs/tls.key"));

    let t_http = &cfg.inbounds[2].node.options["http-target"];
    assert_eq!(t_http["cert-file"], beside("/etc/calibox", "./tsu.crt"));
    assert_eq!(t_http["key-file"], beside("/etc/calibox", "./tsu.key"));

    // Mutual exclusion, missing fields, wrong carriers, `look: none`, and client misuse must fail.
    let bad_yamls = [
        // ADTP target + http-target mutually exclusive
        r#"
inbounds:
  - name: a
    type: vless
    listen: '0.0.0.0:18443'
    transport:
      type: adtp-udp-quic
      config:
        cipher: auto
        target: '127.0.0.1:8443'
        http-target: { dest: '127.0.0.1:8080', cert-file: c.crt, key-file: c.key }
route: ['MATCH,DIRECT']
"#,
        // ADTP wrong carrier (`adtp-udp` / `adtp-ftcp`)
        r#"
inbounds:
  - name: a
    type: vless
    listen: '0.0.0.0:18443'
    transport:
      type: adtp-udp
      config:
        http-target: { dest: '127.0.0.1:8080', cert-file: c.crt, key-file: c.key }
route: ['MATCH,DIRECT']
"#,
        // ADTP missing dest
        r#"
inbounds:
  - name: a
    type: vless
    listen: '0.0.0.0:18443'
    transport:
      type: adtp-ftcp-tls
      config:
        cipher: auto
        http-target: { cert-file: c.crt, key-file: c.key }
route: ['MATCH,DIRECT']
"#,
        // ADTP missing key
        r#"
inbounds:
  - name: a
    type: vless
    listen: '0.0.0.0:18443'
    transport:
      type: adtp-ftcp-tls
      config:
        cipher: auto
        http-target: { dest: 8080, cert-file: c.crt }
route: ['MATCH,DIRECT']
"#,
        // ADTP outbound misuse
        r#"
inbounds: [{ name: s, type: socks5, listen: '127.0.0.1:1080' }]
outbounds:
  - name: o
    type: vless
    server: 198.51.100.1
    port: 443
    transport:
      type: adtp-udp-quic
      config:
        cipher: auto
        sni: example.com
        http-target: { dest: 8080, cert-file: c.crt, key-file: c.key }
route: ['MATCH,o']
"#,
        // tsubasa look-site + http-target mutually exclusive
        r#"
inbounds:
  - name: t
    type: tsubasa
    listen: '0.0.0.0:18445'
    password: pw
    look: quic
    look-site: '127.0.0.1:8443'
    http-target: { dest: 8080, cert-file: c.crt, key-file: c.key }
route: ['MATCH,DIRECT']
"#,
        // tsubasa look: none (and omitted look) with http-target
        r#"
inbounds:
  - name: t
    type: tsubasa
    listen: '0.0.0.0:18445'
    password: pw
    look: none
    http-target: { dest: 8080, cert-file: c.crt, key-file: c.key }
route: ['MATCH,DIRECT']
"#,
        r#"
inbounds:
  - name: t
    type: tsubasa
    listen: '0.0.0.0:18445'
    password: pw
    http-target: { dest: 8080, cert-file: c.crt, key-file: c.key }
route: ['MATCH,DIRECT']
"#,
        // tsubasa outbound misuse
        r#"
inbounds: [{ name: s, type: socks5, listen: '127.0.0.1:1080' }]
outbounds:
  - name: o
    type: tsubasa
    server: 198.51.100.1
    port: 443
    password: pw
    look: quic
    http-target: { dest: 8080, cert-file: c.crt, key-file: c.key }
route: ['MATCH,o']
"#,
    ];
    for yaml in bad_yamls {
        assert!(parse(yaml).is_err(), "expected failure for:\n{yaml}");
    }
}

#[test]
fn a_node_names_what_it_runs_over() {
    let reality = json!({"transport": { "type": "reality" }});
    let dirtls = json!({"transport": { "type": "reality", "config": {
        "ext": {"dirtls": { "enable": true, "secret": "s" }},
    }}});
    let transport = |name| json!({"transport": { "type": name }});
    for (kind, options, expected, layer) in [
        ("vless", json!({}), Some("tcp"), "l4ut"),
        ("vless", transport("xhttp"), Some("xhttp"), "l4ut"),
        ("vless", reality, Some("reality"), "l4ut"),
        ("vless", dirtls, Some("dirtls"), "l4ut"),
        (
            "lfp",
            transport("adtp-udp-quic"),
            Some("adtp-udp-quic"),
            "l3",
        ),
        ("ss2022", json!({"allow-udp": false}), Some("tcp"), "l4t"),
        ("tsubasa", json!({}), Some("udp"), "l4ut"),
        (
            "tsubasa",
            json!({"transport": "auto", "look": "none"}),
            Some("auto"),
            "l4ut",
        ),
        (
            "tsubasa",
            json!({"transport": "faketcp", "look": "tls"}),
            Some("faketcp-tls"),
            "l4ut",
        ),
        ("naive", json!({}), None, "l4ut"),
        (
            "naive",
            json!({"quic": true, "udp-over-tcp": false}),
            Some("quic"),
            "l4t",
        ),
        ("http", json!({}), None, "l4t"),
        ("https", json!({}), Some("tls"), "l4t"),
        ("hy2", json!({}), None, "l4ut"),
        ("wireguard", json!({}), None, "l3"),
        ("tailscale", json!({}), None, "l3"),
    ] {
        let mut value = json!({ "name": "n", "type": kind });
        let fields = options.as_object().unwrap().clone();
        value.as_object_mut().unwrap().extend(fields);
        let node = node_from_json(value);
        let actual = (node.transport_name(), node.level().name());
        let expected = (expected.map(Into::into), layer);
        assert_eq!(actual, expected, "{kind} {options}");
    }
}
