//! `calibox-core convert`: turns Clash, Xray and sing-box files into calibox-core files.

use std::{
    io::{Read, Write},
    path::{Path, PathBuf},
};

use anyhow::{Context, Result, bail};
use calibox_convert::{Format, Options};

const USAGE: &str = "calibox-core convert [options] [input]

Converts a Clash, Xray or sing-box configuration, or an older calibox-core one, to the current
format of calibox-core.
Reads standard input when input is missing or '-'.

  -o, --output <path>   write to a file instead of standard output
      --from <format>   clash, xray, sing-box or calibox; detected by default
      --work-dir <dir>  where RULE-SET and LUA files are looked up
      --vpn             for unprivileged use behind an Android VPN
      --no-defaults     do not add a missing controller, DNS servers or groups
      --no-ipv6         turn off IPv6 in DNS";

pub fn run(args: impl Iterator<Item = String>) -> Result<()> {
    let mut args = args;
    let mut input: Option<String> = None;
    let mut output: Option<PathBuf> = None;
    let mut format: Option<Format> = None;
    let mut opts = Options::default();
    while let Some(arg) = args.next() {
        let mut value = || {
            args.next()
                .with_context(|| format!("missing value for {arg}"))
        };
        match arg.as_str() {
            "-o" | "--output" => output = Some(value()?.into()),
            "--from" => {
                let name = value()?;
                format = if name == "auto" {
                    None
                } else {
                    Some(name.parse()?)
                };
            }
            "--work-dir" => opts.work_dir = Some(value()?.into()),
            "--vpn" => opts.vpn = true,
            "--no-defaults" => opts.defaults = false,
            "--no-ipv6" => opts.ipv6 = false,
            "-h" | "--help" => {
                println!("{USAGE}");
                return Ok(());
            }
            other if other.starts_with('-') && other != "-" => bail!("unknown option {other}"),
            _ if input.is_some() => bail!("only one input can be converted at a time"),
            _ => input = Some(arg),
        }
    }

    let text = match input.as_deref() {
        None | Some("-") => {
            let mut text = String::new();
            std::io::stdin().read_to_string(&mut text)?;
            text
        }
        Some(path) => {
            std::fs::read_to_string(path).with_context(|| format!("cannot read {path}"))?
        }
    };
    let converted = calibox_convert::convert(&text, format, &opts)?;
    for warning in &converted.warnings {
        eprintln!("warning: {warning}");
    }
    let keep_original = converted.format == Format::Calibox
        && !converted.sanitized
        && !text.trim_start().starts_with('{');
    let yaml = if keep_original {
        text
    } else {
        converted.to_yaml()
    };
    let yaml = calibox_config::version::upgrade(&yaml)?;
    calibox_config::Config::parse(Path::new("converted.yaml"), &yaml)
        .context("converted configuration failed validation")?;
    match output {
        Some(path) => write_private(&path, yaml.as_bytes())
            .with_context(|| format!("cannot write {}", path.display()))?,
        None => std::io::stdout().write_all(yaml.as_bytes())?,
    }
    Ok(())
}

/// The result holds credentials. The file is replaced in one step and is private to its owner.
fn write_private(path: &Path, data: &[u8]) -> Result<()> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    // `NamedTempFile` is created with mode 0600 on Unix.
    let mut staged = tempfile::NamedTempFile::new_in(parent)?;
    staged.write_all(data)?;
    staged.as_file().sync_all()?;
    staged.persist(path)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn convert_and_parse(
        text: &str,
    ) -> (calibox_convert::Conversion, String, calibox_config::Config) {
        let converted = calibox_convert::convert(text, None, &Options::default()).unwrap();
        let keep_original = converted.format == Format::Calibox
            && !converted.sanitized
            && !text.trim_start().starts_with('{');
        let yaml = if keep_original {
            text.to_owned()
        } else {
            converted.to_yaml()
        };
        let yaml = calibox_config::version::upgrade(&yaml).unwrap();
        let cfg = calibox_config::Config::parse(Path::new("converted.yaml"), &yaml).unwrap();
        (converted, yaml, cfg)
    }

    #[test]
    fn clash_input_with_local_paths_and_external_plugins_converts_and_parses() {
        let cert =
            rcgen::generate_simple_self_signed(vec!["proxy.example.com".to_owned()]).unwrap();
        let pem_escaped = cert.cert.pem().replace('\n', "\\n");
        let clash = format!(
            r#"
geox-url:
  geoip: "http://127.0.0.1:8080/geoip.dat"
  geosite: "https://cdn.example.com/geosite.dat"
dns:
  enable: true
  nameserver:
    - "https://1.1.1.1/dns-query?ca-file=/etc/ssl/dns.pem"
proxies:
  - name: ext-ss
    type: ss
    server: 192.0.2.1
    port: 8388
    cipher: aes-128-gcm
    password: secret
    plugin: external-helper
  - name: chained-on-ext
    type: socks5
    server: 192.0.2.2
    port: 1080
    dialer-proxy: ext-ss
  - name: hy2-ok
    type: hy2
    server: 192.0.2.3
    port: 443
    password: secret
    CA_FILE: /etc/ssl/local-ca.pem
    client-cert-file: /etc/ssl/client.crt
    client-key-file: /etc/ssl/client.key
    ca: "{pem_escaped}"
proxy-groups:
  - name: DroppedGroup
    type: select
    proxies: [ext-ss, chained-on-ext]
  - name: Main
    type: select
    proxies: [ext-ss, hy2-ok]
rules:
  - "DOMAIN,drop.example.com,DroppedGroup"
  - "MATCH,DroppedGroup"
"#
        );

        let (converted, yaml, cfg) = convert_and_parse(&clash);
        assert_eq!(converted.format, Format::Clash);
        assert!(!yaml.contains("/etc/ssl/"));
        assert!(!yaml.contains("external-helper"));
        assert!(cfg.config.updates.geoip.is_none());
        assert_eq!(
            cfg.config.updates.geosite.as_ref().map(|a| a.url.as_str()),
            Some("https://cdn.example.com/geosite.dat")
        );
        assert_eq!(cfg.dns.ns, vec!["https://1.1.1.1/dns-query"]);
        assert_eq!(cfg.outbounds.len(), 1);
        assert_eq!(cfg.outbounds[0].name, "hy2-ok");
        assert!(cfg.outbounds[0].option("tls").unwrap().get("ca").is_some());
        assert!(cfg.groups.iter().all(|g| g.name != "DroppedGroup"));
        assert!(cfg.route.iter().any(|r| r == "MATCH,Main"));
    }

    #[test]
    fn singbox_input_with_cert_paths_and_external_plugins_converts_and_parses() {
        let cert = rcgen::generate_simple_self_signed(vec!["sb.example.com".to_owned()]).unwrap();
        let pem = cert.cert.pem();
        let sb = serde_json::json!({
            "outbounds": [
                {
                    "type": "direct",
                    "tag": "direct"
                },
                {
                    "type": "shadowsocks",
                    "tag": "ext-plugin",
                    "server": "192.0.2.10",
                    "server_port": 8388,
                    "method": "aes-128-gcm",
                    "password": "secret",
                    "plugin": "kcptun"
                },
                {
                    "type": "socks",
                    "tag": "behind-ext",
                    "server": "192.0.2.11",
                    "server_port": 1080,
                    "detour": "ext-plugin"
                },
                {
                    "type": "hysteria2",
                    "tag": "hy2-sb",
                    "server": "192.0.2.12",
                    "server_port": 443,
                    "password": "secret",
                    "tls": {
                        "enabled": true,
                        "server_name": "sb.example.com",
                        "certificate": pem,
                        "certificate_path": "/etc/ssl/sb-ca.pem",
                        "client_certificate_path": "/etc/ssl/sb-client.crt",
                        "client_key_path": "/etc/ssl/sb-client.key"
                    }
                },
                {
                    "type": "selector",
                    "tag": "DeadSelect",
                    "outbounds": ["ext-plugin", "behind-ext"]
                },
                {
                    "type": "selector",
                    "tag": "LiveSelect",
                    "outbounds": ["behind-ext", "hy2-sb"]
                }
            ],
            "route": {
                "rules": [
                    { "domain": ["gone.example.com"], "outbound": "DeadSelect" }
                ],
                "final": "DeadSelect"
            }
        });

        let (converted, yaml, cfg) = convert_and_parse(&sb.to_string());
        assert_eq!(converted.format, Format::SingBox);
        assert!(!yaml.contains("/etc/ssl/"));
        assert!(!yaml.contains("kcptun"));
        let outbound_names: Vec<&str> = cfg.outbounds.iter().map(|o| o.name.as_str()).collect();
        assert_eq!(outbound_names, vec!["hy2-sb"]);
        assert!(cfg.outbounds[0].option("tls").unwrap().get("ca").is_some());
        assert!(cfg.groups.iter().all(|g| g.name != "DeadSelect"));
        assert!(cfg.groups.iter().any(|g| g.name == "LiveSelect"));
        assert!(cfg.route.iter().any(|r| r.starts_with("MATCH,")));
    }

    #[test]
    fn native_input_sanitizes_paths_preserves_inline_keys_and_keeps_clean_comments() {
        let cert =
            rcgen::generate_simple_self_signed(vec!["native.example.com".to_owned()]).unwrap();
        let cert_pem = cert.cert.pem();
        let key_pem = cert.key_pair.serialize_pem();
        let indent_lines = |pem: &str, spaces: usize| -> String {
            let pad = " ".repeat(spaces);
            pem.lines()
                .map(|line| format!("{pad}- {line:?}"))
                .collect::<Vec<_>>()
                .join("\n")
        };
        let ca_block = indent_lines(&cert_pem, 8);
        let inline_cert_block = indent_lines(&cert_pem, 10);
        let inline_key_block = indent_lines(&key_pem, 10);

        let native = format!(
            r#"version: 1
config:
  data_dir: /var/lib/custom-calibox
  updates:
    core:
      url: https://updates.example.com/calibox-core
api:
  enable: true
  listen: 127.0.0.1:19090
  ui: /srv/ui
mitm:
  enable: true
  ca-cert: /etc/calibox/ca.pem
capture:
  enable: true
dns:
  cache:
    database: /tmp/fakeip.db
  hosts:
    enable: true
    use_system: true
    entries:
      box.local: 192.0.2.99
  ns:
    - "https://1.1.1.1/dns-query?CA_FILE=/etc/ssl/dns.pem"
inbounds:
  - name: sip-in
    type: ss
    listen: 127.0.0.1:18388
    cipher: aes-128-gcm
    password: secret
    transport:
      type: TCP_PLUG_SIP003
      config:
        plugin: local-helper
  - name: hy2-inline-in
    type: hy2
    listen: 127.0.0.1:18443
    users:
      - auth: user-secret
    security:
      type: masque
      config:
        type: file
        dir: /var/www/html
    tls:
      client_ca_file: /etc/ssl/client-ca.pem
      certs:
        - cert:
{inline_cert_block}
          key:
{inline_key_block}
outbounds:
  - name: sip-out
    type: ss
    server: 192.0.2.20
    port: 8388
    cipher: aes-128-gcm
    password: secret
    transport:
      type: tcp-plug-sip003
      config:
        plugin: local-helper
  - name: detour-out
    type: socks5
    server: 192.0.2.21
    port: 1080
    dialer-proxy: sip-out
  - name: https-anchor
    type: https
    server: 192.0.2.22
    port: 443
    tls: &shared_tls
      server-name: native.example.com
      CA_FILE: /etc/ssl/ca.pem
      ca:
{ca_block}
  - name: anytls-merged
    type: anytls
    server: 192.0.2.24
    port: 443
    password: secret
    tls:
      <<: *shared_tls
  - name: vless-ftcp
    type: vless
    server: 192.0.2.23
    port: 443
    uuid: 11111111-1111-4111-8111-111111111111
    transport:
      type: adtp-ftcp
      config:
        psk: 0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef
        ebpf_object: /opt/custom.o
groups:
  - name: GoneGroup
    type: select
    proxies: [sip-out, detour-out]
  - name: Primary
    type: select
    proxies: [detour-out, https-anchor]
proxy:
  tun:
    inbound: sip-in
route:
  - "LUA,custom.lua,DIRECT"
  - "DOMAIN,drop.example.com,GoneGroup"
  - "MATCH,GoneGroup"
"#
        );

        let (converted, yaml, cfg) = convert_and_parse(&native);
        assert_eq!(converted.format, Format::Calibox);
        assert!(converted.sanitized);
        assert!(!yaml.contains("/etc/"));
        assert!(!yaml.contains("/srv/"));
        assert!(!yaml.contains("/opt/"));
        assert!(!yaml.contains("local-helper"));
        assert!(cfg.config.updates.core.is_none());
        assert!(cfg.api.ui.is_none());
        assert!(!cfg.mitm.enable);
        assert!(!cfg.capture.enable);
        assert!(!cfg.dns.hosts.use_system);
        assert_eq!(cfg.dns.ns, vec!["https://1.1.1.1/dns-query"]);
        assert_eq!(cfg.inbounds.len(), 1);
        assert_eq!(cfg.inbounds[0].node.name, "hy2-inline-in");
        assert!(cfg.inbounds[0].node.option("security").is_none());
        assert_eq!(
            cfg.proxy.tun.as_ref().map(|t| t.inbound.as_str()),
            Some("hy2-inline-in")
        );
        let out_names: Vec<&str> = cfg.outbounds.iter().map(|o| o.name.as_str()).collect();
        assert_eq!(
            out_names,
            vec!["https-anchor", "anytls-merged", "vless-ftcp"]
        );
        assert_eq!(cfg.groups.len(), 1);
        assert_eq!(cfg.groups[0].name, "Primary");
        assert_eq!(cfg.route, vec!["MATCH,Primary".to_owned()]);

        let clean_native = "version: 1\n# preserve this user comment\ninbounds:\n  - name: mixed-in\n    type: mixed\n    listen: 127.0.0.1:17890\nroute:\n  - MATCH,DIRECT\n";
        let (clean_conv, clean_yaml, _) = convert_and_parse(clean_native);
        assert!(!clean_conv.sanitized);
        assert!(clean_yaml.contains("# preserve this user comment"));
    }
}
