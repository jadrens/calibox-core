// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

//! Share-link parsing and formatting for `tsubasa://` URIs.
//!
//! Translates `AFK-in-RL/tsubasa`'s `subscribe/subscribe.go`. Error messages never echo
//! the raw URI so passwords cannot leak into logs.

use std::fmt::Write as _;

use anyhow::{Result, bail, ensure};

use crate::ports::parse_port_range;
use crate::sizing::{MAX_UDP_PAYLOAD, Policy, parse_window};

/// Configuration carried by a `tsubasa://` share-link.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LinkConfig {
    pub host: String,
    pub port: u16,
    pub password: String,
    pub transport: String,
    pub obfs: bool,
    pub obfs_prefix: String,
    pub look: String,
    pub look_name: String,
    pub hello: String,
    pub ports: Vec<u16>,
    pub pq: bool,
    pub mtu: Option<usize>,
    pub window: Option<String>,
    pub policy: Option<String>,
    pub tun_addr: Option<String>,
}

/// Parses one `tsubasa://` share-link into a [`LinkConfig`].
pub fn parse_link(uri: &str) -> Result<LinkConfig> {
    let trimmed = uri.trim();
    let Some(rest) = trimmed.strip_prefix("tsubasa://") else {
        bail!("subscribe: not a tsubasa:// URI");
    };
    let without_frag = rest.split_once('#').map_or(rest, |(head, _)| head);
    let (authority, query) = match without_frag.split_once('?') {
        Some((a, q)) => (a, q),
        None => (without_frag, ""),
    };
    let authority = authority.split_once('/').map_or(authority, |(h, _)| h);
    ensure!(!authority.is_empty(), "subscribe: the link has no host");

    let (password, host_port) = match authority.rsplit_once('@') {
        Some((user, hp)) => (percent_decode(user, false)?, hp),
        None => (String::new(), authority),
    };
    let (host, port) = split_host_port(host_port)?;
    ensure!(!host.is_empty(), "subscribe: the link has no host");
    ensure!(port != 0, "subscribe: port must be nonzero");

    let mut cfg = LinkConfig {
        host,
        port,
        password,
        ..LinkConfig::default()
    };

    let mut explicit_obfs_bool: Option<bool> = None;
    for pair in query.split('&') {
        if pair.is_empty() {
            continue;
        }
        let (raw_k, raw_v) = pair.split_once('=').unwrap_or((pair, ""));
        let key = percent_decode(raw_k, true)?.to_ascii_lowercase();
        let val = percent_decode(raw_v, true)?;

        match key.as_str() {
            "transport" => {
                cfg.transport = val.trim().to_ascii_lowercase();
            }
            "obfs" => {
                let low = val.to_ascii_lowercase();
                match low.as_str() {
                    "" | "none" => {
                        cfg.obfs_prefix = low;
                        explicit_obfs_bool = Some(false);
                    }
                    "0" | "false" => explicit_obfs_bool = Some(false),
                    "1" | "true" => explicit_obfs_bool = Some(true),
                    "tls" => {
                        cfg.obfs_prefix = low;
                        explicit_obfs_bool = Some(true);
                    }
                    other => bail!("subscribe: bad obfs {other:?}"),
                }
            }
            "obfs-prefix" | "obfs_prefix" => {
                let low = val.to_ascii_lowercase();
                match low.as_str() {
                    "" | "none" | "tls" | "auto" => cfg.obfs_prefix = low,
                    other => bail!("subscribe: bad obfs prefix {other:?}"),
                }
            }
            "look" => {
                let low = val.to_ascii_lowercase();
                match low.as_str() {
                    "" | "quic" | "tls" => cfg.look = low,
                    other => bail!("subscribe: bad look {other:?}"),
                }
            }
            "sni" | "look-name" | "look_name" => cfg.look_name = val,
            "hello" => {
                let low = val.trim().to_ascii_lowercase();
                match low.as_str() {
                    "" | "browser" => cfg.hello = low,
                    other => bail!("subscribe: bad hello {other:?}"),
                }
            }
            "ports" => {
                if !val.trim().is_empty() {
                    cfg.ports = parse_port_range(&val)?;
                }
            }
            "pq" => {
                cfg.pq = match val.to_ascii_lowercase().as_str() {
                    "1" | "true" | "on" => true,
                    "" | "0" | "false" | "off" => false,
                    other => bail!("subscribe: bad pq flag {other:?}"),
                };
            }
            "mtu" => {
                if !val.trim().is_empty() {
                    let mtu: usize = val
                        .trim()
                        .parse()
                        .map_err(|_| anyhow::anyhow!("subscribe: bad mtu {val:?}"))?;
                    ensure!(
                        mtu > 0 && mtu <= MAX_UDP_PAYLOAD,
                        "subscribe: mtu {mtu} out of range 1..={MAX_UDP_PAYLOAD}"
                    );
                    cfg.mtu = Some(mtu);
                }
            }
            "window" => {
                if !val.trim().is_empty() {
                    let _ = parse_window(&val)?;
                    cfg.window = Some(val.trim().to_owned());
                }
            }
            "policy" => {
                if !val.trim().is_empty() {
                    let parsed: Policy = val.parse()?;
                    cfg.policy = Some(parsed.to_string());
                }
            }
            "ip" | "tun-addr" | "tun_addr" if !val.trim().is_empty() => {
                cfg.tun_addr = Some(val.trim().to_owned());
            }
            _ => {}
        }
    }

    if cfg.transport == "tcp" {
        cfg.transport = "udp".to_owned();
        if cfg.look == "tls" {
            cfg.look = "quic".to_owned();
        }
    }
    match cfg.transport.as_str() {
        "" | "udp" | "faketcp" | "faketcp-auto" | "auto" => {}
        other => bail!("subscribe: bad transport {other:?}"),
    }

    cfg.obfs =
        explicit_obfs_bool.unwrap_or(!cfg.obfs_prefix.is_empty() && cfg.obfs_prefix != "none");

    let eff_transport = if cfg.transport.is_empty() {
        "udp"
    } else if cfg.transport == "auto" {
        "faketcp-auto"
    } else {
        cfg.transport.as_str()
    };

    if !cfg.look.is_empty() {
        ensure!(
            !cfg.look_name.is_empty(),
            "subscribe: look={} needs sni/look-name",
            cfg.look
        );
        ensure!(
            !cfg.obfs,
            "subscribe: look={} takes the obfuscation's place; link has both",
            cfg.look
        );
        match cfg.look.as_str() {
            "quic" => ensure!(
                matches!(eff_transport, "udp" | "faketcp-auto"),
                "subscribe: look=quic is for udp or faketcp-auto, not {eff_transport:?}"
            ),
            "tls" => ensure!(
                eff_transport == "faketcp",
                "subscribe: look=tls is for faketcp, not {eff_transport:?}"
            ),
            _ => {}
        }
    }

    Ok(cfg)
}

/// Formats a [`LinkConfig`] as a `tsubasa://` share-link.
pub fn format_link(cfg: &LinkConfig) -> String {
    let mut out = String::from("tsubasa://");
    if !cfg.password.is_empty() {
        percent_encode_into(&cfg.password, &mut out);
        out.push('@');
    }
    if cfg.host.contains(':') && !cfg.host.starts_with('[') {
        out.push('[');
        out.push_str(&cfg.host);
        out.push(']');
    } else {
        out.push_str(&cfg.host);
    }
    let _ = write!(out, ":{}", cfg.port);

    let mut params: Vec<(&str, String)> = Vec::new();
    if !cfg.transport.is_empty() && cfg.transport != "udp" {
        params.push(("transport", cfg.transport.clone()));
    }
    if cfg.obfs {
        let prefix = if cfg.obfs_prefix.is_empty() || cfg.obfs_prefix == "none" {
            "tls"
        } else {
            cfg.obfs_prefix.as_str()
        };
        params.push(("obfs", prefix.to_owned()));
    }
    if !cfg.look.is_empty() {
        params.push(("look", cfg.look.clone()));
    }
    if !cfg.look_name.is_empty() {
        params.push(("sni", cfg.look_name.clone()));
    }
    if !cfg.hello.is_empty() {
        params.push(("hello", cfg.hello.clone()));
    }
    if !cfg.ports.is_empty() {
        params.push(("ports", format_ports(&cfg.ports)));
    }
    if cfg.pq {
        params.push(("pq", "1".to_owned()));
    }
    if let Some(mtu) = cfg.mtu {
        params.push(("mtu", mtu.to_string()));
    }
    if let Some(ref window) = cfg.window {
        params.push(("window", window.clone()));
    }
    if let Some(ref policy) = cfg.policy {
        params.push(("policy", policy.clone()));
    }
    if let Some(ref tun_addr) = cfg.tun_addr {
        params.push(("ip", tun_addr.clone()));
    }

    if !params.is_empty() {
        out.push('?');
        for (i, (k, v)) in params.iter().enumerate() {
            if i > 0 {
                out.push('&');
            }
            out.push_str(k);
            out.push('=');
            percent_encode_into(v, &mut out);
        }
    }
    out
}

fn split_host_port(host_port: &str) -> Result<(String, u16)> {
    let (host, port_s) = if let Some(after_open) = host_port.strip_prefix('[') {
        let Some((h, tail)) = after_open.split_once(']') else {
            bail!("subscribe: unterminated IPv6 host");
        };
        let Some(p) = tail.strip_prefix(':') else {
            bail!("subscribe: server must be host:port");
        };
        (h.to_owned(), p)
    } else {
        let Some((h, p)) = host_port.rsplit_once(':') else {
            bail!("subscribe: server must be host:port");
        };
        if h.contains(':') {
            bail!("subscribe: IPv6 host must be bracketed");
        }
        (h.to_owned(), p)
    };
    let port: u16 = port_s
        .parse()
        .map_err(|_| anyhow::anyhow!("subscribe: bad port {port_s:?}"))?;
    Ok((host, port))
}

fn format_ports(ports: &[u16]) -> String {
    let mut parts = Vec::new();
    let mut i = 0;
    while i < ports.len() {
        let start = ports[i];
        let mut end = start;
        while i + 1 < ports.len() && ports[i + 1] == end.saturating_add(1) {
            i += 1;
            end = ports[i];
        }
        if start == end {
            parts.push(start.to_string());
        } else {
            parts.push(format!("{start}-{end}"));
        }
        i += 1;
    }
    parts.join(",")
}

fn percent_encode_into(input: &str, out: &mut String) {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    for &b in input.as_bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') {
            out.push(b as char);
        } else {
            out.push('%');
            out.push(HEX[(b >> 4) as usize] as char);
            out.push(HEX[(b & 0x0f) as usize] as char);
        }
    }
}

fn percent_decode(input: &str, plus_as_space: bool) -> Result<String> {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'%' => {
                ensure!(i + 2 < bytes.len(), "subscribe: truncated percent-escape");
                let hi = hex_val(bytes[i + 1])?;
                let lo = hex_val(bytes[i + 2])?;
                out.push((hi << 4) | lo);
                i += 3;
            }
            b'+' if plus_as_space => {
                out.push(b' ');
                i += 1;
            }
            b => {
                out.push(b);
                i += 1;
            }
        }
    }
    String::from_utf8(out).map_err(|_| anyhow::anyhow!("subscribe: invalid UTF-8 in URI"))
}

fn hex_val(b: u8) -> Result<u8> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        b'A'..=b'F' => Ok(b - b'A' + 10),
        _ => bail!("subscribe: invalid hex digit in percent-escape"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip_obfs_and_ports() {
        let cfg = LinkConfig {
            host: "edge.example.com".to_owned(),
            port: 15300,
            password: "s3cr3t:pass/word+1".to_owned(),
            obfs: true,
            obfs_prefix: "tls".to_owned(),
            ports: vec![15300, 15301, 15302, 15310],
            pq: true,
            mtu: Some(1400),
            window: Some("340-560".to_owned()),
            policy: Some("pad-up".to_owned()),
            tun_addr: Some("10.9.0.5/24".to_owned()),
            ..LinkConfig::default()
        };
        let uri = format_link(&cfg);
        assert!(uri.starts_with("tsubasa://"));
        let parsed = parse_link(&uri).unwrap();
        assert_eq!(parsed, cfg);
    }

    #[test]
    fn round_trip_quic_look_ipv6() {
        let cfg = LinkConfig {
            host: "2001:db8::1".to_owned(),
            port: 443,
            password: "pw".to_owned(),
            look: "quic".to_owned(),
            look_name: "www.example.com".to_owned(),
            ports: vec![443, 8443],
            ..LinkConfig::default()
        };
        let uri = format_link(&cfg);
        assert!(uri.contains("[2001:db8::1]:443"));
        let parsed = parse_link(&uri).unwrap();
        assert_eq!(parsed, cfg);
    }

    #[test]
    fn round_trip_faketcp_tls_and_errors_never_leak_password() {
        let cfg = LinkConfig {
            host: "edge.example.com".to_owned(),
            port: 443,
            password: "top-secret-password".to_owned(),
            transport: "faketcp".to_owned(),
            look: "tls".to_owned(),
            look_name: "www.example.com".to_owned(),
            hello: "browser".to_owned(),
            ..LinkConfig::default()
        };
        let uri = format_link(&cfg);
        let parsed = parse_link(&uri).unwrap();
        assert_eq!(parsed, cfg);

        // look=tls on udp must fail.
        assert!(
            parse_link("tsubasa://pw@1.2.3.4:443?transport=udp&look=tls&sni=example.com").is_err()
        );
        // Error messages must never contain the URI's password.
        let bad = parse_link("tsubasa://super_secret_pw@1.2.3.4:notaport");
        let msg = bad.unwrap_err().to_string();
        assert!(!msg.contains("super_secret_pw"));
    }

    #[test]
    fn parse_obfs_prefix_and_look_name_aliases() {
        let parsed =
            parse_link("tsubasa://pw@1.2.3.4:15300?obfs=1&obfs-prefix=tls&ports=15300-15302#Main")
                .unwrap();
        assert!(parsed.obfs);
        assert_eq!(parsed.obfs_prefix, "tls");
        assert_eq!(parsed.ports, vec![15300, 15301, 15302]);

        let quic =
            parse_link("tsubasa://pw@1.2.3.4:443?look=quic&look-name=cdn.example.com").unwrap();
        assert_eq!(quic.look, "quic");
        assert_eq!(quic.look_name, "cdn.example.com");

        // Conflict between obfs and look is rejected.
        assert!(
            parse_link("tsubasa://pw@1.2.3.4:443?obfs=tls&look=quic&sni=cdn.example.com").is_err()
        );
        // look=quic without sni/look-name is rejected.
        assert!(parse_link("tsubasa://pw@1.2.3.4:443?look=quic").is_err());
    }
}
