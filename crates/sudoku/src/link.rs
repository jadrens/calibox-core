// SPDX-License-Identifier: GPL-3.0-or-later
// Ported from github.com/SUDOKU-ASCII/tsudoku/cmd/tsudoku/main.go (GPL-3.0).

use std::fmt;

use anyhow::{Result, bail, ensure};
use url::Url;

use crate::config::{HttpMaskOutbound, Proxy, TableType, UdpMode};
use crate::keys::{PrivateKey, PublicKey};

#[derive(Clone, PartialEq)]
pub struct LinkConfig {
    pub name: Option<String>,
    pub server: String,
    pub port: u16,
    pub server_key: String,
    pub private_key: String,
    pub padding_rate: f64,
    pub udp_mode: UdpMode,
    pub table_type: TableType,
    pub conns: usize,
    pub httpht_enable: bool,
    pub httpht_tls: bool,
    pub httpht_host: Option<String>,
}

impl fmt::Debug for LinkConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("LinkConfig")
            .field("name", &self.name)
            .field("server", &self.server)
            .field("port", &self.port)
            .field("server_key", &self.server_key)
            .field("private_key", &"<redacted>")
            .field("padding_rate", &self.padding_rate)
            .field("udp_mode", &self.udp_mode)
            .field("table_type", &self.table_type)
            .field("conns", &self.conns)
            .field("httpht_enable", &self.httpht_enable)
            .field("httpht_tls", &self.httpht_tls)
            .field("httpht_host", &self.httpht_host)
            .finish()
    }
}

pub fn parse_link(raw: &str) -> Result<LinkConfig> {
    let trimmed = raw.trim();
    if !(trimmed.starts_with("sudoku://") || trimmed.starts_with("tsudoku://")) {
        bail!("sudoku link: scheme must be sudoku:// or tsudoku://");
    }
    // Never include `raw` in error strings because `raw` embeds the user's private key.
    let u = Url::parse(trimmed).map_err(|_| anyhow::anyhow!("sudoku link: invalid URL syntax"))?;
    let server_key = percent_decode(u.username());
    let Some(priv_raw) = u.password() else {
        bail!("sudoku link: expected sudoku://SERVER-KEY:PRIVATE-KEY@HOST:PORT");
    };
    let private_key = percent_decode(priv_raw);
    PublicKey::parse(&server_key)?;
    PrivateKey::parse(&private_key)?;

    let Some(host_raw) = u.host_str() else {
        bail!("sudoku link: missing server host");
    };
    let server = host_raw.trim_matches(['[', ']']).to_owned();
    ensure!(!server.is_empty(), "sudoku link: empty server host");
    let Some(port) = u.port() else {
        bail!("sudoku link: explicit server port required");
    };
    ensure!(port > 0, "sudoku link: port must be non-zero");

    let mut padding_rate = 0.0f64;
    let mut udp_mode = UdpMode::On;
    let mut table_type = TableType::PreferAscii;
    let mut conns = 2usize;
    let mut httpht_enable = false;
    let mut httpht_tls = false;
    let mut httpht_host: Option<String> = None;

    for (k, v) in u.query_pairs() {
        let val = unquote_json_str(&v);
        match k.as_ref() {
            "padding-rate" => {
                padding_rate = val
                    .parse::<f64>()
                    .map_err(|_| anyhow::anyhow!("sudoku link: invalid padding-rate"))?;
                ensure!(
                    padding_rate.is_finite() && (0.0..=1.0).contains(&padding_rate),
                    "sudoku link: padding-rate outside [0, 1]"
                );
            }
            "udp" | "udp-mode" => {
                udp_mode = match val.as_str() {
                    "on" => UdpMode::On,
                    "off" => UdpMode::Off,
                    "force" => UdpMode::Force,
                    _ => bail!("sudoku link: udp must be on, off, or force"),
                };
            }
            "low-entropy" => {
                table_type = match val.as_str() {
                    "true" | "1" => TableType::PreferEntropy,
                    "false" | "0" => TableType::PreferAscii,
                    _ => bail!("sudoku link: invalid low-entropy boolean"),
                };
            }
            "table-type" => {
                table_type = match val.as_str() {
                    "prefer-ascii" | "prefer_ascii" | "ascii" => TableType::PreferAscii,
                    "prefer-entropy" | "prefer_entropy" | "entropy" => TableType::PreferEntropy,
                    _ => bail!("sudoku link: invalid table-type"),
                };
            }
            "conns" => {
                conns = val
                    .parse::<usize>()
                    .map_err(|_| anyhow::anyhow!("sudoku link: invalid conns"))?;
                ensure!(
                    (1..=64).contains(&conns),
                    "sudoku link: conns must be in 1..=64"
                );
            }
            "httpht" => {
                parse_httpht_query(&v, &mut httpht_enable, &mut httpht_tls, &mut httpht_host)?;
            }
            "expose" => {
                bail!("sudoku link: reverse proxy expose is not supported");
            }
            "mode" | "rules" | "dns" | "listen" | "log" => {}
            _ => bail!("sudoku link: unknown query parameter"),
        }
    }

    if httpht_enable && udp_mode == UdpMode::Force && !httpht_tls {
        bail!("sudoku link: udp=force with httpht requires https (HTTP/3)");
    }

    let name = u
        .fragment()
        .map(percent_decode)
        .filter(|s| !s.trim().is_empty());

    Ok(LinkConfig {
        name,
        server,
        port,
        server_key,
        private_key,
        padding_rate,
        udp_mode,
        table_type,
        conns,
        httpht_enable,
        httpht_tls,
        httpht_host,
    })
}

fn parse_httpht_query(
    raw: &str,
    enable: &mut bool,
    tls: &mut bool,
    host: &mut Option<String>,
) -> Result<()> {
    #[derive(serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    struct RawHttpht {
        #[serde(default)]
        enable: bool,
        #[serde(default)]
        host: String,
    }
    let parsed: RawHttpht = serde_json::from_str(raw)
        .map_err(|_| anyhow::anyhow!("sudoku link: invalid httpht JSON value"))?;
    *enable = parsed.enable;
    if !parsed.host.trim().is_empty() {
        let h = parsed.host.trim();
        if h.contains("://") {
            let parsed_url = Url::parse(h)
                .map_err(|_| anyhow::anyhow!("sudoku link: invalid httpht.host URL"))?;
            match parsed_url.scheme() {
                "http" => *tls = false,
                "https" => *tls = true,
                _ => bail!("sudoku link: httpht.host scheme must be http or https"),
            }
            let Some(url_host) = parsed_url.host_str() else {
                bail!("sudoku link: httpht.host missing hostname");
            };
            if parsed_url.path() != "/" && !parsed_url.path().is_empty() {
                bail!("sudoku link: non-root httpht path is not supported in httpmask.host");
            }
            let host_str = match parsed_url.port() {
                Some(p) => format!("{url_host}:{p}"),
                None => url_host.to_owned(),
            };
            *host = Some(host_str);
        } else {
            ensure!(!h.contains('/'), "sudoku link: invalid httpht.host");
            *host = Some(h.to_owned());
        }
    }
    Ok(())
}

pub fn format_link(cfg: &LinkConfig) -> Result<String> {
    PublicKey::parse(&cfg.server_key)?;
    PrivateKey::parse(&cfg.private_key)?;
    let host_part = if cfg.server.contains(':') && !cfg.server.starts_with('[') {
        format!("[{}]:{}", cfg.server, cfg.port)
    } else {
        format!("{}:{}", cfg.server, cfg.port)
    };
    let mut u = Url::parse(&format!("sudoku://{host_part}"))
        .map_err(|_| anyhow::anyhow!("sudoku link: invalid server address"))?;
    u.set_username(&cfg.server_key)
        .map_err(|_| anyhow::anyhow!("sudoku link: invalid server-key"))?;
    u.set_password(Some(&cfg.private_key))
        .map_err(|_| anyhow::anyhow!("sudoku link: invalid private-key"))?;

    {
        let mut qp = u.query_pairs_mut();
        if cfg.conns != 2 {
            qp.append_pair("conns", &cfg.conns.to_string());
        }
        if cfg.httpht_enable {
            let scheme = if cfg.httpht_tls { "https" } else { "http" };
            let obj = match &cfg.httpht_host {
                Some(h) if !h.is_empty() => serde_json::json!({
                    "enable": true,
                    "host": format!("{scheme}://{h}"),
                }),
                _ if cfg.httpht_tls => serde_json::json!({
                    "enable": true,
                    "host": format!("https://{host_part}"),
                }),
                _ => serde_json::json!({ "enable": true }),
            };
            qp.append_pair("httpht", &obj.to_string());
        }
        if cfg.table_type == TableType::PreferEntropy {
            qp.append_pair("low-entropy", "true");
        }
        if cfg.padding_rate > 0.0 {
            qp.append_pair("padding-rate", &cfg.padding_rate.to_string());
        }
        if cfg.udp_mode != UdpMode::On {
            qp.append_pair("udp", cfg.udp_mode.as_str());
        }
    }
    if u.query() == Some("") {
        u.set_query(None);
    }
    if let Some(name) = &cfg.name
        && !name.is_empty()
    {
        u.set_fragment(Some(name));
    }
    Ok(u.into())
}

impl LinkConfig {
    pub fn into_proxy(self) -> Result<Proxy> {
        let proxy = Proxy {
            server: self.server,
            port: self.port,
            private_key: self.private_key,
            server_key: self.server_key,
            padding_rate: self.padding_rate,
            udp_mode: self.udp_mode,
            conns: self.conns,
            table_type: self.table_type,
            httpmask: self.httpht_enable.then_some(HttpMaskOutbound {
                enable: true,
                tls: self.httpht_tls,
                host: self.httpht_host,
            }),
            tls: Default::default(),
            allow_udp: true,
            tfo: Default::default(),
            happy_eyeballs: Default::default(),
            congestion: None,
        };
        proxy.check()?;
        Ok(proxy)
    }
}

fn unquote_json_str(s: &str) -> String {
    serde_json::from_str::<String>(s).unwrap_or_else(|_| s.to_owned())
}

fn percent_decode(s: &str) -> String {
    url::form_urlencoded::parse(s.as_bytes())
        .next()
        .filter(|(_, v)| v.is_empty() && !s.contains('='))
        .map(|(k, _)| k.into_owned())
        .unwrap_or_else(|| {
            let mut out = Vec::with_capacity(s.len());
            let bytes = s.as_bytes();
            let mut i = 0;
            while i < bytes.len() {
                if bytes[i] == b'%'
                    && i + 2 < bytes.len()
                    && let Ok(hex_str) = std::str::from_utf8(&bytes[i + 1..i + 3])
                    && let Ok(b) = u8::from_str_radix(hex_str, 16)
                {
                    out.push(b);
                    i += 3;
                    continue;
                }
                out.push(bytes[i]);
                i += 1;
            }
            String::from_utf8_lossy(&out).into_owned()
        })
}
