// SPDX-License-Identifier: PolyForm-Noncommercial-1.0.0

//! Experimental Rust translation of `AFK-in-RL/tsubasa` v2 Stream Mode.
//!
//! Provides a rateless stripe-based reliable multiplexed stream transport over UDP
//! with zero single-packet retransmission, two-half GF(2^8) RLNC repair, idempotent
//! `TALLY` feedback, and BBR/limiter-knee rate control.

pub mod cc;
pub mod crypto;
pub mod fec;
pub mod link;
pub mod mimic;
pub mod obfs;
pub mod pathmemory;
pub mod ports;
pub mod pq;
pub mod sizing;
pub mod stream;
pub mod subscribe;

mod client;
mod server;

use std::net::SocketAddr;

use anyhow::{Result, bail, ensure};
use serde::Deserialize;

pub use client::Outbound;
pub use server::{prepare, prepare_with_interface, serve};

fn enabled() -> bool {
    true
}

/// Decorative 5-byte outer prefix mode when `obfs` is enabled.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ObfsPrefix {
    #[default]
    None,
    Tls,
}

impl ObfsPrefix {
    pub fn to_mode(self) -> obfs::Mode {
        match self {
            Self::None => obfs::Mode::Plain,
            Self::Tls => obfs::Mode::Tls,
        }
    }
}

/// Carrier mimicry mode for the outer UDP wire format.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum LookMode {
    #[default]
    None,
    Quic,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
pub struct User {
    #[serde(default)]
    pub name: Option<String>,
    pub password: String,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
pub struct Inbound {
    #[serde(default)]
    pub password: Option<String>,
    #[serde(default)]
    pub users: Vec<User>,
    #[serde(default)]
    pub obfs: bool,
    #[serde(default)]
    pub obfs_prefix: ObfsPrefix,
    #[serde(default)]
    pub look: LookMode,
    #[serde(default = "enabled")]
    pub pq: bool,
    #[serde(default = "enabled")]
    pub tail_repair: bool,
    #[serde(default = "enabled", rename = "enable-udp")]
    pub enable_udp: bool,
    #[serde(default)]
    pub max_rate: Option<String>,
    #[serde(default)]
    pub conn_window: Option<u64>,
    #[serde(default)]
    pub stream_window: Option<u64>,
    #[serde(default)]
    pub idle_timeout: Option<u64>,
    #[serde(default)]
    pub mtu: Option<usize>,
    #[serde(default)]
    pub window: Option<String>,
    #[serde(default)]
    pub policy: sizing::Policy,
    #[serde(default)]
    pub send_buffer: Option<usize>,
    #[serde(default)]
    pub max_streams: Option<usize>,
    #[serde(default)]
    pub keepalive: Option<u64>,
    #[serde(default)]
    pub autotune: Option<u64>,
    #[serde(default)]
    pub report_interval: Option<u64>,
    #[serde(default)]
    pub ports: Option<String>,
    #[serde(default)]
    pub look_site: Option<String>,
    #[serde(default)]
    pub workers: Option<usize>,
    #[serde(default)]
    pub carry_listen: Option<String>,
    #[serde(default)]
    pub carry_password: Option<String>,
}

impl Default for Inbound {
    fn default() -> Self {
        Self {
            password: None,
            users: Vec::new(),
            obfs: false,
            obfs_prefix: ObfsPrefix::None,
            look: LookMode::None,
            pq: true,
            tail_repair: true,
            enable_udp: true,
            max_rate: None,
            conn_window: None,
            stream_window: None,
            idle_timeout: None,
            mtu: None,
            window: None,
            policy: sizing::Policy::Auto,
            send_buffer: None,
            max_streams: None,
            keepalive: None,
            autotune: None,
            report_interval: None,
            ports: None,
            look_site: None,
            workers: None,
            carry_listen: None,
            carry_password: None,
        }
    }
}

impl Inbound {
    pub fn check(&self) -> Result<()> {
        let mut seen = std::collections::HashSet::new();
        let mut count = 0usize;
        if let Some(pw) = &self.password {
            ensure!(!pw.is_empty(), "tsubasa inbound password must not be empty");
            ensure!(seen.insert(pw.as_str()), "duplicate tsubasa password");
            count += 1;
        }
        for u in &self.users {
            ensure!(
                !u.password.is_empty(),
                "tsubasa user password must not be empty"
            );
            ensure!(
                seen.insert(u.password.as_str()),
                "duplicate tsubasa user password"
            );
            count += 1;
        }
        ensure!(
            count > 0,
            "tsubasa inbound requires password or at least one user"
        );
        ensure!(
            !(self.look == LookMode::Quic && self.obfs),
            "tsubasa inbound cannot combine look=quic with obfs=true"
        );
        if let Some(r) = &self.max_rate {
            let _ = parse_rate_bps(r)?;
        }
        if let Some(w) = self.conn_window {
            ensure!(w >= 64 * 1024, "tsubasa conn-window must be >= 65536");
        }
        if let Some(w) = self.stream_window {
            ensure!(w >= 16 * 1024, "tsubasa stream-window must be >= 16384");
        }
        if let Some(t) = self.idle_timeout {
            ensure!(t >= 5, "tsubasa idle-timeout must be >= 5 seconds");
        }
        if let Some(mtu) = self.mtu {
            ensure!(
                (576..=sizing::MAX_UDP_PAYLOAD).contains(&mtu),
                "tsubasa mtu must be in 576..={}",
                sizing::MAX_UDP_PAYLOAD
            );
        }
        if let Some(win) = &self.window {
            let _ = sizing::parse_window(win)?;
        }
        if let Some(sb) = self.send_buffer {
            ensure!(sb >= 16_384, "tsubasa send-buffer must be >= 16384");
        }
        if let Some(ms) = self.max_streams {
            ensure!(ms >= 1, "tsubasa max-streams must be >= 1");
        }
        if let Some(workers) = self.workers {
            ensure!((1..=64).contains(&workers), "tsubasa workers must be in 1..=64");
        }
        if let Some(ports_spec) = &self.ports {
            let _ = ports::parse_port_range(ports_spec)?;
        }
        if let Some(site) = &self.look_site {
            let _ = link::parse_host_port(site)?;
        }
        match (&self.carry_listen, &self.carry_password) {
            (Some(addr), Some(pw)) => {
                ensure!(
                    !addr.trim().is_empty(),
                    "tsubasa carry-listen must not be empty"
                );
                ensure!(
                    !pw.is_empty(),
                    "tsubasa carry-password must not be empty"
                );
                if addr.parse::<SocketAddr>().is_err() {
                    let _ = link::parse_host_port(addr)?;
                }
            }
            (Some(_), None) | (None, Some(_)) => {
                bail!("tsubasa carry-listen and carry-password must both be set");
            }
            (None, None) => {}
        }
        Ok(())
    }

    /// Returns `(name, password)` list for all configured credentials.
    pub fn credentials(&self) -> Vec<(String, String)> {
        let mut out = Vec::new();
        if let Some(pw) = &self.password {
            out.push(("default".to_owned(), pw.clone()));
        }
        for (idx, u) in self.users.iter().enumerate() {
            let name = u
                .name
                .clone()
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| format!("user-{idx}"));
            out.push((name, u.password.clone()));
        }
        out
    }

    pub fn max_rate_bps(&self) -> Result<Option<f64>> {
        self.max_rate.as_deref().map(parse_rate_bps).transpose()
    }
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
pub struct Proxy {
    pub server: String,
    pub port: u16,
    #[serde(default)]
    pub servers: Vec<String>,
    pub password: String,
    #[serde(default)]
    pub obfs: bool,
    #[serde(default)]
    pub obfs_prefix: ObfsPrefix,
    #[serde(default)]
    pub look: LookMode,
    #[serde(default)]
    pub look_name: Option<String>,
    #[serde(default = "enabled")]
    pub pq: bool,
    #[serde(default = "enabled")]
    pub tail_repair: bool,
    #[serde(default = "enabled", rename = "enable-udp")]
    pub enable_udp: bool,
    #[serde(default)]
    pub max_rate: Option<String>,
    #[serde(default)]
    pub conn_window: Option<u64>,
    #[serde(default)]
    pub stream_window: Option<u64>,
    #[serde(default)]
    pub idle_timeout: Option<u64>,
    #[serde(default)]
    pub mtu: Option<usize>,
    #[serde(default)]
    pub window: Option<String>,
    #[serde(default)]
    pub policy: sizing::Policy,
    #[serde(default)]
    pub calibrate: bool,
    #[serde(default = "enabled")]
    pub pmtu: bool,
    #[serde(default)]
    pub paths: Option<usize>,
    #[serde(default)]
    pub hop: Option<u64>,
    #[serde(default)]
    pub send_buffer: Option<usize>,
    #[serde(default)]
    pub max_streams: Option<usize>,
    #[serde(default)]
    pub keepalive: Option<u64>,
    #[serde(default)]
    pub autotune: Option<u64>,
    #[serde(default)]
    pub report_interval: Option<u64>,
    #[serde(default)]
    pub via: Option<String>,
    #[serde(default)]
    pub via_password: Option<String>,
}

impl Default for Proxy {
    fn default() -> Self {
        Self {
            server: String::new(),
            port: 0,
            servers: Vec::new(),
            password: String::new(),
            obfs: false,
            obfs_prefix: ObfsPrefix::None,
            look: LookMode::None,
            look_name: None,
            pq: true,
            tail_repair: true,
            enable_udp: true,
            max_rate: None,
            conn_window: None,
            stream_window: None,
            idle_timeout: None,
            mtu: None,
            window: None,
            policy: sizing::Policy::Auto,
            calibrate: false,
            pmtu: true,
            paths: None,
            hop: None,
            send_buffer: None,
            max_streams: None,
            keepalive: None,
            autotune: None,
            report_interval: None,
            via: None,
            via_password: None,
        }
    }
}

impl Proxy {
    pub fn check(&self) -> Result<()> {
        ensure!(!self.server.trim().is_empty(), "tsubasa server is required");
        ensure!(self.port != 0, "tsubasa port must be nonzero");
        ensure!(
            !self.password.is_empty(),
            "tsubasa outbound password must not be empty"
        );
        ensure!(
            !(self.look == LookMode::Quic && self.obfs),
            "tsubasa outbound cannot combine look=quic with obfs=true"
        );
        for addr in &self.servers {
            let _ = link::parse_host_port(addr)?;
        }
        if let Some(r) = &self.max_rate {
            let _ = parse_rate_bps(r)?;
        }
        if let Some(w) = self.conn_window {
            ensure!(w >= 64 * 1024, "tsubasa conn-window must be >= 65536");
        }
        if let Some(w) = self.stream_window {
            ensure!(w >= 16 * 1024, "tsubasa stream-window must be >= 16384");
        }
        if let Some(t) = self.idle_timeout {
            ensure!(t >= 5, "tsubasa idle-timeout must be >= 5 seconds");
        }
        if let Some(mtu) = self.mtu {
            ensure!(
                (576..=sizing::MAX_UDP_PAYLOAD).contains(&mtu),
                "tsubasa mtu must be in 576..={}",
                sizing::MAX_UDP_PAYLOAD
            );
        }
        if let Some(win) = &self.window {
            let _ = sizing::parse_window(win)?;
        }
        if let Some(paths) = self.paths {
            ensure!(
                (1..=crypto::MAX_PATHS).contains(&paths),
                "tsubasa paths must be in 1..={}",
                crypto::MAX_PATHS
            );
        }
        if let Some(sb) = self.send_buffer {
            ensure!(sb >= 16_384, "tsubasa send-buffer must be >= 16384");
        }
        if let Some(ms) = self.max_streams {
            ensure!(ms >= 1, "tsubasa max-streams must be >= 1");
        }
        match (&self.via, &self.via_password) {
            (Some(addr), Some(pw)) => {
                let _ = link::parse_host_port(addr)?;
                ensure!(!pw.is_empty(), "tsubasa via-password must not be empty");
            }
            (Some(_), None) | (None, Some(_)) => {
                bail!("tsubasa via and via-password must both be set");
            }
            (None, None) => {}
        }
        Ok(())
    }

    pub fn max_rate_bps(&self) -> Result<Option<f64>> {
        self.max_rate.as_deref().map(parse_rate_bps).transpose()
    }
}

/// Converts a parsed `tsubasa://` share-link configuration into a validated [`Proxy`].
pub fn from_link_config(cfg: &subscribe::LinkConfig) -> Result<Proxy> {
    let obfs_prefix = match cfg.obfs_prefix.trim().to_ascii_lowercase().as_str() {
        "" | "none" => ObfsPrefix::None,
        "tls" => ObfsPrefix::Tls,
        other => bail!("tsubasa: unsupported obfs prefix {other:?}"),
    };
    let look = match cfg.look.trim().to_ascii_lowercase().as_str() {
        "" | "none" => LookMode::None,
        "quic" => LookMode::Quic,
        other => bail!("tsubasa: unsupported look mode {other:?}"),
    };
    let policy = match cfg.policy.as_deref() {
        Some(raw) if !raw.trim().is_empty() => raw.parse::<sizing::Policy>()?,
        _ => sizing::Policy::Auto,
    };
    let mut servers = Vec::new();
    for &p in &cfg.ports {
        if p != cfg.port && p != 0 {
            servers.push(link::format_host_port(&cfg.host, p));
        }
    }
    let proxy = Proxy {
        server: cfg.host.clone(),
        port: cfg.port,
        servers,
        password: cfg.password.clone(),
        obfs: cfg.obfs && look == LookMode::None,
        obfs_prefix,
        look,
        look_name: (!cfg.look_name.is_empty()).then(|| cfg.look_name.clone()),
        pq: cfg.pq || look == LookMode::Quic,
        mtu: cfg.mtu,
        window: cfg.window.clone(),
        policy,
        ..Proxy::default()
    };
    proxy.check()?;
    Ok(proxy)
}

/// Parses a human-readable rate string like `"100M"`, `"50Mbps"`, `"1G"`, `"500K"`,
/// returning **bytes per second** (matching tsubasa `-max-rate`, which is bits/s).
pub fn parse_rate_bps(raw: &str) -> Result<f64> {
    let s = raw.trim();
    if s.is_empty() {
        bail!("empty rate");
    }
    let split = s
        .find(|c: char| !c.is_ascii_digit() && c != '.')
        .unwrap_or(s.len());
    let num: f64 = s[..split]
        .parse()
        .map_err(|_| anyhow::anyhow!("invalid rate number: {raw}"))?;
    ensure!(num.is_finite() && num > 0.0, "rate must be positive: {raw}");
    let suffix = s[split..].trim().to_ascii_lowercase();
    let bits_per_sec = match suffix.as_str() {
        "" | "b" | "bps" => num,
        "k" | "kb" | "kbps" | "kbit" | "kbit/s" => num * 1_000.0,
        "m" | "mb" | "mbps" | "mbit" | "mbit/s" => num * 1_000_000.0,
        "g" | "gb" | "gbps" | "gbit" | "gbit/s" => num * 1_000_000_000.0,
        other => bail!("unknown rate suffix '{other}' in '{raw}'"),
    };
    Ok(bits_per_sec / 8.0)
}
