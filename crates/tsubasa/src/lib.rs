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
pub mod obfs;
pub mod stream;

mod client;
mod server;

use anyhow::{Result, bail, ensure};
use serde::Deserialize;

pub use client::Outbound;
pub use server::{prepare, prepare_with_interface, serve};

fn enabled() -> bool {
    true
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
    pub password: String,
    #[serde(default)]
    pub obfs: bool,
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
}

impl Proxy {
    pub fn check(&self) -> Result<()> {
        ensure!(!self.server.trim().is_empty(), "tsubasa server is required");
        ensure!(self.port != 0, "tsubasa port must be nonzero");
        ensure!(
            !self.password.is_empty(),
            "tsubasa outbound password must not be empty"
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
        Ok(())
    }

    pub fn max_rate_bps(&self) -> Result<Option<f64>> {
        self.max_rate.as_deref().map(parse_rate_bps).transpose()
    }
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
