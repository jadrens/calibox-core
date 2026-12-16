//! Hysteria 2 transport for calibox-core.
#![forbid(unsafe_code)]

mod auth;
mod brutal;
mod chrome;
mod congestion;
mod dispatch;
mod early;
mod hop;
mod masquerade;
mod obfs;
mod options;
use options::{Masquerade, Quic, ServerTls, User};
mod client;
mod server;
mod tls;
mod tunnel;
mod udp;
mod wire;

use std::{path::PathBuf, time::Duration};

pub use client::Outbound;
use serde::Deserialize;
pub use server::{prepare, serve};

const TIMEOUT: Duration = Duration::from_secs(10);

#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
pub struct Inbound {
    pub password: Option<String>,
    users: Option<Vec<User>>,
    tls: Option<ServerTls>,
    #[serde(default)]
    masquerade: Masquerade,
    #[serde(default)]
    udp_idle_timeout: u64,
    pub cert: Option<PathBuf>,
    pub key: Option<PathBuf>,
    #[serde(default = "enabled")]
    pub udp: bool,
    version: Option<u8>,
    #[serde(default)]
    quic: Quic,
    #[serde(default)]
    enable_zero_rtt: bool,
    obfs: Option<obfs::Obfs>,
    /// Extra UDP ports on the listen address, for clients that hop.
    hop_ports: Option<String>,
}

#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
pub struct Proxy {
    pub server: String,
    pub port: u16,
    pub password: String,
    pub sni: Option<String>,
    /// Optional PEM trust bundle, replacing the built-in public roots.
    pub ca: Option<PathBuf>,
    #[serde(default = "enabled")]
    pub udp: bool,
    version: Option<u8>,
    #[serde(default)]
    quic: Quic,
    #[serde(default)]
    enable_zero_rtt: bool,
    /// Accept any certificate chain and name. Off unless set.
    #[serde(default)]
    skip_cert_verify: bool,
    /// SHA-256 of the server's leaf certificate, checked in addition.
    pin_sha256: Option<String>,
    obfs: Option<obfs::Obfs>,
    /// Ports to hop between, such as `20000-20100,443`.
    ports: Option<String>,
    /// Seconds between hops, 30 unless set.
    hop_interval: Option<u64>,
}

impl Inbound {
    fn hop_ports(&self) -> anyhow::Result<Option<hop::Ports>> {
        let Some(spec) = &self.hop_ports else {
            return Ok(None);
        };
        let ports = hop::Ports::parse(spec)?;
        anyhow::ensure!(
            ports.len() <= hop::MAX_LISTEN_PORTS,
            "HY2 hop-ports opens at most 256 sockets, redirect a wider range with a DNAT rule"
        );
        Ok(Some(ports))
    }
    fn passwords(&self) -> impl Iterator<Item = &str> {
        self.password
            .iter()
            .map(String::as_str)
            .chain(self.users.iter().flatten().map(|u| u.auth.as_str()))
    }
    fn validate(&self) -> anyhow::Result<()> {
        anyhow::ensure!(self.version.unwrap_or(2) == 2, "expected HY2 version 2");
        anyhow::ensure!(
            self.password.is_some() ^ self.users.is_some(),
            "expected HY2 password or users"
        );
        let mut seen = std::collections::HashSet::new();
        for password in self.passwords() {
            auth::credential(password)?;
            anyhow::ensure!(seen.insert(password), "duplicate HY2 credential");
        }
        anyhow::ensure!(!seen.is_empty(), "empty HY2 users");
        anyhow::ensure!(
            self.udp_idle_timeout == 0 || (2..=600).contains(&self.udp_idle_timeout),
            "invalid HY2 UDP timeout"
        );
        self.masquerade.site()?;
        self.hop_ports()?;
        if let Some(obfs) = &self.obfs {
            obfs.salamander()?;
        }
        self.quic.tuning(false, self.enable_zero_rtt)?;
        Ok(())
    }
    pub fn check(&self) -> anyhow::Result<()> {
        self.validate()?;
        tls::server(self)?;
        Ok(())
    }
}
fn enabled() -> bool {
    true
}
