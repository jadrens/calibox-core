//! Hysteria 2 transport for calibox-core.
#![deny(unsafe_code)]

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
pub use server::{prepare, prepare_with_interface, serve};

const TIMEOUT: Duration = Duration::from_secs(10);

#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
pub struct Inbound {
    pub users: Vec<User>,
    pub tls: ServerTls,
    #[serde(default)]
    security: options::InboundSecurity,
    #[serde(default)]
    udp_idle_timeout: u64,
    #[serde(default = "enabled", rename = "enable-udp")]
    pub udp: bool,
    #[serde(default)]
    quic: Quic,
    #[serde(default)]
    enable_zero_rtt: bool,
    /// Extra UDP ports on the listen address, for clients that hop.
    hop_ports: Option<String>,
    #[serde(skip)]
    pub(crate) salamander_simd: Option<bool>,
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
    #[serde(default = "enabled", rename = "enable-udp")]
    pub udp: bool,
    #[serde(default)]
    quic: Quic,
    #[serde(default)]
    enable_zero_rtt: bool,
    /// Accept any certificate chain and name. Off unless set.
    #[serde(default, rename = "disable-cert-verify")]
    skip_cert_verify: bool,
    /// SHA-256 of the server's leaf certificate, checked in addition.
    pin_sha256: Option<String>,
    #[serde(default)]
    security: options::OutboundSecurity,
    /// Ports to hop between, such as `20000-20100,443`.
    ports: Option<String>,
    /// Seconds between hops, 30 unless set.
    hop_interval: Option<u64>,
    /// Custom TLS ALPN protocol list; defaults to `["h3"]`.
    pub alpn: Option<Vec<String>>,
    /// Client certificate PEM file for mTLS.
    pub client_cert_file: Option<PathBuf>,
    /// Client private key PEM file for mTLS.
    pub client_key_file: Option<PathBuf>,
    /// Inline PEM client certificate lines for mTLS.
    pub client_cert: Option<Vec<String>>,
    /// Inline PEM client private key lines for mTLS.
    pub client_key: Option<Vec<String>>,
    /// Base64-encoded TLS ECHConfigList for Encrypted Client Hello.
    pub ech_config: Option<String>,
    #[serde(skip)]
    pub(crate) salamander_simd: Option<bool>,
}

impl Proxy {
    pub fn with_salamander_simd(mut self, use_simd: bool) -> Self {
        self.salamander_simd = Some(use_simd);
        self
    }
    pub(crate) fn obfs(&self) -> Option<&obfs::Obfs> {
        match &self.security {
            options::OutboundSecurity::Obfs { config } => Some(config),
            options::OutboundSecurity::None {
                config: options::EmptySecurityConfig {},
            } => None,
        }
    }

    pub(crate) fn chrome_enabled(&self) -> bool {
        self.quic.chrome(self.enable_zero_rtt) && self.ech_config.is_none()
    }

    pub(crate) fn chrome_suppressed(&self) -> bool {
        self.enable_zero_rtt || self.ech_config.is_some()
    }
}

impl Inbound {
    pub fn with_salamander_simd(mut self, use_simd: bool) -> Self {
        self.salamander_simd = Some(use_simd);
        self
    }
    pub(crate) fn obfs(&self) -> Option<&obfs::Obfs> {
        match &self.security {
            options::InboundSecurity::Obfs { config } => Some(config),
            options::InboundSecurity::None {
                config: options::EmptySecurityConfig {},
            }
            | options::InboundSecurity::Masque { .. } => None,
        }
    }

    pub(crate) fn masquerade(&self) -> Option<&Masquerade> {
        match &self.security {
            options::InboundSecurity::Masque { config } => Some(config),
            options::InboundSecurity::None {
                config: options::EmptySecurityConfig {},
            }
            | options::InboundSecurity::Obfs { .. } => None,
        }
    }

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
        self.users.iter().map(|u| u.auth.as_str())
    }
    fn validate(&self) -> anyhow::Result<()> {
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
        if let Some(masquerade) = self.masquerade() {
            masquerade.site()?;
        }
        self.hop_ports()?;
        if let Some(obfs) = self.obfs() {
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
