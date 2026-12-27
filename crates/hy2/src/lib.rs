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
#[cfg(windows)]
mod runtime;
use calibox_transport::tls::ServerTls;
use options::{ClientTls, Masquerade, Quic, User};
mod client;
mod server;
mod tls;
mod tunnel;
mod udp;
mod wire;

use std::time::Duration;

pub use client::Outbound;
#[cfg(not(windows))]
use quinn::TokioRuntime as QuicRuntime;
#[cfg(windows)]
use runtime::QuicRuntime;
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
    #[serde(default = "enabled", rename = "allow-udp")]
    pub udp: bool,
    #[serde(default)]
    quic: Quic,
    #[serde(default)]
    ext: options::Ext,
    #[serde(skip)]
    pub(crate) salamander_simd: Option<bool>,
}

#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
pub struct Proxy {
    pub server: String,
    pub port: u16,
    pub password: String,
    #[serde(default)]
    pub tls: ClientTls,
    #[serde(default = "enabled", rename = "allow-udp")]
    pub udp: bool,
    #[serde(default)]
    quic: Quic,
    #[serde(default)]
    ext: options::Ext,
    #[serde(default)]
    security: options::OutboundSecurity,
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
        self.quic.chrome(self.ext.send_earlydata) && self.tls.ech_config.is_none()
    }

    pub(crate) fn chrome_suppressed(&self) -> bool {
        self.ext.send_earlydata || self.tls.ech_config.is_some()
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
        let Some(spec) = &self.ext.hop_ports else {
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
        anyhow::ensure!(
            self.ext.hop_interval.is_none(),
            "ext.hop-interval is only for HY2 clients"
        );
        if let Some(obfs) = self.obfs() {
            obfs.salamander()?;
        }
        self.quic.tuning(false, self.ext.send_earlydata)?;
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

#[doc(hidden)]
pub mod fuzz {
    use super::*;
    use std::{
        future::Future,
        task::{Context, Poll, Waker},
    };

    fn poll_once<F: Future>(fut: F) -> Option<F::Output> {
        let mut fut = std::pin::pin!(fut);
        let mut cx = Context::from_waker(Waker::noop());
        match fut.as_mut().poll(&mut cx) {
            Poll::Ready(out) => Some(out),
            Poll::Pending => None,
        }
    }

    pub fn fuzz_wire(data: &[u8]) {
        let _ = wire::response(data);
        let mut slice = data;
        let _ = poll_once(wire::field(&mut slice));
        let mut req_slice = data;
        let _ = poll_once(wire::read_request(&mut req_slice));

        let mut rx = udp::Receiver::default();
        let _ = poll_once(rx.decode(data));
        if data.len() > 4 {
            let mid = data.len() / 2;
            let _ = poll_once(rx.decode(&data[..mid]));
            let _ = poll_once(rx.decode(&data[mid..]));
        }

        // Differential check: SIMD vs scalar Salamander obfuscation/deobfuscation.
        let (pw, rest) = if data.len() >= 12 {
            data.split_at(8)
        } else {
            (b"fuzzpass".as_slice(), data)
        };
        let salt = [0xA5u8; obfs::SALT_LEN];
        let simd = obfs::Salamander::new(pw, None, true);
        let scalar = obfs::Salamander::new(pw, None, false);
        let (mut out_simd, mut out_scalar) = (Vec::new(), Vec::new());
        simd.seal(salt, rest, &mut out_simd);
        scalar.seal(salt, rest, &mut out_scalar);
        assert_eq!(out_simd, out_scalar);

        let mut open_a = data.to_vec();
        let mut open_b = data.to_vec();
        let n_a = simd.open(&mut open_a, 0, data.len(), 0);
        let n_b = scalar.open(&mut open_b, 0, data.len(), 0);
        assert_eq!(n_a, n_b);
        if let Some(n) = n_a {
            assert_eq!(&open_a[..n], &open_b[..n]);
        }

        if let Ok(s) = std::str::from_utf8(data) {
            let _ = wire::split_target(s);
            let _ = hop::Ports::parse(s);
        }
    }
}
