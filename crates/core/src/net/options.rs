//! Connection settings that several protocols share.
use super::{HappyEyeballs, TcpCongestion, TcpCongestionConfig, tcp_cc};
use anyhow::{Result, ensure};
use serde::{Deserialize, Deserializer, de::Error as _};
use std::{
    hash::{BuildHasher, RandomState},
    time::Duration,
};
use tokio::net::TcpStream;

/// Which addresses to try first.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum IpVersion {
    Ipv4,
    Ipv6,
}

/// The `happy-eyeballs` section.
#[derive(Clone, Debug, Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "kebab-case")]
pub struct HappyEyeballsOptions {
    pub enable: bool,
    pub try_delay_ms: u64,
    pub ipver_prefer: Option<IpVersion>,
    pub interleave: usize,
    pub max_concurrent_try: usize,
}

impl Default for HappyEyeballsOptions {
    fn default() -> Self {
        Self {
            enable: true,
            try_delay_ms: 250,
            ipver_prefer: None,
            interleave: 1,
            max_concurrent_try: 4,
        }
    }
}

impl HappyEyeballsOptions {
    pub fn validate(&self) -> Result<()> {
        if self.enable {
            ensure!(
                (10..=5000).contains(&self.try_delay_ms),
                "happy-eyeballs.try-delay-ms must be between 10 and 5000"
            );
            ensure!(
                (1..=8).contains(&self.interleave),
                "happy-eyeballs.interleave must be between 1 and 8"
            );
            ensure!(
                (1..=16).contains(&self.max_concurrent_try),
                "happy-eyeballs.max-concurrent-try must be between 1 and 16"
            );
        }
        Ok(())
    }

    /// `None` if switched off.
    pub fn resolve(&self) -> Option<HappyEyeballs> {
        self.enable.then(|| HappyEyeballs {
            try_delay: Duration::from_millis(self.try_delay_ms),
            prioritize_ipv6: self.ipver_prefer.map(|v| v == IpVersion::Ipv6),
            interleave: self.interleave,
            max_concurrent_try: self.max_concurrent_try,
        })
    }
}

/// Congestion control for the TCP connections of one node.
#[derive(Clone, Debug)]
pub struct Congestion {
    pub algorithm: TcpCongestion,
    /// Separates the path history of this node from that of other nodes.
    scope: u64,
}

impl Congestion {
    pub fn new(algorithm: TcpCongestion) -> Self {
        Self {
            algorithm,
            scope: RandomState::new().hash_one(0),
        }
    }

    /// Keeps the path history of the node `name` across reloads and restarts. `kind` is `inbound`
    /// or `outbound`.
    pub fn with_name(mut self, kind: &str, name: &str) -> Self {
        self.scope = tcp_cc::congestion_scope(kind, name);
        self
    }

    /// For a socket that is about to connect to `remote`. Only Windows needs it.
    #[cfg_attr(not(windows), allow(unused_variables))]
    pub fn prepare(&self, socket: &tokio::net::TcpSocket, remote: std::net::SocketAddr) {
        #[cfg(windows)]
        tcp_cc::windows::prepare(socket, remote, &self.algorithm, self.scope);
    }

    /// For a socket that is connected.
    pub fn apply(&self, socket: &TcpStream) -> Option<&'static str> {
        tcp_cc::apply_tcp_congestion(socket, &self.algorithm, self.scope)
    }
}

/// Validates while decoding, so a decoded node never holds a bad value. `None` keeps the system
/// default.
pub fn deserialize_congestion<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<Congestion>, D::Error> {
    let config = TcpCongestionConfig::deserialize(deserializer)?;
    let algorithm = config.resolve().map_err(D::Error::custom)?;
    Ok(algorithm.map(Congestion::new))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::net::interleave_addresses;

    #[test]
    fn each_node_keeps_its_own_path_history() {
        let congestion =
            Congestion::new(TcpCongestionConfig::default().resolve().unwrap().unwrap());
        let scope = |name| congestion.clone().with_name("outbound", name).scope;
        assert_eq!(scope("a"), scope("a"));
        assert_ne!(scope("a"), scope("b"));
        let inbound = congestion.clone().with_name("inbound", "a").scope;
        assert_ne!(scope("a"), inbound);
    }

    #[test]
    fn preferred_family_comes_first() {
        let v6: std::net::SocketAddr = "[2606:4700:4700::1111]:443".parse().unwrap();
        let v4: std::net::SocketAddr = "1.1.1.1:443".parse().unwrap();
        assert_eq!(interleave_addresses(&[v6, v4], Some(false), 1), [v4, v6]);
        assert_eq!(interleave_addresses(&[v4, v6], Some(true), 1), [v6, v4]);
    }
}
