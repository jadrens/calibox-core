use anyhow::{Result, ensure};
use calibox_dirtls::carrier::{ClientTransport, ServerTransport};
use calibox_dns::TunnelResolver;
use calibox_transport::units::deserialize_byte_size;
use ipnet::IpNet;
use serde::Deserialize;
use std::collections::HashSet;
use uuid::Uuid;

fn yes() -> bool {
    true
}

fn default_unsent_buffer() -> u64 {
    48 << 10
}

fn check_unsent_buffer(bytes: u64) -> Result<()> {
    ensure!(
        (4 << 10..=4 << 20).contains(&bytes),
        "unsent-buffer must be between 4KiB and 4MiB"
    );
    Ok(())
}

fn default_pool() -> Vec<IpNet> {
    vec![IpNet::V4("10.213.0.0/16".parse().expect("a valid network"))]
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
pub(crate) struct User {
    pub(crate) uuid: Uuid,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
pub struct InboundConfig {
    pub(crate) users: Vec<User>,
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    pub(crate) transport: ServerTransport,
    /// The networks that tunnels get their addresses from. The internet never sees them.
    #[serde(default = "default_pool")]
    pub(crate) pool: Vec<IpNet>,
    /// Whether clients may reach the networks behind the server.
    #[serde(default)]
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    pub(crate) allow_private: bool,
    /// How many bytes the system may hold back. The rest waits in our queue, where flows take turns
    /// and old packets are dropped.
    #[serde(
        default = "default_unsent_buffer",
        deserialize_with = "deserialize_byte_size"
    )]
    pub(crate) unsent_buffer: u64,
}

impl InboundConfig {
    pub fn check(&self) -> Result<()> {
        ensure!(!self.users.is_empty(), "users must not be empty");
        check_unsent_buffer(self.unsent_buffer)?;
        let mut seen = HashSet::new();
        for user in &self.users {
            ensure!(seen.insert(user.uuid), "two users have the same uuid");
        }
        let v4 = self.pool.iter().filter(|net| net.addr().is_ipv4()).count();
        ensure!(
            v4 == 1 && self.pool.len() <= 2,
            "pool takes one IPv4 network and at most one IPv6 network"
        );
        for net in &self.pool {
            let bits = net.max_prefix_len() - net.prefix_len();
            ensure!(bits >= 2, "pool: {net} is too small");
            ensure!(*net == net.trunc(), "pool: {net} is not a network");
            ensure!(net.prefix_len() >= 8, "pool: {net} is too large");
            let ip = net.network();
            ensure!(
                !ip.is_unspecified() && !ip.is_loopback() && !ip.is_multicast(),
                "pool: {net} cannot be used for tunnels"
            );
        }
        Ok(())
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
pub struct OutboundConfig {
    pub(crate) server: String,
    pub(crate) port: u16,
    pub(crate) uuid: Uuid,
    pub(crate) transport: ClientTransport,
    /// Asked through the tunnel. Without them, domains are resolved by the core.
    #[serde(default)]
    pub(crate) dns: Vec<String>,
    #[serde(default = "yes", rename = "allow-udp")]
    pub(crate) udp: bool,
    /// How many bytes the system may hold back. The rest waits in our queue, where flows take turns
    /// and old packets are dropped.
    #[serde(
        default = "default_unsent_buffer",
        deserialize_with = "deserialize_byte_size"
    )]
    pub(crate) unsent_buffer: u64,
}

impl OutboundConfig {
    pub fn check(&self) -> Result<()> {
        ensure!(
            !self.server.trim().is_empty() && self.port != 0,
            "server and port are required"
        );
        check_unsent_buffer(self.unsent_buffer)?;
        for ip in TunnelResolver::new(&self.dns)?.server_ips() {
            ensure!(
                !ip.is_unspecified() && !ip.is_multicast() && !ip.is_loopback(),
                "dns {ip} cannot be used inside the tunnel"
            );
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{Value, json};

    const UUID: &str = "00000000-0000-4000-8000-000000000001";

    fn inbound(field: &str, value: Value) -> Result<()> {
        let mut config = json!({ "users": [{ "uuid": UUID }], "transport": { "type": "tcp" } });
        config[field] = value;
        serde_json::from_value::<InboundConfig>(config)?.check()
    }

    fn outbound(field: &str, value: Value) -> Result<()> {
        let mut config = json!({
            "server": "example.com", "port": 443, "uuid": UUID, "transport": { "type": "tcp" },
        });
        config[field] = value;
        serde_json::from_value::<OutboundConfig>(config)?.check()
    }

    #[test]
    fn checks_inbounds() {
        inbound("allow-private", json!(true)).unwrap();
        inbound("unsent-buffer", json!("4KiB")).unwrap();
        inbound("pool", json!(["10.0.0.0/30"])).unwrap();
        inbound("pool", json!(["10.0.0.0/8", "fd00::/64"])).unwrap();
        inbound("pool", json!(["10.0.0.0/8", "fd00::/8"])).unwrap();
        for (field, value) in [
            ("users", json!([])),
            ("unsent-buffer", json!(48)),
            ("users", json!([{ "uuid": UUID }, { "uuid": UUID }])),
            ("users", json!([{ "uuid": "x" }])),
            ("pool", json!([])),
            ("pool", json!(["10.0.0.0/31"])),
            ("pool", json!(["10.0.0.1/24"])),
            ("pool", json!(["0.0.0.0/0"])),
            ("pool", json!(["0.0.0.0/8"])),
            ("pool", json!(["128.0.0.0/1"])),
            ("pool", json!(["127.0.0.0/8"])),
            ("pool", json!(["224.0.0.0/8"])),
            ("pool", json!(["10.0.0.0/24", "::/0"])),
            ("pool", json!(["fd00::/64"])),
            ("pool", json!(["10.0.0.0/24", "10.1.0.0/24"])),
            ("invalid-user", json!("fallback")),
        ] {
            assert!(inbound(field, value.clone()).is_err(), "{field}: {value}");
        }
    }

    #[test]
    fn checks_outbounds() {
        outbound("dns", json!(["1.1.1.1", "https://1.1.1.1/dns-query"])).unwrap();
        outbound("unsent-buffer", json!("4MiB")).unwrap();
        for (field, value) in [
            ("server", json!("")),
            ("unsent-buffer", json!("5MiB")),
            ("port", json!(0)),
            ("uuid", json!("x")),
            ("dns", json!(["127.0.0.1"])),
            ("transport", Value::Null),
            ("addresses", json!(["10.0.0.2"])),
        ] {
            assert!(outbound(field, value.clone()).is_err(), "{field}: {value}");
        }
    }
}
