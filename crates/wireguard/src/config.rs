use anyhow::{Context, Result, bail, ensure};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use calibox_dns::TunnelResolver;
use ipnet::IpNet;
use serde::{Deserialize, Deserializer, de::Error as _};
use std::{collections::HashSet, net::IpAddr};
use x25519_dalek::{PublicKey, StaticSecret};

fn yes() -> bool {
    true
}

fn default_mtu() -> u16 {
    1420
}

/// 32 bytes in Base64, as written by `wg genkey`. Never printed.
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct Key(pub(crate) [u8; 32]);

impl std::fmt::Debug for Key {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Key(..)")
    }
}

impl<'de> Deserialize<'de> for Key {
    fn deserialize<D: Deserializer<'de>>(d: D) -> std::result::Result<Self, D::Error> {
        let text = String::deserialize(d)?;
        // The value is a secret, so it is not repeated in the error.
        STANDARD
            .decode(text.trim())
            .ok()
            .and_then(|bytes| bytes.try_into().ok())
            .map(Self)
            .ok_or_else(|| D::Error::custom("a WireGuard key must be 32 bytes in Base64"))
    }
}

impl Key {
    pub(crate) fn secret(&self) -> StaticSecret {
        self.0.into()
    }

    pub(crate) fn public(&self) -> PublicKey {
        self.0.into()
    }
}

fn check_mtu(mtu: u16) -> Result<()> {
    ensure!(
        (1280..=9000).contains(&mtu),
        "mtu must be between 1280 and 9000"
    );
    Ok(())
}

fn check_peer_key(private: &Key, peer: &Key) -> Result<()> {
    ensure!(
        PublicKey::from(&private.secret()) != peer.public(),
        "public-key belongs to private-key; use the key of the other side"
    );
    Ok(())
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
pub struct Peer {
    pub(crate) public_key: Key,
    #[serde(default)]
    pub(crate) preshared_key: Option<Key>,
    /// Source addresses the peer may use, and the destinations that lead to it.
    pub(crate) allowed_ips: Vec<IpNet>,
    #[serde(default)]
    pub(crate) persistent_keepalive: u16,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
pub struct InboundConfig {
    pub(crate) private_key: Key,
    pub(crate) peers: Vec<Peer>,
    #[serde(default = "default_mtu")]
    pub(crate) mtu: u16,
    #[serde(default)]
    pub(crate) forward_icmp: calibox_tun::ForwardIcmp,
    #[serde(default, rename = "enable-endpoint-independent-nat")]
    pub endpoint_independent_nat: bool,
}

impl InboundConfig {
    pub fn check(&self) -> Result<()> {
        check_mtu(self.mtu)?;
        ensure!(!self.peers.is_empty(), "peers must not be empty");
        let mut keys = HashSet::new();
        let mut nets = HashSet::new();
        for (i, peer) in self.peers.iter().enumerate() {
            let check = || -> Result<()> {
                check_peer_key(&self.private_key, &peer.public_key)?;
                ensure!(
                    !peer.allowed_ips.is_empty(),
                    "allowed-ips must not be empty"
                );
                Ok(())
            };
            check().with_context(|| format!("peers[{i}]"))?;
            ensure!(
                keys.insert(&peer.public_key),
                "peers[{i}]: duplicate public-key"
            );
            for net in &peer.allowed_ips {
                ensure!(
                    nets.insert(net.trunc()),
                    "peers[{i}]: {net} is used by two peers"
                );
            }
        }
        Ok(())
    }
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
pub struct OutboundConfig {
    pub(crate) server: String,
    pub(crate) port: u16,
    pub(crate) private_key: Key,
    pub(crate) public_key: Key,
    #[serde(default)]
    pub(crate) preshared_key: Option<Key>,
    #[serde(deserialize_with = "addresses")]
    pub(crate) addresses: Vec<IpAddr>,
    /// Asked through the tunnel. Without them, domains are resolved by the core.
    #[serde(default)]
    pub(crate) dns: Vec<String>,
    #[serde(default = "default_mtu")]
    pub(crate) mtu: u16,
    #[serde(default)]
    pub(crate) persistent_keepalive: u16,
    /// The three bytes after the message type, which some providers use to identify clients.
    #[serde(default)]
    pub(crate) reserved: [u8; 3],
    #[serde(default = "yes", rename = "enable-udp")]
    pub(crate) udp: bool,
}

/// `10.0.0.2` or `10.0.0.2/32`, as in the `Address` line of a WireGuard file.
fn addresses<'de, D: Deserializer<'de>>(d: D) -> std::result::Result<Vec<IpAddr>, D::Error> {
    Vec::<String>::deserialize(d)?
        .iter()
        .map(|text| {
            text.parse::<IpNet>()
                .map(|net| net.addr())
                .or_else(|_| text.parse::<IpAddr>())
                .map_err(|_| D::Error::custom(format!("invalid address {text}")))
        })
        .collect()
}

impl OutboundConfig {
    pub fn check(&self) -> Result<()> {
        ensure!(
            !self.server.trim().is_empty() && self.port != 0,
            "server and port are required"
        );
        check_mtu(self.mtu)?;
        check_peer_key(&self.private_key, &self.public_key)?;
        let v4 = self.addresses.iter().filter(|ip| ip.is_ipv4()).count();
        let v6 = self.addresses.len() - v4;
        ensure!(v4 + v6 > 0, "addresses must not be empty");
        ensure!(
            v4 <= 1 && v6 <= 1,
            "addresses takes one IPv4 and one IPv6 address"
        );
        let servers = TunnelResolver::new(&self.dns)?;
        for ip in self.addresses.iter().copied().chain(servers.server_ips()) {
            if ip.is_unspecified() || ip.is_multicast() || ip.is_loopback() {
                bail!("{ip} cannot be used inside the tunnel");
            }
            ensure!(
                self.source(ip).is_some(),
                "dns {ip} needs an address of the same family"
            );
        }
        Ok(())
    }

    /// The tunnel address for connections to `target`.
    pub(crate) fn source(&self, target: IpAddr) -> Option<IpAddr> {
        self.addresses
            .iter()
            .copied()
            .find(|ip| ip.is_ipv4() == target.is_ipv4())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{Value, json};

    fn key(byte: u8) -> String {
        STANDARD.encode([byte; 32])
    }

    fn public(byte: u8) -> String {
        STANDARD.encode(PublicKey::from(&StaticSecret::from([byte; 32])).as_bytes())
    }

    fn edit(mut base: Value, field: &str, value: Value) -> Value {
        base[field] = value;
        base
    }

    fn outbound(value: Value) -> Result<OutboundConfig> {
        let config: OutboundConfig = serde_json::from_value(value)?;
        config.check()?;
        Ok(config)
    }

    fn inbound(value: Value) -> Result<InboundConfig> {
        let config: InboundConfig = serde_json::from_value(value)?;
        config.check()?;
        Ok(config)
    }

    #[test]
    fn checks_outbounds() {
        let base = json!({
            "server": "example.com", "port": 51820, "private-key": key(1), "public-key": public(2),
            "addresses": ["10.0.0.2/24", "fd00::2"],
        });
        let config = outbound(base.clone()).unwrap();
        assert_eq!(
            (config.mtu, config.udp, config.reserved),
            (1420, true, [0; 3])
        );
        assert_eq!(config.addresses[0].to_string(), "10.0.0.2");
        for (field, value) in [
            ("port", json!(0)),
            ("private-key", json!("AAAA")),
            ("public-key", json!(public(1))),
            ("addresses", json!([])),
            ("addresses", json!(["10.0.0.2", "10.0.0.3"])),
            ("addresses", json!(["example.com"])),
            ("mtu", json!(1000)),
            ("reserved", json!([1, 2])),
            ("dns", json!(["0.0.0.0"])),
            ("dns", json!(["https://127.0.0.1/dns-query"])),
            ("dns", json!(["example.com"])),
            ("dns", json!(["ftp://10.0.0.1"])),
            ("dns", json!(["system"])),
            ("unknown", json!(1)),
        ] {
            assert!(
                outbound(edit(base.clone(), field, value.clone())).is_err(),
                "{field}: {value}"
            );
        }
        let servers = json!([
            "10.0.0.1",
            "10.0.0.1:5353",
            "udp://10.0.0.1",
            "tcp://10.0.0.1",
            "tls://1.1.1.1",
            "https://dns.example.com/dns-query",
            "quic://dns.example.com",
            "tls://[fd00::1]",
        ]);
        outbound(edit(base.clone(), "dns", servers)).unwrap();
        let v4_only = edit(base, "addresses", json!(["10.0.0.2"]));
        assert!(outbound(edit(v4_only, "dns", json!(["fd00::1"]))).is_err());
    }

    #[test]
    fn checks_inbounds() {
        let peer = |byte, net: &str| json!({ "public-key": public(byte), "allowed-ips": [net] });
        let base = json!({ "private-key": key(1), "peers": [peer(2, "10.0.0.2/32"), peer(3, "10.0.0.0/24")] });
        inbound(base.clone()).unwrap();
        for peers in [
            json!([]),
            json!([peer(1, "10.0.0.2/32")]),
            json!([peer(2, "10.0.0.2/32"), peer(2, "10.0.0.3/32")]),
            json!([peer(2, "10.0.0.1/24"), peer(3, "10.0.0.2/24")]),
            json!([{ "public-key": public(2), "allowed-ips": [] }]),
            json!([{ "public-key": public(2) }]),
        ] {
            assert!(
                inbound(edit(base.clone(), "peers", peers.clone())).is_err(),
                "{peers}"
            );
        }
    }

    #[test]
    fn keys_stay_out_of_errors_and_debug_output() {
        let error = serde_json::from_value::<Key>(json!("c2VjcmV0")).unwrap_err();
        assert!(!error.to_string().contains("c2VjcmV0"));
        assert_eq!(format!("{:?}", Key([7; 32])), "Key(..)");
    }
}
