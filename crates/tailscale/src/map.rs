//! What the control server says about the tailnet. The field names are those of Tailscale's
//! `tailcfg` package.
use crate::key::{self, Public};
use ipnet::IpNet;
use serde::{Deserialize, Deserializer};
use std::{
    collections::{BTreeMap, HashMap},
    net::{IpAddr, SocketAddr},
};

/// Go writes empty lists and maps as `null`.
fn null<'de, D: Deserializer<'de>, T: Default + Deserialize<'de>>(d: D) -> Result<T, D::Error> {
    Ok(Option::deserialize(d)?.unwrap_or_default())
}

pub(crate) type NodeId = i64;
pub(crate) type RegionId = u16;

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(default, rename_all = "PascalCase")]
pub(crate) struct Node {
    #[serde(rename = "ID")]
    pub(crate) id: NodeId,
    #[serde(rename = "StableID")]
    pub(crate) stable_id: String,
    pub(crate) name: String,
    key: String,
    disco_key: String,
    #[serde(deserialize_with = "null")]
    pub(crate) addresses: Vec<IpNet>,
    #[serde(rename = "AllowedIPs")]
    allowed_ips: Option<Vec<IpNet>>,
    #[serde(deserialize_with = "null")]
    pub(crate) endpoints: Vec<SocketAddr>,
    /// The region of the relay, as the port of a made-up address. From older servers.
    #[serde(rename = "DERP")]
    derp: String,
    #[serde(rename = "HomeDERP")]
    home_derp: RegionId,
    pub(crate) online: Option<bool>,
    pub(crate) machine_authorized: bool,
    pub(crate) expired: bool,
    is_wire_guard_only: bool,
    #[serde(rename = "UnsignedPeerAPIOnly")]
    unsigned: bool,
}

impl Node {
    pub(crate) fn key(&self) -> Option<Public> {
        key::parse(key::NODE, &self.key).ok()
    }

    pub(crate) fn disco_key(&self) -> Option<Public> {
        let key = key::parse(key::DISCO, &self.disco_key).ok()?;
        (key != [0; 32]).then_some(key)
    }

    pub(crate) fn allowed_ips(&self) -> &[IpNet] {
        self.allowed_ips.as_deref().unwrap_or(&self.addresses)
    }

    /// The relay on which the node listens.
    pub(crate) fn home(&self) -> Option<RegionId> {
        let old = || self.derp.strip_prefix("127.3.3.40:")?.parse().ok();
        Some(self.home_derp).filter(|id| *id != 0).or_else(old)
    }

    pub(crate) fn ips(&self) -> impl Iterator<Item = IpAddr> {
        self.addresses.iter().map(IpNet::addr)
    }

    /// Without the dot at the end.
    pub(crate) fn dns_name(&self) -> String {
        self.name.trim_end_matches('.').to_ascii_lowercase()
    }

    pub(crate) fn offers_exit(&self) -> bool {
        self.allowed_ips().iter().any(|net| net.prefix_len() == 0)
    }

    /// Plain WireGuard servers would need another source address for every server.
    pub(crate) fn is_usable(&self) -> bool {
        !self.expired && !self.unsigned && !self.is_wire_guard_only
    }
}

#[derive(Debug, Default, Deserialize)]
#[serde(default, rename_all = "PascalCase")]
struct NodeChange {
    #[serde(rename = "NodeID")]
    id: NodeId,
    #[serde(rename = "DERPRegion")]
    derp_region: RegionId,
    endpoints: Option<Vec<SocketAddr>>,
    key: Option<String>,
    disco_key: Option<String>,
    online: Option<bool>,
}

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(default, rename_all = "PascalCase")]
pub(crate) struct Region {
    avoid: bool,
    no_measure_no_home: bool,
    #[serde(deserialize_with = "null")]
    pub(crate) nodes: Vec<Relay>,
}

impl Region {
    pub(crate) fn can_be_home(&self) -> bool {
        !self.avoid && !self.no_measure_no_home && self.relays().next().is_some()
    }

    pub(crate) fn relays(&self) -> impl Iterator<Item = &Relay> {
        self.nodes.iter().filter(|node| !node.stun_only)
    }
}

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(default, rename_all = "PascalCase")]
pub(crate) struct Relay {
    pub(crate) host_name: String,
    pub(crate) cert_name: String,
    #[serde(rename = "IPv4")]
    pub(crate) ipv4: String,
    #[serde(rename = "IPv6")]
    pub(crate) ipv6: String,
    #[serde(rename = "STUNPort")]
    stun_port: i32,
    #[serde(rename = "STUNOnly")]
    stun_only: bool,
    #[serde(rename = "DERPPort")]
    derp_port: u16,
}

impl Relay {
    pub(crate) fn port(&self) -> u16 {
        if self.derp_port == 0 {
            443
        } else {
            self.derp_port
        }
    }

    pub(crate) fn stun_port(&self) -> Option<u16> {
        match self.stun_port {
            0 => Some(3478),
            port => port.try_into().ok(),
        }
    }
}

#[derive(Debug, Default, Deserialize)]
#[serde(default, rename_all = "PascalCase")]
struct DerpMap {
    regions: Option<BTreeMap<RegionId, Option<Region>>>,
}

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(default, rename_all = "PascalCase")]
pub(crate) struct Resolver {
    pub(crate) addr: String,
}

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(default, rename_all = "PascalCase")]
pub(crate) struct Record {
    pub(crate) name: String,
    /// Empty for an address.
    pub(crate) r#type: String,
    pub(crate) value: String,
}

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(default, rename_all = "PascalCase")]
pub(crate) struct Dns {
    #[serde(deserialize_with = "null")]
    pub(crate) resolvers: Vec<Resolver>,
    /// Servers for the domains under a suffix.
    #[serde(deserialize_with = "null")]
    pub(crate) routes: HashMap<String, Option<Vec<Resolver>>>,
    /// Suffixes to try after a short name.
    #[serde(deserialize_with = "null")]
    pub(crate) domains: Vec<String>,
    #[serde(deserialize_with = "null")]
    pub(crate) extra_records: Vec<Record>,
}

/// One message of the stream. Most only have the changes since the last one.
#[derive(Debug, Default, Deserialize)]
#[serde(default, rename_all = "PascalCase")]
pub(crate) struct Response {
    pub(crate) keep_alive: bool,
    node: Option<Node>,
    #[serde(rename = "DERPMap")]
    derp_map: Option<DerpMap>,
    peers: Option<Vec<Node>>,
    #[serde(deserialize_with = "null")]
    peers_changed: Vec<Node>,
    #[serde(deserialize_with = "null")]
    peers_removed: Vec<NodeId>,
    #[serde(deserialize_with = "null")]
    peers_changed_patch: Vec<NodeChange>,
    #[serde(deserialize_with = "null")]
    online_change: HashMap<NodeId, bool>,
    #[serde(rename = "DNSConfig")]
    dns: Option<Dns>,
    #[serde(rename = "TKAInfo")]
    lock: Option<Lock>,
}

/// Tailnet Lock.
#[derive(Debug, Default, Deserialize)]
#[serde(default, rename_all = "PascalCase")]
struct Lock {
    disabled: bool,
}

#[derive(Clone, Debug, Default)]
pub(crate) struct Map {
    pub(crate) own: Node,
    pub(crate) peers: BTreeMap<NodeId, Node>,
    pub(crate) regions: BTreeMap<RegionId, Region>,
    pub(crate) dns: Dns,
    pub(crate) locked: bool,
}

impl Map {
    pub(crate) fn update(&mut self, response: Response) {
        if let Some(node) = response.node {
            self.own = node;
        }
        if let Some(regions) = response.derp_map.and_then(|map| map.regions) {
            let regions = regions.into_iter();
            self.regions = regions
                .filter_map(|(id, region)| Some((id, region?)))
                .collect();
        }
        if let Some(dns) = response.dns {
            self.dns = dns;
        }
        if let Some(lock) = response.lock {
            self.locked = !lock.disabled;
        }
        // An empty list means no change too.
        if let Some(peers) = response.peers.filter(|peers| !peers.is_empty()) {
            self.peers = peers.into_iter().map(|node| (node.id, node)).collect();
        }
        for node in response.peers_changed {
            self.peers.insert(node.id, node);
        }
        for id in response.peers_removed {
            self.peers.remove(&id);
        }
        for change in response.peers_changed_patch {
            let Some(node) = self.peers.get_mut(&change.id) else {
                continue;
            };
            if change.derp_region != 0 {
                node.home_derp = change.derp_region;
            }
            if let Some(endpoints) = change.endpoints {
                node.endpoints = endpoints;
            }
            if let Some(key) = change.key {
                node.key = key;
            }
            if let Some(key) = change.disco_key {
                node.disco_key = key;
            }
            if change.online.is_some() {
                node.online = change.online;
            }
        }
        for (id, online) in response.online_change {
            if let Some(node) = self.peers.get_mut(&id) {
                node.online = Some(online);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn applies_changes() {
        let mut map = Map::default();
        let mut update = |json: &str| {
            map.update(serde_json::from_str(json).unwrap());
            map.clone()
        };
        let key = |c: &str| format!("nodekey:{}", c.repeat(64));
        update(&format!(
            r#"{{"Node":{{"ID":1,"Addresses":["100.64.0.1/32"],"Endpoints":null}},
                "Peers":[{{"ID":2,"Name":"B.example.ts.net.","Key":"{}","Addresses":["100.64.0.2/32"],
                          "AllowedIPs":["100.64.0.2/32","0.0.0.0/0"],"DERP":"127.3.3.40:7","New":[1]}},
                         {{"ID":3,"Addresses":["100.64.0.3/32"],"HomeDERP":4}}],
                "DERPMap":{{"Regions":{{"7":{{"Nodes":[{{"HostName":"x","STUNPort":-1}}]}},"8":null}}}},
                "DNSConfig":{{"Routes":{{"corp":null}},"Resolvers":null}}}}"#,
            key("a")
        ));
        let map = update("{\"KeepAlive\":true,\"Peers\":[]}");
        let node = &map.peers[&2];
        assert_eq!((node.home(), node.offers_exit()), (Some(7), true));
        assert_eq!(
            (node.dns_name().as_str(), node.key()),
            ("b.example.ts.net", Some([0xaa; 32]))
        );
        assert_eq!(map.peers[&3].allowed_ips(), map.peers[&3].addresses);
        assert_eq!(map.regions.len(), 1);
        assert_eq!(map.regions[&7].nodes[0].stun_port(), None);

        let map = update(&format!(
            r#"{{"PeersRemoved":[3],"PeersChangedPatch":[{{"NodeID":2,"DERPRegion":9,"Key":"{}",
                "Endpoints":["1.2.3.4:5"]}},{{"NodeID":99}}],"OnlineChange":{{"2":true}}}}"#,
            key("b")
        ));
        let node = &map.peers[&2];
        assert_eq!(map.peers.len(), 1);
        assert_eq!(
            (node.home(), node.key(), node.online),
            (Some(9), Some([0xbb; 32]), Some(true))
        );
        assert_eq!(node.endpoints.len(), 1);
    }
}
