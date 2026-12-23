//! What connections need to know about the tailnet.
use crate::{
    config::Config,
    map::{Dns, Map, Node, NodeId, Resolver},
};
use calibox_wireguard::Stack;
use ipnet::IpNet;
use std::{collections::HashMap, net::IpAddr, sync::Arc};

/// Which node a packet goes to.
#[derive(Default)]
pub(crate) struct Routes {
    hosts: HashMap<IpAddr, NodeId>,
    /// The most specific first.
    nets: Vec<(IpNet, NodeId)>,
}

impl Routes {
    pub(crate) fn new(map: &Map, accept_routes: bool, exit: Option<NodeId>) -> Self {
        let mut routes = Self::default();
        for node in map.peers.values().filter(|node| node.is_usable()) {
            for net in node.allowed_ips() {
                let wanted = match net.prefix_len() {
                    0 => exit == Some(node.id),
                    _ => accept_routes || node.addresses.iter().any(|own| own.contains(net)),
                };
                if !wanted {
                    continue;
                }
                if net.prefix_len() == net.max_prefix_len() {
                    routes.hosts.insert(net.addr(), node.id);
                } else {
                    routes.nets.push((net.trunc(), node.id));
                }
            }
        }
        routes
            .nets
            .sort_by_key(|(net, _)| std::cmp::Reverse(net.prefix_len()));
        routes
    }

    pub(crate) fn find(&self, ip: IpAddr) -> Option<NodeId> {
        let net = || self.nets.iter().find(|(net, _)| net.contains(&ip));
        self.hosts.get(&ip).copied().or_else(|| Some(net()?.1))
    }
}

/// Finds the exit node that the configuration asks for.
pub(crate) fn exit_node(
    config: &Config,
    map: &Map,
    current: Option<NodeId>,
    distance: impl Fn(&Node) -> Option<std::time::Duration>,
) -> Option<NodeId> {
    let wanted = config.exit_node.as_deref()?;
    let offers = || {
        map.peers
            .values()
            .filter(|node| node.is_usable() && node.offers_exit())
    };
    if wanted == "auto:any" {
        let online = || offers().filter(|node| node.online != Some(false));
        if let Some(node) = online().find(|node| Some(node.id) == current) {
            return Some(node.id);
        }
        let far = std::time::Duration::MAX;
        return online()
            .min_by_key(|node| distance(node).unwrap_or(far))
            .map(|node| node.id);
    }
    let name = wanted.trim_end_matches('.').to_ascii_lowercase();
    let ip = wanted.parse::<IpAddr>().ok();
    let node = offers().find(|node| {
        let full = node.dns_name();
        ip.is_some_and(|ip| node.ips().any(|own| own == ip))
            || full == name
            || full.split('.').next() == Some(&name)
            || node.stable_id == wanted
    });
    node.map(|node| node.id)
}

/// How to look up a name.
#[derive(Debug, PartialEq)]
pub(crate) enum Lookup {
    /// A node of the tailnet.
    Known(Vec<IpAddr>),
    /// The name must be in the tailnet, but is not.
    Missing,
    /// The tailnet has these servers for the domain.
    Servers(Vec<String>),
    /// The name has nothing to do with the tailnet, but these servers may know it.
    Public(Vec<String>),
    /// The tailnet has nothing to say about it.
    Outside,
}

pub(crate) struct View {
    pub(crate) stack: Arc<Stack>,
    pub(crate) ips: Vec<IpAddr>,
    pub(crate) routes: Arc<Routes>,
    names: HashMap<String, Vec<IpAddr>>,
    /// The part after the names of all nodes.
    tailnet: Option<String>,
    dns: Dns,
}

fn servers(resolvers: &[Resolver]) -> Vec<String> {
    let addresses = resolvers.iter().map(|resolver| resolver.addr.clone());
    // Plain HTTP is only spoken by the nodes themselves.
    addresses
        .filter(|address| !address.starts_with("http://"))
        .collect()
}

fn is_under(name: &str, suffix: &str) -> bool {
    name.strip_suffix(suffix)
        .is_some_and(|rest| rest.is_empty() || rest.ends_with('.'))
}

impl View {
    pub(crate) fn new(map: &Map, stack: Arc<Stack>, routes: Arc<Routes>) -> Self {
        let mut names: HashMap<String, Vec<IpAddr>> = HashMap::new();
        for node in map.peers.values().chain([&map.own]) {
            let name = node.dns_name();
            if !name.is_empty() {
                names.insert(name, node.ips().collect());
            }
        }
        for record in &map.dns.extra_records {
            if matches!(record.r#type.as_str(), "" | "A" | "AAAA")
                && let Ok(ip) = record.value.parse()
            {
                let name = record.name.trim_end_matches('.').to_ascii_lowercase();
                names.entry(name).or_default().push(ip);
            }
        }
        let own = map.own.dns_name();
        Self {
            stack,
            ips: map.own.ips().collect(),
            routes,
            names,
            tailnet: own.split_once('.').map(|(_, tailnet)| tailnet.to_owned()),
            dns: map.dns.clone(),
        }
    }

    /// Our own address of the same family.
    pub(crate) fn source(&self, target: IpAddr) -> Option<IpAddr> {
        self.ips
            .iter()
            .copied()
            .find(|ip| ip.is_ipv4() == target.is_ipv4())
    }

    pub(crate) fn lookup(&self, host: &str, configured: &[String]) -> Lookup {
        let host = host.trim_end_matches('.').to_ascii_lowercase();
        if let Some(ips) = self.names.get(&host) {
            return Lookup::Known(ips.clone());
        }
        if !host.contains('.') {
            let suffixes = self.dns.domains.iter().chain(&self.tailnet);
            for suffix in suffixes {
                let full = format!("{host}.{}", suffix.trim_matches('.').to_ascii_lowercase());
                if let Some(ips) = self.names.get(&full) {
                    return Lookup::Known(ips.clone());
                }
            }
        }
        if self
            .tailnet
            .as_ref()
            .is_some_and(|tailnet| is_under(&host, tailnet))
        {
            return Lookup::Missing;
        }
        let route = (self.dns.routes.iter())
            .map(|(suffix, servers)| (suffix.trim_matches('.').to_ascii_lowercase(), servers))
            .filter(|(suffix, _)| is_under(&host, suffix))
            .max_by_key(|(suffix, _)| suffix.len());
        let route = route.and_then(|(_, resolvers)| Some(servers(resolvers.as_ref()?)));
        if let Some(servers) = route.filter(|servers| !servers.is_empty()) {
            return Lookup::Servers(servers);
        }
        if !configured.is_empty() {
            return Lookup::Public(configured.to_vec());
        }
        match servers(&self.dns.resolvers) {
            servers if servers.is_empty() => Lookup::Outside,
            servers => Lookup::Public(servers),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn map() -> Map {
        let mut map = Map::default();
        map.update(
            serde_json::from_str(
                r#"{"Node":{"ID":1,"Name":"me.x.ts.net.","Addresses":["100.64.0.1/32"]},
                "Peers":[
                    {"ID":2,"Name":"home.x.ts.net.","Addresses":["100.64.0.2/32"],
                     "AllowedIPs":["100.64.0.2/32","192.168.0.0/16","192.168.1.9/32"]},
                    {"ID":3,"Name":"exit.x.ts.net.","Addresses":["100.64.0.3/32"],"Online":false,
                     "AllowedIPs":["100.64.0.3/32","0.0.0.0/0","::/0"]},
                    {"ID":4,"StableID":"n4","Name":"exit2.x.ts.net.","Addresses":["100.64.0.4/32"],
                     "AllowedIPs":["100.64.0.4/32","0.0.0.0/0","192.168.7.0/24"]}],
                "DNSConfig":{"Resolvers":[{"Addr":"9.9.9.9"}],"Domains":["x.ts.net"],
                    "Routes":{"corp.example":[{"Addr":"192.168.1.1"}],"example":[{"Addr":"1.1.1.1"}],
                              "x.ts.net":null},
                    "ExtraRecords":[{"Name":"extra.test","Value":"100.64.0.9"}]}}"#,
            )
            .unwrap(),
        );
        map
    }

    fn config(exit: Option<&str>) -> Config {
        let mut value = serde_json::json!({ "state-dir": "x" });
        if let Some(exit) = exit {
            value["exit-node"] = exit.into();
        }
        serde_json::from_value(value).unwrap()
    }

    #[test]
    fn routes_to_the_most_specific_node() {
        let map = map();
        let find = |routes: &Routes, ip: &str| routes.find(ip.parse().unwrap());
        let routes = Routes::new(&map, true, None);
        for (ip, node) in [
            ("100.64.0.2", Some(2)),
            ("192.168.7.1", Some(4)),
            ("192.168.8.1", Some(2)),
            ("192.168.1.9", Some(2)),
            ("8.8.8.8", None),
        ] {
            assert_eq!(find(&routes, ip), node, "{ip}");
        }
        assert_eq!(find(&Routes::new(&map, false, None), "192.168.7.1"), None);
        let routes = Routes::new(&map, false, Some(3));
        assert_eq!(find(&routes, "8.8.8.8"), Some(3));
        assert_eq!(find(&routes, "2001:db8::1"), Some(3));
    }

    #[test]
    fn finds_the_exit_node() {
        let map = map();
        let find = |wanted| exit_node(&config(wanted), &map, None, |_| None);
        assert_eq!(find(None), None);
        for wanted in ["100.64.0.3", "exit", "EXIT.x.ts.net."] {
            assert_eq!(find(Some(wanted)), Some(3), "{wanted}");
        }
        assert_eq!(find(Some("n4")), Some(4));
        assert_eq!(find(Some("home")), None);
        assert_eq!(find(Some("auto:any")), Some(4));
    }

    #[test]
    fn looks_up_names() {
        let map = map();
        let stack = Arc::new(Stack::new(&[], 1280, 1024));
        let view = View::new(&map, stack, Arc::default());
        let known = |ip: &str| Lookup::Known(vec![ip.parse().unwrap()]);
        let servers = |ip: &str| Lookup::Servers(vec![ip.into()]);
        for (host, expected) in [
            ("home", known("100.64.0.2")),
            ("Home.x.ts.net.", known("100.64.0.2")),
            ("me", known("100.64.0.1")),
            ("extra.test", known("100.64.0.9")),
            ("gone.x.ts.net", Lookup::Missing),
            ("a.corp.example", servers("192.168.1.1")),
            ("example", servers("1.1.1.1")),
            ("notexample", Lookup::Public(vec!["9.9.9.9".into()])),
        ] {
            assert_eq!(view.lookup(host, &[]), expected, "{host}");
        }
        assert_eq!(
            view.lookup("example.org", &["8.8.8.8".into()]),
            Lookup::Public(vec!["8.8.8.8".into()])
        );
    }
}
