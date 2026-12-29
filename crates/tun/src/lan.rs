//! Picks the routes of the LAN out of the routing table of Windows, which has only one.
//!
//! By default they need nothing: they are more specific than the two halves of the default
//! route that lead into the TUN. With `auto-route-lan`, the TUN gets the same networks with a
//! better metric.

use std::net::IpAddr;

use ipnet::IpNet;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Route {
    pub(crate) net: IpNet,
    pub(crate) if_index: u32,
    pub(crate) gateway: Option<IpAddr>,
    /// Whether the system has made it, and not a user or a program.
    pub(crate) system: bool,
}

/// The networks behind the interface `outbound` that the TUN has to take over.
///
/// Those of other interfaces stay as they are: the sockets of this program are bound to
/// `outbound`, so it could not reach them itself.
pub(crate) fn networks(routes: &[Route], outbound: u32, excluded: &[IpNet]) -> Vec<IpNet> {
    let mut networks: Vec<IpNet> = routes
        .iter()
        .filter(|route| route.if_index == outbound)
        // For its own addresses and for broadcasts, the system has routes to a single address.
        .filter(|route| !(route.system && route.net.prefix_len() == route.net.max_prefix_len()))
        .map(|route| route.net.trunc())
        // `/1` is how a VPN replaces the default route.
        .filter(|net| net.prefix_len() > 1 && !stays_on_link(net.addr()))
        .filter(|net| !excluded.iter().any(|excluded| excluded.contains(net)))
        .collect();
    networks.sort();
    networks.dedup();
    networks
}

fn stays_on_link(ip: IpAddr) -> bool {
    ip.is_loopback()
        || ip.is_multicast()
        || match ip {
            IpAddr::V4(ip) => ip.is_link_local() || ip.is_broadcast(),
            IpAddr::V6(ip) => ip.is_unicast_link_local(),
        }
}

/// The gateway through which `outbound` reaches `net` without the TUN, or `None` if it is on
/// the same link.
pub(crate) fn gateway(routes: &[Route], outbound: u32, net: IpNet) -> Option<IpAddr> {
    routes
        .iter()
        .filter(|route| route.if_index == outbound && route.net.contains(&net))
        .max_by_key(|route| route.net.prefix_len())?
        .gateway
}

#[cfg(test)]
mod tests {
    use super::*;

    fn route(net: &str, if_index: u32, gateway: Option<&str>, system: bool) -> Route {
        Route {
            net: net.parse().unwrap(),
            if_index,
            gateway: gateway.map(|ip| ip.parse().unwrap()),
            system,
        }
    }

    fn table() -> Vec<Route> {
        vec![
            route("0.0.0.0/0", 7, Some("192.168.1.1"), false),
            route("0.0.0.0/1", 9, None, false),
            route("192.168.1.0/24", 7, None, true),
            route("192.168.1.20/32", 7, None, true),
            route("192.168.1.255/32", 7, None, true),
            route("224.0.0.0/4", 7, None, true),
            route("255.255.255.255/32", 7, None, true),
            route("10.0.0.0/8", 7, Some("192.168.1.2"), false),
            route("10.9.9.9/32", 7, Some("192.168.1.3"), false),
            route("172.20.0.0/16", 8, None, true),
            route("::/0", 7, Some("fe80::1"), false),
            route("fe80::/64", 7, None, true),
            route("ff00::/8", 7, None, true),
            route("2001:db8:1::/64", 7, None, true),
        ]
    }

    fn nets(nets: &[&str]) -> Vec<IpNet> {
        nets.iter().map(|net| net.parse().unwrap()).collect()
    }

    #[test]
    fn takes_connected_and_configured_networks_of_the_outbound_interface() {
        let all = nets(&[
            "10.0.0.0/8",
            "10.9.9.9/32",
            "192.168.1.0/24",
            "2001:db8:1::/64",
        ]);
        assert_eq!(networks(&table(), 7, &[]), all);
        // An address inside of a network has a route of its own, which is more specific.
        assert_eq!(networks(&table(), 7, &nets(&["192.168.1.1/32"])), all);
        assert_eq!(
            networks(&table(), 7, &nets(&["192.168.0.0/16", "10.0.0.0/8"])),
            nets(&["2001:db8:1::/64"])
        );
    }

    #[test]
    fn exclusions_keep_the_way_that_they_had() {
        let way = |net: &str| gateway(&table(), 7, net.parse().unwrap());
        assert_eq!(way("192.168.1.1/32"), None);
        assert_eq!(way("10.1.0.0/16"), Some("192.168.1.2".parse().unwrap()));
        assert_eq!(way("203.0.113.0/24"), Some("192.168.1.1".parse().unwrap()));
        assert_eq!(way("2001:db8:2::/64"), Some("fe80::1".parse().unwrap()));
    }
}
