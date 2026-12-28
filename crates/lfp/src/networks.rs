//! The networks that the server is directly connected to.
use anyhow::{Context, Result, ensure};
use ipnet::{IpNet, Ipv4Net, Ipv6Net};
use std::{
    collections::BTreeSet,
    fs,
    net::{Ipv4Addr, Ipv6Addr},
};

/// Refuses a pool that takes addresses from other networks of the server. `own` are interfaces of
/// this program, which may still be there for a moment after they were closed.
pub(crate) fn check(pool: &[IpNet], own: &BTreeSet<String>) -> Result<()> {
    // Unlike /sys, these always show the network namespace of the program itself.
    let v4 = fs::read_to_string("/proc/self/net/route").context("cannot read the routes")?;
    // It does not exist without IPv6.
    let v6 = fs::read_to_string("/proc/self/net/if_inet6").unwrap_or_default();
    let networks = v4
        .lines()
        .filter_map(route)
        .chain(v6.lines().filter_map(address));
    for (interface, other) in networks {
        let overlaps = |net: &&IpNet| net.contains(&other) || other.contains(*net);
        let net = pool.iter().find(overlaps);
        ensure!(
            net.is_none() || own.contains(interface),
            "pool: {} overlaps with {other} of {interface}, choose another network",
            net.unwrap_or(&other)
        );
    }
    Ok(())
}

/// A line of `route`: the interface, the target, the gateway, the flags, three counters and the
/// mask. The addresses are numbers in the byte order of the computer.
fn route(line: &str) -> Option<(&str, IpNet)> {
    let mut fields = line.split_whitespace();
    let interface = fields.next()?;
    let mut ip = |skip| {
        let number = u32::from_str_radix(fields.nth(skip)?, 16).ok()?;
        Some(Ipv4Addr::from(number.to_ne_bytes()))
    };
    let (target, gateway, mask) = (ip(0)?, ip(0)?, ip(4)?);
    // Routes through a gateway are often far wider than the networks behind it, and VPNs use halves
    // of the internet as a default route.
    let net = Ipv4Net::with_netmask(target, mask).ok()?;
    (gateway.is_unspecified() && net.prefix_len() >= 8).then_some((interface, net.into()))
}

/// A line of `if_inet6`: the address, the number of the interface, the length of the prefix, the
/// scope, the flags and the interface.
fn address(line: &str) -> Option<(&str, IpNet)> {
    let mut fields = line.split_whitespace();
    let ip = u128::from_str_radix(fields.next()?, 16).ok()?;
    let len = u8::from_str_radix(fields.nth(1)?, 16).ok()?;
    let interface = fields.nth(2)?;
    let net = Ipv6Net::new(Ipv6Addr::from(ip), len).ok()?.trunc();
    Some((interface, net.into()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_the_networks_of_the_kernel() {
        let number = |ip: [u8; 4]| format!("{:08X}", u32::from_ne_bytes(ip));
        let line = |target, gateway, mask| {
            let [target, gateway, mask] = [target, gateway, mask].map(number);
            format!("eth0\t{target}\t{gateway}\t0001\t0\t0\t100\t{mask}\t0\t0\t0")
        };
        const NONE: [u8; 4] = [0; 4];
        let connected = line([172, 20, 144, 0], NONE, [255, 255, 240, 0]);
        let net = "172.20.144.0/20".parse().unwrap();
        assert_eq!(route(&connected), Some(("eth0", net)));
        for other in [
            "Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT",
            &line(NONE, [172, 20, 159, 253], NONE),
            &line([10, 0, 0, 0], [172, 20, 159, 253], [255, 0, 0, 0]),
            &line([128, 0, 0, 0], NONE, [128, 0, 0, 0]),
            "",
        ] {
            assert_eq!(route(other), None, "{other}");
        }
        let line = "fd000010000000000000000000000005 02 40 00 80     eth0";
        let net = "fd00:10::/64".parse().unwrap();
        assert_eq!(address(line), Some(("eth0", net)));
        assert_eq!(address(""), None);
    }
}
