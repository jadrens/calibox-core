//! Optional Linux policy routing. A partial installation unwinds in reverse order.
use crate::Config;
use anyhow::{Context, Result, bail, ensure};
use ipnet::IpNet;
use serde_json::Value;
use std::{collections::BTreeSet, fs, net::IpAddr, process::Command};

const TABLE: &str = "2022";
const EXCLUDE_IFACE_PRIORITY: u32 = 8996;
const EXCLUDE_UID_PRIORITY: u32 = 8997;
const RESOLVER_PRIORITY: u32 = 8999;
const PRIORITY: u32 = 9000;

const RESERVED_PRIORITIES: [u32; 4] = [
    EXCLUDE_IFACE_PRIORITY,
    EXCLUDE_UID_PRIORITY,
    RESOLVER_PRIORITY,
    PRIORITY,
];

// libc and systemd-resolved create their own sockets outside the marked dialers.
fn nameservers(text: &str) -> impl Iterator<Item = IpAddr> + '_ {
    text.lines().filter_map(|line| {
        let mut parts = line.split_ascii_whitespace();
        if parts.next()? != "nameserver" {
            return None;
        }
        let ip: IpAddr = parts.next()?.split('%').next()?.parse().ok()?;
        (!ip.is_loopback() && !ip.is_unspecified()).then_some(ip)
    })
}

fn system_resolvers() -> Result<BTreeSet<IpAddr>> {
    let mut servers = BTreeSet::new();
    for path in ["/etc/resolv.conf", "/run/systemd/resolve/resolv.conf"] {
        match fs::read_to_string(path) {
            Ok(text) => servers.extend(nameservers(&text)),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(error).context("cannot read system resolver list"),
        }
    }
    Ok(servers)
}

pub(crate) fn valid_interface_name(name: &str) -> bool {
    (1..=15).contains(&name.len())
        && !matches!(name, "." | "..")
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_-.@".contains(&b))
        && !name.contains(char::is_whitespace)
}

pub(crate) fn parse_uid_ranges(config: &Config) -> Result<Vec<(u32, u32)>> {
    let mut ranges = Vec::with_capacity(config.exclude_uid.len() + config.exclude_uid_range.len());
    for &uid in &config.exclude_uid {
        ranges.push((uid, uid));
    }
    for entry in &config.exclude_uid_range {
        let Some((start, end)) = entry.split_once(':').or_else(|| entry.split_once('-')) else {
            bail!("invalid exclude-uid-range {entry:?} (expected start:end or start-end)");
        };
        let start: u32 = start
            .parse()
            .with_context(|| format!("invalid exclude-uid-range start in {entry:?}"))?;
        let end: u32 = end
            .parse()
            .with_context(|| format!("invalid exclude-uid-range end in {entry:?}"))?;
        ensure!(
            start <= end,
            "exclude-uid-range start must be <= end in {entry:?}"
        );
        ranges.push((start, end));
    }
    ranges.sort_unstable();
    ranges.dedup();
    Ok(ranges)
}

pub(crate) fn validate(config: &Config, addresses: &[IpNet]) -> Result<()> {
    let policy_enabled = config.auto_route || config.auto_redirect;
    if !config.auto_route {
        ensure!(!config.strict_route, "strict-route requires auto-route");
    }
    if !policy_enabled {
        ensure!(
            config.route_exclude_address.is_empty(),
            "route-exclude-address requires auto-route or auto-redirect"
        );
        ensure!(
            config.exclude_interface.is_empty(),
            "exclude-interface requires auto-route or auto-redirect"
        );
        ensure!(
            config.exclude_uid.is_empty() && config.exclude_uid_range.is_empty(),
            "exclude-uid requires auto-route or auto-redirect"
        );
        return Ok(());
    }
    if config.auto_route {
        ensure!(!addresses.is_empty(), "auto-route requires TUN addresses");
    }
    ensure!(
        (1..=i32::MAX as u32).contains(&config.routing_mark),
        "invalid TUN routing-mark"
    );
    let mut unique = std::collections::HashSet::new();
    for entry in &config.route_exclude_address {
        let net: IpNet = entry
            .parse()
            .context("invalid route-exclude-address CIDR")?;
        ensure!(
            net.prefix_len() > 0 && net == net.trunc() && unique.insert(net),
            "expected unique non-default network CIDRs"
        );
        if config.auto_route {
            ensure!(
                addresses
                    .iter()
                    .any(|a| a.addr().is_ipv4() == net.addr().is_ipv4()),
                "excluded network has no matching TUN address family"
            );
        }
    }
    let mut unique_ifaces = std::collections::HashSet::new();
    for iface in &config.exclude_interface {
        ensure!(
            valid_interface_name(iface),
            "invalid exclude-interface name {iface:?}"
        );
        ensure!(
            unique_ifaces.insert(iface.as_str()),
            "duplicate exclude-interface {iface:?}"
        );
    }
    parse_uid_ranges(config)?;
    Ok(())
}

fn ip(args: &[String]) -> Result<Vec<u8>> {
    let output = Command::new("ip")
        .args(args)
        .output()
        .context("auto-route requires iproute2")?;
    ensure!(
        output.status.success(),
        "ip {} failed: {}",
        args.join(" "),
        String::from_utf8_lossy(&output.stderr).trim()
    );
    Ok(output.stdout)
}

fn check_free(family: &str) -> Result<()> {
    for kind in ["rule", "route"] {
        let mut args = vec![family, "-N", "-j", kind, "show"];
        if kind == "route" {
            args.extend(["table", "all"]);
        }
        let entries: Vec<Value> = serde_json::from_slice(&ip(&args
            .into_iter()
            .map(String::from)
            .collect::<Vec<_>>())?)?;
        for entry in entries {
            ensure!(
                entry["table"] != TABLE && entry["table"] != 2022,
                "auto-route table {TABLE} is in use"
            );
            if kind == "rule" {
                let prio = entry["priority"].as_u64();
                ensure!(
                    prio.is_none_or(|p| !RESERVED_PRIORITIES.iter().any(|&r| u64::from(r) == p)),
                    "auto-route rule priority is in use"
                );
            }
        }
    }
    Ok(())
}

#[derive(Default)]
pub(crate) struct Routes {
    undo: Vec<Vec<String>>,
}

impl Routes {
    fn add(&mut self, family: &str, kind: &str, options: &[&str]) -> Result<()> {
        let mut args = vec![family.to_owned(), kind.to_owned(), "add".into()];
        args.extend(options.iter().map(|s| s.to_string()));
        ip(&args)?;
        args[2] = "del".into();
        self.undo.push(args);
        Ok(())
    }

    pub(crate) fn install(config: &Config) -> Result<Self> {
        let mut routes = Self::default();
        if !config.auto_route {
            return Ok(routes);
        }
        let addresses = config.addresses()?;
        let resolvers = if config.strict_route {
            BTreeSet::new()
        } else {
            system_resolvers()?
        };
        let excluded = config
            .route_exclude_address
            .iter()
            .map(|s| s.parse::<IpNet>())
            .collect::<Result<Vec<_>, _>>()?;
        let uid_ranges = parse_uid_ranges(config)?;

        for family in ["-4", "-6"] {
            let v4 = family == "-4";
            let has_family = addresses.iter().any(|ip| ip.is_ipv4() == v4);
            if !has_family && !config.strict_route {
                continue;
            }
            check_free(family)?;
            if has_family {
                routes.add(
                    family,
                    "route",
                    &["table", TABLE, "default", "dev", &config.device],
                )?;
                for net in excluded.iter().filter(|net| net.addr().is_ipv4() == v4) {
                    routes.add(
                        family,
                        "route",
                        &["table", TABLE, "throw", &net.to_string()],
                    )?;
                }
            } else {
                // strict-route: block unconfigured address family so traffic cannot leak.
                routes.add(family, "route", &["table", TABLE, "unreachable", "default"])?;
            }

            for iface in &config.exclude_interface {
                routes.add(
                    family,
                    "rule",
                    &[
                        "priority",
                        &EXCLUDE_IFACE_PRIORITY.to_string(),
                        "iif",
                        iface,
                        "lookup",
                        "main",
                    ],
                )?;
                routes.add(
                    family,
                    "rule",
                    &[
                        "priority",
                        &EXCLUDE_IFACE_PRIORITY.to_string(),
                        "oif",
                        iface,
                        "lookup",
                        "main",
                    ],
                )?;
            }

            for &(start, end) in &uid_ranges {
                let range = format!("{start}-{end}");
                routes.add(
                    family,
                    "rule",
                    &[
                        "priority",
                        &EXCLUDE_UID_PRIORITY.to_string(),
                        "uidrange",
                        &range,
                        "lookup",
                        "main",
                    ],
                )?;
            }

            for server in resolvers.iter().filter(|ip| ip.is_ipv4() == v4) {
                routes.add(
                    family,
                    "rule",
                    &[
                        "priority",
                        &RESOLVER_PRIORITY.to_string(),
                        "to",
                        &server.to_string(),
                        "dport",
                        "53",
                        "lookup",
                        "main",
                    ],
                )?;
            }
            routes.add(
                family,
                "rule",
                &[
                    "priority",
                    &PRIORITY.to_string(),
                    "not",
                    "fwmark",
                    &config.routing_mark.to_string(),
                    "lookup",
                    TABLE,
                ],
            )?;
        }
        Ok(routes)
    }
}

impl Drop for Routes {
    fn drop(&mut self) {
        for args in self.undo.iter().rev() {
            if let Err(error) = ip(args) {
                tracing::warn!(%error, "TUN policy cleanup failed");
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn resolver_routes_only_cover_explicit_upstreams() {
        let text = "# nameserver 192.0.2.1\n nameserver 127.0.0.53\nnameserver 192.0.2.2 # dns\nnameserver fe80::1%eth0\nsearch example.org";
        let addresses: Vec<_> = nameservers(text).map(|ip| ip.to_string()).collect();
        assert_eq!(addresses, ["192.0.2.2", "fe80::1"]);
    }

    #[test]
    fn parses_uid_and_uid_ranges() {
        let cfg = Config {
            exclude_uid: vec![1000, 0],
            exclude_uid_range: vec!["2000:2010".into(), "3000-3005".into(), "0-0".into()],
            ..Config::default()
        };
        assert_eq!(
            parse_uid_ranges(&cfg).unwrap(),
            vec![(0, 0), (1000, 1000), (2000, 2010), (3000, 3005)]
        );
        let bad = Config {
            exclude_uid_range: vec!["200:100".into()],
            ..Config::default()
        };
        assert!(parse_uid_ranges(&bad).is_err());
    }
}
