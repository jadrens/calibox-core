//! Pure-kernel Linux/Android policy routing via `NETLINK_ROUTE` and native D-Bus `systemd-resolved` integration.
//! A partial installation unwinds deterministically in reverse order.
use crate::{
    Config,
    netlink::{
        NetlinkRoute, RT_TABLE_MAIN, RouteKind, RouteSpec, RuleAction, RuleSpec, if_index,
        resolve_table_id,
    },
};
use anyhow::{Context, Result, bail, ensure};
use ipnet::IpNet;
use std::{fs, io, net::IpAddr};

const TABLE_ID: u32 = 2026;
const EXCLUDE_ADDR_PRIORITY: u32 = 8795;
const EXCLUDE_IFACE_PRIORITY: u32 = 8796;
const EXCLUDE_UID_PRIORITY: u32 = 8797;
const SUPPRESS_PREFIXLEN_PRIORITY: u32 = 8798;
const LOCAL_SOURCE_PRIORITY: u32 = 8799;
const PRIORITY: u32 = 8800;
const BYPASS_PRIORITY: u32 = 8801;

const RESERVED_PRIORITIES: &[u32] = &[
    EXCLUDE_ADDR_PRIORITY,
    EXCLUDE_IFACE_PRIORITY,
    EXCLUDE_UID_PRIORITY,
    SUPPRESS_PREFIXLEN_PRIORITY,
    #[cfg(target_os = "linux")]
    LOCAL_SOURCE_PRIORITY,
    PRIORITY,
    BYPASS_PRIORITY,
];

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
    if !config.auto_redirect {
        ensure!(
            config.include_interface.is_empty(),
            "include-interface requires auto-redirect"
        );
    }
    if !policy_enabled {
        ensure!(
            !config.auto_route_lan,
            "auto-route-lan requires auto-route or auto-redirect"
        );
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
    let mut unique_included = std::collections::HashSet::new();
    for iface in &config.include_interface {
        ensure!(
            valid_interface_name(iface),
            "invalid include-interface name {iface:?}"
        );
        ensure!(
            unique_included.insert(iface.as_str()),
            "duplicate include-interface {iface:?}"
        );
        ensure!(
            !unique_ifaces.contains(iface.as_str()),
            "interface {iface:?} cannot be in both include-interface and exclude-interface"
        );
    }
    parse_uid_ranges(config)?;
    Ok(())
}

fn ipv6_disabled_on_host() -> bool {
    match fs::read_to_string("/proc/sys/net/ipv6/conf/all/disable_ipv6") {
        Ok(text) => text.trim() == "1",
        Err(err) if err.kind() == io::ErrorKind::NotFound => {
            fs::metadata("/proc/sys/net/ipv4").is_ok()
        }
        Err(_) => false,
    }
}

fn is_ipv6_unsupported_io_error(err: &io::Error) -> bool {
    matches!(
        err.raw_os_error(),
        Some(libc::EAFNOSUPPORT | libc::EOPNOTSUPP | libc::EPROTONOSUPPORT | libc::ENETUNREACH)
    )
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum PlannedOp {
    Route(RouteSpec),
    Rule(RuleSpec),
    RuleWithFallback(RuleSpec, RuleSpec),
}

#[derive(Clone, Debug)]
enum UndoOp {
    Route(RouteSpec),
    Rule(RuleSpec),
}

fn base_rule(family: u8, priority: u32, action: RuleAction) -> RuleSpec {
    RuleSpec {
        family,
        priority,
        invert: false,
        src: None,
        dst: None,
        iifname: None,
        oifname: None,
        uid_range: None,
        fwmark: None,
        ipproto: None,
        dport_range: None,
        suppress_prefixlen: None,
        action,
    }
}

fn plan_family_ops(
    config: &Config,
    v4: bool,
    addresses: &[IpAddr],
    dev_ifindex: Option<u32>,
    excluded: &[IpNet],
    uid_ranges: &[(u32, u32)],
) -> Result<Vec<PlannedOp>> {
    let local_net_table = if cfg!(target_os = "android") {
        Some(resolve_table_id("local_network")?)
    } else {
        None
    };
    Ok(plan_family_ops_for(
        config,
        v4,
        addresses,
        dev_ifindex,
        excluded,
        uid_ranges,
        cfg!(target_os = "android"),
        local_net_table,
    ))
}

#[allow(clippy::too_many_arguments)]
fn plan_family_ops_for(
    config: &Config,
    v4: bool,
    addresses: &[IpAddr],
    dev_ifindex: Option<u32>,
    excluded: &[IpNet],
    uid_ranges: &[(u32, u32)],
    android: bool,
    android_local_network_table: Option<u32>,
) -> Vec<PlannedOp> {
    let family = if v4 {
        libc::AF_INET as u8
    } else {
        libc::AF_INET6 as u8
    };
    let has_family = dev_ifindex.is_some();
    let mut ops = Vec::new();
    if let Some(ifindex) = dev_ifindex {
        ops.push(PlannedOp::Route(RouteSpec {
            family,
            table: TABLE_ID,
            dst: None,
            kind: RouteKind::UnicastDev(ifindex),
        }));
        if !android {
            for &net in excluded.iter().filter(|net| net.addr().is_ipv4() == v4) {
                ops.push(PlannedOp::Route(RouteSpec {
                    family,
                    table: TABLE_ID,
                    dst: Some(net),
                    kind: RouteKind::Throw,
                }));
            }
        }
    } else {
        // strict-route: block unconfigured address family so traffic cannot leak.
        ops.push(PlannedOp::Route(RouteSpec {
            family,
            table: TABLE_ID,
            dst: None,
            kind: RouteKind::Unreachable,
        }));
    }

    let exclude_action = if android {
        RuleAction::Goto(BYPASS_PRIORITY)
    } else {
        RuleAction::Lookup(RT_TABLE_MAIN)
    };

    if android || has_family {
        // Install the priority 8801 nop anchor before any `goto 8801` rules so the
        // kernel validates the jump target, and drop unwinds `goto` rules first.
        ops.push(PlannedOp::Rule(base_rule(
            family,
            BYPASS_PRIORITY,
            RuleAction::Nop,
        )));
    }
    if android && has_family {
        for &net in excluded.iter().filter(|net| net.addr().is_ipv4() == v4) {
            let mut r = base_rule(family, EXCLUDE_ADDR_PRIORITY, exclude_action);
            r.dst = Some(net);
            ops.push(PlannedOp::Rule(r));
        }
    }

    for iface in &config.exclude_interface {
        let mut iif_rule = base_rule(family, EXCLUDE_IFACE_PRIORITY, exclude_action);
        iif_rule.iifname = Some(iface.clone());
        ops.push(PlannedOp::Rule(iif_rule));

        let mut oif_rule = base_rule(family, EXCLUDE_IFACE_PRIORITY, exclude_action);
        oif_rule.oifname = Some(iface.clone());
        ops.push(PlannedOp::Rule(oif_rule));
    }

    for &(start, end) in uid_ranges {
        let mut uid_rule = base_rule(family, EXCLUDE_UID_PRIORITY, exclude_action);
        uid_rule.uid_range = Some((start, end));
        ops.push(PlannedOp::Rule(uid_rule));
    }

    let fwmark = if android {
        let (val, mask) = calibox_transport::net::android_fwmark(config.routing_mark);
        (val, Some(mask))
    } else {
        (config.routing_mark, None)
    };

    // Honor specific (non-default) routes in `main` (LAN, Docker bridges, local SSH subnets)
    // before the catch-all TUN rule while still routing `/0` traffic into the TUN table.
    // When built-in DNS hijack is active on non-Android Linux, use `not dport 53` so
    // unmarked LAN/ULA router `:53` queries skip `suppress_prefixlength 0` and enter `TABLE_ID`
    // at priority 8800 (where explicit `route-exclude-address` `throw` routes and `fwmark`
    // upstream DNS bypass are still honored).
    // Omitted when `auto-route-lan` is true so LAN traffic also enters TUN.
    if !config.auto_route_lan {
        let mut suppress_main = base_rule(
            family,
            SUPPRESS_PREFIXLEN_PRIORITY,
            RuleAction::Lookup(RT_TABLE_MAIN),
        );
        suppress_main.suppress_prefixlen = Some(0);
        if has_family && config.dns_hijack && !android {
            let plain_suppress = suppress_main.clone();
            suppress_main.invert = true;
            suppress_main.dport_range = Some((53, 53));
            ops.push(PlannedOp::RuleWithFallback(suppress_main, plain_suppress));
        } else {
            ops.push(PlannedOp::Rule(suppress_main));
        }

        if android && let Some(local_tbl) = android_local_network_table {
            let mut suppress_local = base_rule(
                family,
                SUPPRESS_PREFIXLEN_PRIORITY,
                RuleAction::Lookup(local_tbl),
            );
            suppress_local.suppress_prefixlen = Some(0);
            ops.push(PlannedOp::Rule(suppress_local));
        }
    }

    let mut catch_all = base_rule(family, PRIORITY, RuleAction::Lookup(TABLE_ID));
    catch_all.invert = true;
    catch_all.fwmark = Some(fwmark);
    ops.push(PlannedOp::Rule(catch_all));

    if !android && has_family {
        // Equal-priority rules run in insertion order. Install both jump targets
        // first. Forwarded packets never match iif lo. Locally selected TUN
        // sources must still pass through the mark check on subsequent lookups.
        let mut local = |src, target| {
            let mut rule = base_rule(family, LOCAL_SOURCE_PRIORITY, RuleAction::Goto(target));
            rule.iifname = Some("lo".into());
            rule.src = Some(src);
            ops.push(PlannedOp::Rule(rule));
        };
        for &ip in addresses.iter().filter(|ip| ip.is_ipv4() == v4) {
            local(IpNet::from(ip), PRIORITY);
        }
        if v4 {
            // IPv4 uses 0.0.0.0 before source selection. Keep replies bound
            // to a physical address on the original host routing policy.
            local(IpNet::from(IpAddr::from([0; 4])), PRIORITY);
        }
        // fib6 skips nonzero source prefixes until HAS_SADDR is set, so
        // initial IPv6 lookups fall through to 8800. A wildcard would also
        // collide with earlier iif lo rules under NLM_F_EXCL on IPv4.
        for first in [0, 128] {
            let network = if v4 {
                IpAddr::from([first, 0, 0, 0])
            } else {
                let mut bytes = [0; 16];
                bytes[0] = first;
                IpAddr::from(bytes)
            };
            local(IpNet::new_assert(network, 1), BYPASS_PRIORITY);
        }
    }

    ops
}

#[cfg_attr(not(any(target_os = "linux", test)), allow(dead_code))]
fn should_take_over_resolved(config: &Config) -> bool {
    config.dns_enabled || config.dns_hijack
}

#[cfg_attr(not(any(target_os = "linux", test)), allow(dead_code))]
pub(crate) fn resolv_conf_uses_resolved_stub(text: &str) -> bool {
    text.lines().any(|line| {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with(';') {
            return false;
        }
        let mut parts = trimmed.split_ascii_whitespace();
        matches!(parts.next(), Some("nameserver"))
            && matches!(parts.next(), Some("127.0.0.53" | "127.0.0.54"))
    })
}

#[cfg(any(target_os = "linux", test))]
use crate::tun_dns_peers;

#[derive(Default)]
pub(crate) struct Routes {
    #[cfg(target_os = "linux")]
    resolved: Option<crate::resolved::ResolvedGuard>,
    undo: Vec<UndoOp>,
}

impl Routes {
    fn check_free(nl: &NetlinkRoute, family: u8) -> io::Result<()> {
        let removed_rules = nl.purge_rules_by_priorities(family, RESERVED_PRIORITIES)?;
        if removed_rules > 0 {
            tracing::warn!(
                family,
                removed_rules,
                "removed stale auto-route FIB rules via netlink"
            );
        }
        let flushed_routes = nl.flush_table(family, TABLE_ID)?;
        if flushed_routes > 0 {
            tracing::warn!(
                family,
                table = TABLE_ID,
                flushed_routes,
                "flushed stale auto-route table entries via netlink"
            );
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn install_family(
        &mut self,
        nl: &NetlinkRoute,
        config: &Config,
        v4: bool,
        addresses: &[IpAddr],
        dev_ifindex: Option<u32>,
        excluded: &[IpNet],
        uid_ranges: &[(u32, u32)],
    ) -> io::Result<()> {
        let family = if v4 {
            libc::AF_INET as u8
        } else {
            libc::AF_INET6 as u8
        };
        Self::check_free(nl, family)?;
        let ops = plan_family_ops(config, v4, addresses, dev_ifindex, excluded, uid_ranges)
            .map_err(io::Error::other)?;
        for op in ops {
            match op {
                PlannedOp::Route(spec) => {
                    nl.add_route(&spec)?;
                    self.undo.push(UndoOp::Route(spec));
                }
                PlannedOp::Rule(spec) => {
                    nl.add_rule(&spec)?;
                    self.undo.push(UndoOp::Rule(spec));
                }
                PlannedOp::RuleWithFallback(primary, fallback) => match nl.add_rule(&primary) {
                    Ok(()) => self.undo.push(UndoOp::Rule(primary)),
                    Err(err) => {
                        tracing::warn!(
                            %err,
                            ?primary,
                            "kernel rejected port-based DNS FIB rule; falling back to plain suppress_prefixlength"
                        );
                        nl.add_rule(&fallback)?;
                        self.undo.push(UndoOp::Rule(fallback));
                    }
                },
            }
        }
        Ok(())
    }

    pub(crate) fn install(config: &Config) -> Result<Self> {
        let mut routes = Self::default();
        if !config.auto_route {
            return Ok(routes);
        }
        let address_nets = config.validated_nets()?;
        let addresses: Vec<IpAddr> = address_nets.iter().map(|n| n.addr()).collect();
        let excluded = config
            .route_exclude_address
            .iter()
            .map(|s| s.parse::<IpNet>())
            .collect::<Result<Vec<_>, _>>()?;
        let uid_ranges = parse_uid_ranges(config)?;
        let dev_ifindex = if_index(&config.device)
            .with_context(|| format!("resolve TUN interface index for {}", config.device))?;
        let nl = NetlinkRoute::open().context("open NETLINK_ROUTE socket for auto-route")?;

        for v4 in [true, false] {
            let has_family = addresses.iter().any(|ip| ip.is_ipv4() == v4);
            if !has_family && !config.strict_route {
                continue;
            }
            if !has_family && !v4 && ipv6_disabled_on_host() {
                tracing::debug!("skipping IPv6 strict-route block: IPv6 is disabled on host");
                continue;
            }
            let undo_len = routes.undo.len();
            if let Err(err) = routes.install_family(
                &nl,
                config,
                v4,
                &addresses,
                has_family.then_some(dev_ifindex),
                &excluded,
                &uid_ranges,
            ) {
                if !has_family && !v4 && is_ipv6_unsupported_io_error(&err) {
                    for op in routes.undo.drain(undo_len..).rev() {
                        match op {
                            UndoOp::Route(r) => {
                                let _ = nl.del_route(&r);
                            }
                            UndoOp::Rule(r) => {
                                let _ = nl.del_rule(&r);
                            }
                        }
                    }
                    tracing::warn!(
                        %err,
                        "skipping IPv6 strict-route block: IPv6 routing is unavailable on host"
                    );
                    continue;
                }
                return Err(err).context("install TUN policy routing via netlink");
            }
        }
        #[cfg(target_os = "linux")]
        {
            routes.resolved = crate::resolved::ResolvedGuard::install(
                &config.device,
                config.auto_route,
                should_take_over_resolved(config),
                &address_nets,
                &excluded,
                tun_dns_peers,
                resolv_conf_uses_resolved_stub,
            );
        }
        Ok(routes)
    }
}

impl Drop for Routes {
    fn drop(&mut self) {
        #[cfg(target_os = "linux")]
        {
            let _ = self.resolved.take();
        }
        if self.undo.is_empty() {
            return;
        }
        match NetlinkRoute::open() {
            Ok(nl) => {
                for op in self.undo.iter().rev() {
                    let res = match op {
                        UndoOp::Route(spec) => nl.del_route(spec),
                        UndoOp::Rule(spec) => match nl.del_rule(spec) {
                            Ok(()) => Ok(()),
                            Err(err) if err.raw_os_error() == Some(libc::ENOENT) => Ok(()),
                            Err(err) => Err(err),
                        },
                    };
                    if let Err(error) = res {
                        tracing::warn!(%error, ?op, "TUN netlink policy cleanup failed");
                    }
                }
            }
            Err(error) => {
                tracing::warn!(%error, "failed to open NETLINK_ROUTE socket for TUN cleanup");
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn family_ops_install_suppress_prefixlen_before_tun_rule_without_dns_bypass() {
        let cfg = Config {
            auto_route: true,
            strict_route: false,
            routing_mark: 2026,
            ..Config::default()
        };
        for v4 in [true, false] {
            let ops = plan_family_ops_for(&cfg, v4, &[], Some(7), &[], &[], false, None);
            let rules: Vec<&RuleSpec> = ops
                .iter()
                .filter_map(|op| match op {
                    PlannedOp::Rule(r) | PlannedOp::RuleWithFallback(r, _) => Some(r),
                    PlannedOp::Route(_) => None,
                })
                .collect();
            let suppress_idx = rules
                .iter()
                .position(|r| {
                    r.priority == SUPPRESS_PREFIXLEN_PRIORITY
                        && !r.invert
                        && r.action == RuleAction::Lookup(RT_TABLE_MAIN)
                        && r.suppress_prefixlen == Some(0)
                })
                .expect("missing lookup main suppress_prefixlength 0 rule");
            let tun_idx = rules
                .iter()
                .position(|r| {
                    r.priority == PRIORITY
                        && r.invert
                        && r.fwmark == Some((2026, None))
                        && r.action == RuleAction::Lookup(TABLE_ID)
                })
                .expect("missing catch-all TUN rule");
            assert!(suppress_idx < tun_idx);
            const { assert!(SUPPRESS_PREFIXLEN_PRIORITY < PRIORITY) };
            assert!(rules.iter().all(|r| r.dport_range.is_none()));
        }

        let hijack_only_cfg = Config {
            dns_enabled: false,
            dns_hijack: true,
            ..cfg.clone()
        };
        assert!(should_take_over_resolved(&hijack_only_cfg));
        let ops = plan_family_ops_for(&hijack_only_cfg, true, &[], Some(7), &[], &[], false, None);
        assert!(ops.iter().any(|op| matches!(
            op,
            PlannedOp::RuleWithFallback(primary, fallback)
                if primary.priority == SUPPRESS_PREFIXLEN_PRIORITY
                    && primary.invert
                    && primary.dport_range == Some((53, 53))
                    && primary.suppress_prefixlen == Some(0)
                    && primary.action == RuleAction::Lookup(RT_TABLE_MAIN)
                    && !fallback.invert
                    && fallback.dport_range.is_none()
                    && fallback.suppress_prefixlen == Some(0)
        )));
        assert!(!should_take_over_resolved(&cfg));
    }

    #[test]
    fn local_source_rules_preserve_tun_hosts_and_skip_android_and_blocked_families() {
        let addresses = [
            "172.19.0.1".parse().unwrap(),
            "172.19.0.2".parse().unwrap(),
            "fd00:19::1".parse().unwrap(),
        ];
        for v4 in [true, false] {
            for (android, index) in [(true, Some(7)), (false, None), (false, Some(7))] {
                let ops = plan_family_ops_for(
                    &Config::default(),
                    v4,
                    &addresses,
                    index,
                    &[],
                    &[],
                    android,
                    None,
                );
                let mut local = ops.iter().filter_map(|op| match op {
                    PlannedOp::Rule(r) if r.priority == LOCAL_SOURCE_PRIORITY => {
                        assert_eq!(r.iifname.as_deref(), Some("lo"));
                        Some((r.src.unwrap(), r.action))
                    }
                    _ => None,
                });
                if android || index.is_none() {
                    assert!(local.next().is_none());
                    continue;
                }
                for ip in addresses.iter().filter(|ip| ip.is_ipv4() == v4) {
                    assert_eq!(
                        local.next(),
                        Some((IpNet::from(*ip), RuleAction::Goto(PRIORITY)))
                    );
                }
                if v4 {
                    assert_eq!(
                        local.next(),
                        Some(("0.0.0.0/32".parse().unwrap(), RuleAction::Goto(PRIORITY)))
                    );
                }
                let halves = if v4 {
                    ["0.0.0.0/1", "128.0.0.0/1"]
                } else {
                    ["::/1", "8000::/1"]
                };
                for net in halves {
                    assert_eq!(
                        local.next(),
                        Some((net.parse().unwrap(), RuleAction::Goto(BYPASS_PRIORITY)))
                    );
                }
                assert!(local.next().is_none());
            }
        }
    }

    #[test]
    fn strict_route_unconfigured_family_blocks_default_and_preserves_local_routes() {
        let cfg = Config {
            auto_route: true,
            strict_route: true,
            ..Config::default()
        };
        let ops = plan_family_ops_for(&cfg, false, &[], None, &[], &[], false, None);
        assert!(ops.iter().any(|op| matches!(
            op,
            PlannedOp::Route(RouteSpec {
                table: TABLE_ID,
                dst: None,
                kind: RouteKind::Unreachable,
                ..
            })
        )));
        assert!(ops.iter().any(|op| matches!(
            op,
            PlannedOp::Rule(RuleSpec {
                priority: SUPPRESS_PREFIXLEN_PRIORITY,
                suppress_prefixlen: Some(0),
                action: RuleAction::Lookup(RT_TABLE_MAIN),
                ..
            })
        )));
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

    #[test]
    fn android_root_tun_uses_nop_goto_local_network_and_masked_fwmark() {
        let cfg = Config {
            auto_route: true,
            routing_mark: 2026,
            exclude_interface: vec!["wlan0".into()],
            route_exclude_address: vec!["10.0.0.0/8".into()],
            ..Config::default()
        };
        let excluded: Vec<IpNet> = vec!["10.0.0.0/8".parse().unwrap()];
        let ops = plan_family_ops_for(
            &cfg,
            true,
            &[],
            Some(9),
            &excluded,
            &[(1000, 1000)],
            true,
            Some(97),
        );
        let rules: Vec<&RuleSpec> = ops
            .iter()
            .filter_map(|op| match op {
                PlannedOp::Rule(r) => Some(r),
                _ => None,
            })
            .collect();
        let (val, mask) = calibox_transport::net::android_fwmark(cfg.routing_mark);
        assert!(
            rules
                .iter()
                .any(|r| { r.priority == BYPASS_PRIORITY && r.action == RuleAction::Nop })
        );
        assert!(rules.iter().any(|r| {
            r.priority == EXCLUDE_ADDR_PRIORITY
                && r.dst == Some("10.0.0.0/8".parse().unwrap())
                && r.action == RuleAction::Goto(BYPASS_PRIORITY)
        }));
        assert!(rules.iter().any(|r| {
            r.priority == EXCLUDE_IFACE_PRIORITY
                && r.iifname.as_deref() == Some("wlan0")
                && r.action == RuleAction::Goto(BYPASS_PRIORITY)
        }));
        assert!(rules.iter().any(|r| {
            r.priority == EXCLUDE_UID_PRIORITY
                && r.uid_range == Some((1000, 1000))
                && r.action == RuleAction::Goto(BYPASS_PRIORITY)
        }));
        assert!(rules.iter().any(|r| {
            r.priority == SUPPRESS_PREFIXLEN_PRIORITY
                && r.suppress_prefixlen == Some(0)
                && r.action == RuleAction::Lookup(97)
        }));
        assert!(rules.iter().any(|r| {
            r.priority == PRIORITY
                && r.invert
                && r.fwmark == Some((val, Some(mask)))
                && r.action == RuleAction::Lookup(TABLE_ID)
        }));
    }

    #[test]
    fn tun_dns_peers_picks_non_excluded_peers_for_v4_and_v6() {
        let desktop_addrs: Vec<IpNet> = vec![
            "172.17.20.101/24".parse().unwrap(),
            "fd7a:3c91:8b42:1:5e83:a1ff:fe2b:90c4/64".parse().unwrap(),
        ];
        let desktop_excl: Vec<IpNet> = vec![
            "172.17.0.0/24".parse().unwrap(),
            "fd7a:3c91:8b42:1::/64".parse().unwrap(),
        ];
        assert_eq!(
            tun_dns_peers(&desktop_addrs, &desktop_excl),
            vec!["172.17.20.102".parse::<IpAddr>().unwrap()]
        );

        let host_addrs: Vec<IpNet> = vec![
            "172.19.0.1/32".parse().unwrap(),
            "fd00:19::1/128".parse().unwrap(),
        ];
        assert_eq!(
            tun_dns_peers(&host_addrs, &[]),
            vec![
                "172.19.0.2".parse::<IpAddr>().unwrap(),
                "fd00:19::2".parse::<IpAddr>().unwrap(),
            ]
        );

        let p2p_addrs: Vec<IpNet> = vec![
            "172.19.0.1/30".parse().unwrap(),
            "fdfe:dcba:9876::1/126".parse().unwrap(),
        ];
        assert_eq!(
            tun_dns_peers(&p2p_addrs, &[]),
            vec![
                "172.19.0.2".parse::<IpAddr>().unwrap(),
                "fdfe:dcba:9876::2".parse::<IpAddr>().unwrap(),
            ]
        );
    }

    #[test]
    fn resolv_conf_stub_detection() {
        assert!(resolv_conf_uses_resolved_stub(
            "# Generated by NetworkManager\nnameserver 127.0.0.53\noptions edns0 trust-ad\n"
        ));
        assert!(resolv_conf_uses_resolved_stub("nameserver 127.0.0.54\n"));
        assert!(!resolv_conf_uses_resolved_stub(
            "# nameserver 127.0.0.53\nnameserver 1.1.1.1\n"
        ));
        assert!(!resolv_conf_uses_resolved_stub(""));
    }

    #[test]
    fn family_ops_auto_route_lan_omits_suppress_prefixlen_rule() {
        let cfg = Config {
            auto_route: true,
            auto_route_lan: true,
            dns_hijack: true,
            routing_mark: 2026,
            exclude_interface: vec!["wlan0".into()],
            exclude_uid: vec![1000],
            route_exclude_address: vec!["172.31.0.1/32".into(), "fd25:a07c:6a30::1/128".into()],
            ..Config::default()
        };
        let excluded: Vec<IpNet> = cfg
            .route_exclude_address
            .iter()
            .map(|s| s.parse().unwrap())
            .collect();
        for android in [false, true] {
            for v4 in [true, false] {
                let ops = plan_family_ops_for(
                    &cfg,
                    v4,
                    &[],
                    Some(7),
                    &excluded,
                    &[(1000, 1000)],
                    android,
                    android.then_some(97),
                );
                let rules: Vec<&RuleSpec> = ops
                    .iter()
                    .filter_map(|op| match op {
                        PlannedOp::Rule(r) => Some(r),
                        PlannedOp::RuleWithFallback(r, _) => Some(r),
                        PlannedOp::Route(_) => None,
                    })
                    .collect();
                assert!(
                    !rules.iter().any(|r| r.suppress_prefixlen.is_some()),
                    "unexpected suppress_prefixlen rule (android={android}, v4={v4}): {rules:?}"
                );
                assert!(
                    !rules
                        .iter()
                        .any(|r| r.priority == SUPPRESS_PREFIXLEN_PRIORITY),
                    "unexpected priority 8798 rule (android={android}, v4={v4}): {rules:?}"
                );
                assert!(
                    rules
                        .iter()
                        .any(|r| r.priority == PRIORITY && r.action == RuleAction::Lookup(TABLE_ID)),
                    "missing catch-all TUN rule (android={android}, v4={v4}): {rules:?}"
                );
                assert!(rules.iter().any(|r| r.iifname.as_deref() == Some("wlan0")));
                assert!(rules.iter().any(|r| r.uid_range == Some((1000, 1000))));
                let gw: IpNet = if v4 {
                    "172.31.0.1/32".parse().unwrap()
                } else {
                    "fd25:a07c:6a30::1/128".parse().unwrap()
                };
                if android {
                    assert!(rules.iter().any(|r| {
                        r.priority == EXCLUDE_ADDR_PRIORITY
                            && r.dst == Some(gw)
                            && r.action == RuleAction::Goto(BYPASS_PRIORITY)
                    }));
                } else {
                    assert!(ops.iter().any(|op| matches!(
                        op,
                        PlannedOp::Route(RouteSpec {
                            table: TABLE_ID,
                            dst: Some(d),
                            kind: RouteKind::Throw,
                            ..
                        }) if *d == gw
                    )));
                }
            }
        }

        let addrs: Vec<IpNet> = vec![
            "172.19.0.1/24".parse().unwrap(),
            "fd00:19::1/64".parse().unwrap(),
        ];
        let alone = Config {
            auto_route_lan: true,
            ..Config::default()
        };
        assert!(validate(&alone, &addrs).is_err());

        let with_auto_route = Config {
            auto_route: true,
            auto_route_lan: true,
            route_exclude_address: vec!["172.31.0.1/32".into(), "fd25:a07c:6a30::1/128".into()],
            ..Config::default()
        };
        assert!(validate(&with_auto_route, &addrs).is_ok());

        let with_auto_redirect = Config {
            auto_redirect: true,
            auto_route_lan: true,
            route_exclude_address: vec!["172.31.0.1/32".into()],
            ..Config::default()
        };
        assert!(validate(&with_auto_redirect, &addrs).is_ok());
    }
}
