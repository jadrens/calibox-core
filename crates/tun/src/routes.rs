//! Pure-kernel Linux/Android policy routing via `NETLINK_ROUTE` and native D-Bus `systemd-resolved` integration.
//! A partial installation unwinds deterministically in reverse order.
use crate::restore::Restore;
use crate::{
    Config,
    netlink::{
        NetlinkRoute, RT_TABLE_LOCAL, RT_TABLE_MAIN, RouteKind, RouteSpec, RuleAction, RuleSpec,
        if_index, resolve_table_id,
    },
};
use anyhow::{Context, Result, bail, ensure};
use ipnet::IpNet;
use std::{fs, io, net::IpAddr};

const TABLE_ID: u32 = 2026;
/// `all-tun` picks connections from other hosts before the local table does.
const INTERCEPT_PRIORITY: u32 = 8791;
/// `all-tun` moves the local table here from priority 0.
const LOCAL_PRIORITY: u32 = 8792;
const AUTO_REDIRECT_GUARD_PRIORITY: u32 = 8793;
const AUTO_REDIRECT_PRIORITY: u32 = 8794;
const EXCLUDE_ADDR_PRIORITY: u32 = 8795;
const EXCLUDE_IFACE_PRIORITY: u32 = 8796;
const EXCLUDE_UID_PRIORITY: u32 = 8797;
const SUPPRESS_PREFIXLEN_PRIORITY: u32 = 8798;
const TUN_GUARD_PRIORITY: u32 = 8799;
const PRIORITY: u32 = 8800;
const BYPASS_PRIORITY: u32 = 8801;

const RESERVED_PRIORITIES: &[u32] = &[
    INTERCEPT_PRIORITY,
    LOCAL_PRIORITY,
    AUTO_REDIRECT_GUARD_PRIORITY,
    AUTO_REDIRECT_PRIORITY,
    EXCLUDE_ADDR_PRIORITY,
    EXCLUDE_IFACE_PRIORITY,
    EXCLUDE_UID_PRIORITY,
    SUPPRESS_PREFIXLEN_PRIORITY,
    #[cfg(target_os = "linux")]
    TUN_GUARD_PRIORITY,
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
    let mut ranges =
        Vec::with_capacity(config.linux.exclude_uid.len() + config.linux.exclude_uid_range.len());
    for &uid in &config.linux.exclude_uid {
        ranges.push((uid, uid));
    }
    for entry in &config.linux.exclude_uid_range {
        let Some((start, end)) = entry.split_once(':').or_else(|| entry.split_once('-')) else {
            bail!("invalid linux.exclude-uid-range {entry:?} (expected start:end or start-end)");
        };
        let start: u32 = start
            .parse()
            .with_context(|| format!("invalid linux.exclude-uid-range start in {entry:?}"))?;
        let end: u32 = end
            .parse()
            .with_context(|| format!("invalid linux.exclude-uid-range end in {entry:?}"))?;
        ensure!(
            start <= end,
            "linux.exclude-uid-range start must be <= end in {entry:?}"
        );
        ranges.push((start, end));
    }
    ranges.sort_unstable();
    ranges.dedup();
    Ok(ranges)
}

pub(crate) fn validate(config: &Config, addresses: &[IpNet]) -> Result<()> {
    let policy_enabled = config.auto_route || config.linux.auto_redirect;
    if !config.auto_route {
        ensure!(!config.strict_route, "strict-route requires auto-route");
    }
    if !config.linux.auto_redirect {
        ensure!(
            config.linux.include_interface.is_empty(),
            "linux.include-interface requires linux.auto-redirect"
        );
    }
    if !policy_enabled {
        ensure!(
            !config.auto_route_lan,
            "auto-route-lan requires auto-route or linux.auto-redirect"
        );
        ensure!(
            config.route_exclude_address.is_empty(),
            "route-exclude-address requires auto-route or linux.auto-redirect"
        );
        ensure!(
            config.linux.exclude_interface.is_empty(),
            "linux.exclude-interface requires auto-route or linux.auto-redirect"
        );
        ensure!(
            config.linux.exclude_uid.is_empty() && config.linux.exclude_uid_range.is_empty(),
            "linux.exclude-uid requires auto-route or linux.auto-redirect"
        );
        return Ok(());
    }
    if config.auto_route {
        ensure!(!addresses.is_empty(), "auto-route requires TUN addresses");
    }
    ensure!(
        (1..=i32::MAX as u32).contains(&config.linux.routing_mark),
        "invalid TUN routing-mark"
    );
    if config.linux.auto_redirect || config.linux.route_mode == crate::RouteMode::AllTun {
        ensure!(
            (1..=i32::MAX as u32).contains(&config.linux.auto_redirect_input_mark),
            "invalid TUN auto-redirect-input-mark"
        );
        ensure!(
            config.linux.auto_redirect_input_mark != config.linux.routing_mark,
            "TUN auto-redirect-input-mark cannot equal routing-mark"
        );
    }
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
    for iface in &config.linux.exclude_interface {
        ensure!(
            valid_interface_name(iface),
            "invalid linux.exclude-interface name {iface:?}"
        );
        ensure!(
            unique_ifaces.insert(iface.as_str()),
            "duplicate linux.exclude-interface {iface:?}"
        );
    }
    let mut unique_included = std::collections::HashSet::new();
    for iface in &config.linux.include_interface {
        ensure!(
            valid_interface_name(iface),
            "invalid linux.include-interface name {iface:?}"
        );
        ensure!(
            unique_included.insert(iface.as_str()),
            "duplicate linux.include-interface {iface:?}"
        );
        ensure!(
            !unique_ifaces.contains(iface.as_str()),
            "interface {iface:?} cannot be in both linux.include-interface and linux.exclude-interface"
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
    /// Remove a rule of the system. The undo adds it again.
    RemoveRule(RuleSpec),
}

#[derive(Clone, Debug)]
enum UndoOp {
    Route(RouteSpec),
    Rule(RuleSpec),
    RestoreRule(RuleSpec),
}

impl UndoOp {
    fn apply(&self, nl: &NetlinkRoute) -> io::Result<()> {
        let (result, done) = match self {
            Self::Route(spec) => return nl.del_route(spec),
            Self::Rule(spec) => (nl.del_rule(spec), libc::ENOENT),
            Self::RestoreRule(spec) => (nl.add_rule(spec), libc::EEXIST),
        };
        match result {
            Err(error) if error.raw_os_error() == Some(done) => Ok(()),
            result => result,
        }
    }
}

fn local_rule(family: u8, priority: u32) -> RuleSpec {
    base_rule(family, priority, RuleAction::Lookup(RT_TABLE_LOCAL))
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
    addresses: &[IpNet],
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
    addresses: &[IpNet],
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
    if config.linux.route_mode == crate::RouteMode::AllTun && has_family && !android {
        // Only marked packets skip the local table, so ARP, neighbour discovery, multicast and
        // everything that the TUN writes back are delivered as before. There is always one rule
        // for the local table, even if this process dies halfway.
        let mut intercept = base_rule(family, INTERCEPT_PRIORITY, RuleAction::Lookup(TABLE_ID));
        intercept.fwmark = Some((config.linux.auto_redirect_input_mark, None));
        ops.push(PlannedOp::Rule(intercept));
        ops.push(PlannedOp::Rule(local_rule(family, LOCAL_PRIORITY)));
        ops.push(PlannedOp::RemoveRule(local_rule(family, 0)));
    }
    if config.linux.auto_redirect && has_family {
        let (fwmark_out, fwmark_in) = crate::effective_auto_redirect_marks(
            config.linux.routing_mark,
            config.linux.auto_redirect_input_mark,
            android,
        );
        if !android && !config.device.is_empty() {
            let mut reinjected = base_rule(
                family,
                AUTO_REDIRECT_GUARD_PRIORITY,
                RuleAction::Goto(BYPASS_PRIORITY),
            );
            reinjected.iifname = Some(config.device.clone());
            ops.push(PlannedOp::Rule(reinjected));
        }
        let mut marked_out = base_rule(
            family,
            AUTO_REDIRECT_GUARD_PRIORITY,
            RuleAction::Goto(BYPASS_PRIORITY),
        );
        marked_out.fwmark = Some(fwmark_out);
        ops.push(PlannedOp::Rule(marked_out));

        let mut marked_in = base_rule(family, AUTO_REDIRECT_PRIORITY, RuleAction::Lookup(TABLE_ID));
        marked_in.fwmark = Some(fwmark_in);
        ops.push(PlannedOp::Rule(marked_in));

        if config.dns_hijack {
            for peer in crate::tun_dns_peers(addresses, excluded)
                .into_iter()
                .filter(|ip| ip.is_ipv4() == v4)
            {
                let mut dns_dst =
                    base_rule(family, AUTO_REDIRECT_PRIORITY, RuleAction::Lookup(TABLE_ID));
                dns_dst.dst = Some(IpNet::from(peer));
                ops.push(PlannedOp::Rule(dns_dst));
            }
        }

        if !config.auto_route {
            // Ensure `Stack::System` / `Stack::Mixed` kernel relay sockets bound to TUN local
            // addresses (e.g. `172.19.0.1/32` or `fd00:19::1/128` with `SO_BINDTODEVICE` and
            // `SO_MARK = 0`) can route reply datagrams back into `TABLE_ID` (`default dev <tun>`).
            let tun_sources: std::collections::BTreeSet<_> = addresses
                .iter()
                .filter(|net| net.addr().is_ipv4() == v4)
                .map(|net| {
                    if net.prefix_len() == 0 {
                        IpNet::from(net.addr())
                    } else {
                        net.trunc()
                    }
                })
                .collect();
            for net in tun_sources {
                let mut relay_src =
                    base_rule(family, AUTO_REDIRECT_PRIORITY, RuleAction::Lookup(TABLE_ID));
                relay_src.iifname = Some("lo".into());
                relay_src.src = Some(net);
                ops.push(PlannedOp::Rule(relay_src));
            }
            return ops;
        }
    }
    if android && has_family {
        for &net in excluded.iter().filter(|net| net.addr().is_ipv4() == v4) {
            let mut r = base_rule(family, EXCLUDE_ADDR_PRIORITY, exclude_action);
            r.dst = Some(net);
            ops.push(PlannedOp::Rule(r));
        }
    }

    for iface in &config.linux.exclude_interface {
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
        let (val, mask) = calibox_transport::net::android_fwmark(config.linux.routing_mark);
        (val, Some(mask))
    } else {
        (config.linux.routing_mark, None)
    };

    // Honor specific (non-default) routes in `main` (LAN, Docker bridges, local SSH subnets)
    // before TUN selection while still routing `/0` traffic into the TUN table.
    // When built-in DNS hijack is active on non-Android Linux, use `not dport 53` so
    // unmarked LAN/ULA router `:53` queries skip `suppress_prefixlength 0` and enter `TABLE_ID`
    // at priority 8800 (explicit `route-exclude-address` `throw` routes and `fwmark`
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

    // Keep Android's masked mark and strict-route's unreachable family intact.
    let by_source = config.linux.route_mode == crate::RouteMode::Black;
    if android || !has_family || !v4 || !by_source {
        let mut catch_all = base_rule(family, PRIORITY, RuleAction::Lookup(TABLE_ID));
        catch_all.invert = true;
        catch_all.fwmark = Some(fwmark);
        ops.push(PlannedOp::Rule(catch_all));
    }
    if android || !has_family {
        return ops;
    }

    // Never feed packets injected by this TUN back into its own table.
    let mut reinjected = base_rule(
        family,
        TUN_GUARD_PRIORITY,
        RuleAction::Goto(BYPASS_PRIORITY),
    );
    reinjected.iifname = Some(config.device.clone());
    ops.push(PlannedOp::Rule(reinjected));

    // The other modes use the unmarked catch-all above for both families. In
    // contra-tun, the route output hook marks tracked replies and asks the
    // kernel to repeat the lookup.
    if !by_source {
        return ops;
    }

    // Multiple TUN addresses may belong to the same prefix. A /0 must not
    // turn every physical source into a TUN source.
    let sources: std::collections::BTreeSet<_> = addresses
        .iter()
        .filter(|net| net.addr().is_ipv4() == v4)
        .map(|net| {
            if net.prefix_len() == 0 {
                IpNet::from(net.addr())
            } else {
                net.trunc()
            }
        })
        .collect();
    let local = |priority, src, action| {
        let mut rule = base_rule(family, priority, action);
        rule.iifname = Some("lo".into());
        rule.src = Some(src);
        PlannedOp::Rule(rule)
    };

    // A resolver can bind a physical source even when the TUN owns DNS.
    // Match local queries before the host-reply bypass. IPv4 has already
    // checked the mark at 8799, IPv6 must still check it at 8800.
    let local_dns = |priority, action| {
        let mut dns = base_rule(family, priority, action);
        dns.iifname = Some("lo".into());
        dns.dport_range = Some((53, 53));
        PlannedOp::Rule(dns)
    };

    if v4 {
        // Inversion applies to a whole FIB rule. Check the mark separately
        // before selecting forwarded, unbound and TUN-sourced packets.
        let mut marked = base_rule(
            family,
            TUN_GUARD_PRIORITY,
            RuleAction::Goto(BYPASS_PRIORITY),
        );
        marked.fwmark = Some(fwmark);
        ops.push(PlannedOp::Rule(marked));

        let lookup = RuleAction::Lookup(TABLE_ID);
        let mut forwarded = base_rule(family, PRIORITY, lookup);
        forwarded.iifname = Some("lo".into());
        forwarded.invert = true;
        ops.push(PlannedOp::Rule(forwarded));
        // Undo runs in reverse. RTM_DELRULE for "not iif lo" can also
        // match "iif lo dport 53", so delete the specific rule first.
        if config.dns_hijack {
            ops.push(local_dns(PRIORITY, lookup));
        }
        ops.push(local(PRIORITY, IpNet::from(IpAddr::from([0; 4])), lookup));
        for net in sources {
            ops.push(local(PRIORITY, net, lookup));
        }
    } else {
        if config.dns_hijack {
            ops.push(local_dns(TUN_GUARD_PRIORITY, RuleAction::Goto(PRIORITY)));
        }
        // fib6 skips source prefixes until HAS_SADDR is set. Initial lookups
        // reach 8800 directly. Match TUN sources before the two bypass halves.
        for &net in &sources {
            ops.push(local(TUN_GUARD_PRIORITY, net, RuleAction::Goto(PRIORITY)));
        }
        for first in [0, 0x8000] {
            let net = IpNet::new_assert(IpAddr::from([first, 0, 0, 0, 0, 0, 0, 0]), 1);
            if !sources.contains(&net) {
                ops.push(local(
                    TUN_GUARD_PRIORITY,
                    net,
                    RuleAction::Goto(BYPASS_PRIORITY),
                ));
            }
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
    #[cfg(target_os = "linux")]
    nft: Option<crate::nft::ModeGuard>,
    // Dropped after `drop` has removed the rules.
    restore: Restore,
    undo: Vec<UndoOp>,
}

/// These interfaces drop packets from the internet when the route back goes through the TUN.
#[cfg(target_os = "linux")]
fn warn_strict_rp_filter(device: &str) {
    let read = |name: &str| {
        fs::read_to_string(format!("/proc/sys/net/ipv4/conf/{name}/rp_filter"))
            .ok()
            .and_then(|text| text.trim().parse::<u8>().ok())
            .unwrap_or(0)
    };
    let all = read("all");
    let strict: Vec<_> = fs::read_dir("/proc/sys/net/ipv4/conf")
        .into_iter()
        .flatten()
        .flatten()
        .filter_map(|entry| entry.file_name().into_string().ok())
        .filter(|name| !["all", "default", "lo", device].contains(&name.as_str()))
        .filter(|name| all.max(read(name)) == 1)
        .collect();
    if !strict.is_empty() {
        tracing::warn!(
            interfaces = ?strict,
            "strict rp_filter drops packets from the internet in this route-mode; set it to 2"
        );
    }
}

fn relax_tun_rp_filter(restore: &mut Restore, device: &str) {
    if !valid_interface_name(device) {
        return;
    }
    let Ok(all_val) = fs::read_to_string("/proc/sys/net/ipv4/conf/all/rp_filter") else {
        return;
    };
    let dev_path = format!("/proc/sys/net/ipv4/conf/{device}/rp_filter");
    // Linux computes effective rp_filter as max(conf.all.rp_filter, conf.<dev>.rp_filter).
    // When conf.all.rp_filter == 1 (strict), setting conf.<dev>.rp_filter = 2 upgrades to
    // RFC 3704 loose mode without modifying global host sysctls; when conf.all.rp_filter == 0,
    // setting conf.<dev>.rp_filter = 0 disables reverse-path filtering on the TUN device.
    let target = match all_val.trim() {
        "1" => "2",
        "0" => "0",
        _ => return,
    };
    if let Err(error) = restore.sysctl(dev_path, target) {
        tracing::debug!(%error, device, "cannot relax rp_filter");
    }
}

impl Routes {
    fn check_free(nl: &NetlinkRoute, family: u8) -> io::Result<()> {
        // An all-tun process that was killed left the local table at its own priority.
        let priorities = nl.rule_priorities(family)?;
        if priorities.contains(&LOCAL_PRIORITY) && !priorities.contains(&0) {
            nl.add_rule(&local_rule(family, 0))?;
        }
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
        addresses: &[IpNet],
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
        let mut port_rules_supported = true;
        for op in ops {
            match op {
                PlannedOp::Route(spec) => {
                    nl.add_route(&spec)?;
                    self.undo.push(UndoOp::Route(spec));
                }
                PlannedOp::Rule(spec) => {
                    if !port_rules_supported && spec.dport_range.is_some() {
                        continue;
                    }
                    nl.add_rule(&spec)?;
                    self.undo.push(UndoOp::Rule(spec));
                }
                PlannedOp::RemoveRule(spec) => match nl.del_rule(&spec) {
                    Ok(()) => self.undo.push(UndoOp::RestoreRule(spec)),
                    // The user moved the rule. Theirs comes after ours.
                    Err(err) if err.raw_os_error() == Some(libc::ENOENT) => {}
                    Err(err) => return Err(err),
                },
                PlannedOp::RuleWithFallback(primary, fallback) => match nl.add_rule(&primary) {
                    Ok(()) => self.undo.push(UndoOp::Rule(primary)),
                    Err(err) => {
                        tracing::warn!(
                            %err,
                            ?primary,
                            "kernel rejected port-based DNS FIB rule; falling back to plain suppress_prefixlength"
                        );
                        port_rules_supported = false;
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
        if !config.auto_route && !config.linux.auto_redirect {
            return Ok(routes);
        }
        let address_nets = config.validated_nets()?;
        if !config.auto_route && address_nets.is_empty() {
            return Ok(routes);
        }
        let excluded = config
            .route_exclude_address
            .iter()
            .map(|s| s.parse::<IpNet>())
            .collect::<Result<Vec<_>, _>>()?;
        let uid_ranges = parse_uid_ranges(config)?;
        let dev_ifindex = if_index(&config.device)
            .with_context(|| format!("resolve TUN interface index for {}", config.device))?;
        let nl = NetlinkRoute::open().context("open NETLINK_ROUTE socket for auto-route")?;

        // Install before changing the RPDB, and keep the hook until after
        // rollback. Never fall back to capturing all replies without conntrack.
        #[cfg(target_os = "linux")]
        {
            use crate::{RouteMode, nft::ModeGuard};
            routes.nft = match config.linux.route_mode {
                RouteMode::Black | RouteMode::White => None,
                RouteMode::ContraTun => {
                    Some(ModeGuard::contra(config, &address_nets).context(
                        "route-mode contra-tun requires an nftables route hook and nft_ct",
                    )?)
                }
                RouteMode::AllTun => {
                    for v4 in [true, false] {
                        if address_nets.iter().any(|net| net.addr().is_ipv4() == v4) {
                            routes.restore.forwarding(v4)?;
                        }
                    }
                    // Early demux attaches the socket of a service to its packets, and the kernel
                    // refuses to forward such packets to the TUN.
                    routes
                        .restore
                        .sysctl("/proc/sys/net/ipv4/ip_early_demux", "0")
                        .context("turn off ip_early_demux")?;
                    Some(
                        ModeGuard::all(config, &address_nets, &excluded)
                            .context("route-mode all-tun requires nftables, nft_ct and nft_fib")?,
                    )
                }
            };
        }
        if address_nets.iter().any(|net| net.addr().is_ipv4()) {
            if config.linux.auto_redirect || config.linux.route_mode == crate::RouteMode::AllTun {
                relax_tun_rp_filter(&mut routes.restore, &config.device);
            }
            #[cfg(target_os = "linux")]
            if config.linux.route_mode != crate::RouteMode::Black {
                warn_strict_rp_filter(&config.device);
            }
        }

        for v4 in [true, false] {
            let has_family = address_nets.iter().any(|net| net.addr().is_ipv4() == v4);
            if !has_family && (!config.auto_route || !config.strict_route) {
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
                &address_nets,
                has_family.then_some(dev_ifindex),
                &excluded,
                &uid_ranges,
            ) {
                if !has_family && !v4 && is_ipv6_unsupported_io_error(&err) {
                    for op in routes.undo.drain(undo_len..).rev() {
                        let _ = op.apply(&nl);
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
                config.auto_route || config.linux.auto_redirect,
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
                    if let Err(error) = op.apply(&nl) {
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
            linux: crate::LinuxOptions {
                routing_mark: 2026,
                ..Default::default()
            },
            ..Config::default()
        };
        for v4 in [true, false] {
            let ops = plan_family_ops_for(&cfg, v4, &[], Some(7), &[], &[], false, None);
            let rules: Vec<&RuleSpec> = ops
                .iter()
                .filter_map(|op| match op {
                    PlannedOp::Rule(r) | PlannedOp::RuleWithFallback(r, _) => Some(r),
                    PlannedOp::Route(_) | PlannedOp::RemoveRule(_) => None,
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
                    r.fwmark == Some((2026, None))
                        && if v4 {
                            r.priority == TUN_GUARD_PRIORITY
                                && !r.invert
                                && r.action == RuleAction::Goto(BYPASS_PRIORITY)
                        } else {
                            r.priority == PRIORITY
                                && r.invert
                                && r.action == RuleAction::Lookup(TABLE_ID)
                        }
                })
                .expect("missing routing mark check");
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
    fn linux_tun_selectors_cover_each_subnet_once_and_exclude_reinjection() {
        let cfg = Config {
            device: "utun3".into(),
            ..Config::default()
        };
        let addresses =
            ["172.19.0.1/24", "172.19.0.2/24", "fd00:19::1/64"].map(|net| net.parse().unwrap());
        for v4 in [true, false] {
            for (android, index) in [(true, Some(7)), (false, None), (false, Some(7))] {
                let ops = plan_family_ops_for(&cfg, v4, &addresses, index, &[], &[], android, None);
                let rules: Vec<_> = ops
                    .iter()
                    .filter_map(|op| match op {
                        PlannedOp::Rule(r) => Some(r),
                        _ => None,
                    })
                    .collect();
                if android || index.is_none() {
                    assert!(
                        rules
                            .iter()
                            .all(|r| r.priority != TUN_GUARD_PRIORITY && r.src.is_none())
                    );
                    continue;
                }
                assert!(rules.iter().any(|r| r.priority == TUN_GUARD_PRIORITY
                    && r.iifname.as_deref() == Some("utun3")
                    && !r.invert
                    && r.action == RuleAction::Goto(BYPASS_PRIORITY)));
                let local: Vec<_> = rules
                    .iter()
                    .filter_map(|r| {
                        r.src.map(|src| {
                            assert_eq!(r.iifname.as_deref(), Some("lo"));
                            (src.to_string(), r.action)
                        })
                    })
                    .collect();
                if v4 {
                    assert!(rules.iter().any(|r| r.priority == PRIORITY
                        && r.invert
                        && r.iifname.as_deref() == Some("lo")
                        && r.action == RuleAction::Lookup(TABLE_ID)));
                    assert!(
                        rules
                            .iter()
                            .all(|r| r.priority != PRIORITY || r.iifname.is_some())
                    );
                    assert_eq!(
                        local,
                        [
                            ("0.0.0.0/32".into(), RuleAction::Lookup(TABLE_ID)),
                            ("172.19.0.0/24".into(), RuleAction::Lookup(TABLE_ID)),
                        ]
                    );
                } else {
                    assert_eq!(
                        local,
                        [
                            ("fd00:19::/64".into(), RuleAction::Goto(PRIORITY)),
                            ("::/1".into(), RuleAction::Goto(BYPASS_PRIORITY)),
                            ("8000::/1".into(), RuleAction::Goto(BYPASS_PRIORITY)),
                        ]
                    );
                }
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
    fn all_tun_always_keeps_a_rule_for_the_local_table() {
        let cfg = Config {
            auto_route: true,
            linux: crate::LinuxOptions {
                route_mode: crate::RouteMode::AllTun,
                ..Default::default()
            },
            ..Config::default()
        };
        for v4 in [true, false] {
            let ops = plan_family_ops_for(&cfg, v4, &[], Some(7), &[], &[], false, None);
            let at = |wanted: &dyn Fn(&PlannedOp) -> bool| ops.iter().position(wanted).unwrap();
            let route = at(&|op| matches!(op, PlannedOp::Route(_)));
            let mark = Some((cfg.linux.auto_redirect_input_mark, None));
            let intercept = at(&|op| {
                matches!(op, PlannedOp::Rule(r)
                    if r.priority == INTERCEPT_PRIORITY && r.fwmark == mark)
            });
            let local = at(&|op| {
                matches!(op, PlannedOp::Rule(r) if r.priority == LOCAL_PRIORITY
                    && r.fwmark.is_none()
                    && r.action == RuleAction::Lookup(RT_TABLE_LOCAL))
            });
            let removed = at(&|op| matches!(op, PlannedOp::RemoveRule(r) if r.priority == 0));
            assert!(route < intercept && intercept < local && local < removed);
        }
        const { assert!(INTERCEPT_PRIORITY < LOCAL_PRIORITY) };
        const { assert!(LOCAL_PRIORITY < AUTO_REDIRECT_GUARD_PRIORITY) };
    }

    #[test]
    fn parses_uid_and_uid_ranges() {
        let cfg = Config {
            linux: crate::LinuxOptions {
                exclude_uid: vec![1000, 0],
                exclude_uid_range: vec!["2000:2010".into(), "3000-3005".into(), "0-0".into()],
                ..Default::default()
            },
            ..Config::default()
        };
        assert_eq!(
            parse_uid_ranges(&cfg).unwrap(),
            vec![(0, 0), (1000, 1000), (2000, 2010), (3000, 3005)]
        );
        let bad = Config {
            linux: crate::LinuxOptions {
                exclude_uid_range: vec!["200:100".into()],
                ..Default::default()
            },
            ..Config::default()
        };
        assert!(parse_uid_ranges(&bad).is_err());
    }

    #[test]
    fn android_root_tun_uses_nop_goto_local_network_and_masked_fwmark() {
        let cfg = Config {
            auto_route: true,
            linux: crate::LinuxOptions {
                routing_mark: 2026,
                exclude_interface: vec!["wlan0".into()],
                ..Default::default()
            },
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
        let (val, mask) = calibox_transport::net::android_fwmark(cfg.linux.routing_mark);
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
            linux: crate::LinuxOptions {
                routing_mark: 2026,
                exclude_uid: vec![1000],
                exclude_interface: vec!["wlan0".into()],
                ..Default::default()
            },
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
                        PlannedOp::Route(_) | PlannedOp::RemoveRule(_) => None,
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
                    "missing TUN rule (android={android}, v4={v4}): {rules:?}"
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
            linux: crate::LinuxOptions {
                auto_redirect: true,
                ..Default::default()
            },
            auto_route_lan: true,
            route_exclude_address: vec!["172.31.0.1/32".into()],
            ..Config::default()
        };
        assert!(validate(&with_auto_redirect, &addrs).is_ok());
    }

    #[test]
    fn auto_redirect_only_installs_input_mark_and_dns_peer_lookup_rules() {
        let addrs: Vec<IpNet> = vec![
            "172.19.0.1/32".parse().unwrap(),
            "fd00:19::1/128".parse().unwrap(),
        ];
        let excluded: Vec<IpNet> = vec!["198.51.100.1/32".parse().unwrap()];
        let cfg = Config {
            device: "calibox0".into(),
            auto_route: false,
            dns_hijack: true,
            linux: crate::LinuxOptions {
                auto_redirect: true,
                routing_mark: 2026,
                auto_redirect_input_mark: 0x2023,
                ..Default::default()
            },
            route_exclude_address: vec!["198.51.100.1/32".into()],
            ..Config::default()
        };
        assert!(validate(&cfg, &addrs).is_ok());

        for (v4, expected_dns_peer) in [(true, "172.19.0.2/32"), (false, "fd00:19::2/128")] {
            let ops = plan_family_ops_for(&cfg, v4, &addrs, Some(7), &excluded, &[], false, None);
            assert!(ops.iter().any(|op| matches!(
                op,
                PlannedOp::Route(RouteSpec {
                    table: TABLE_ID,
                    dst: None,
                    kind: RouteKind::UnicastDev(7),
                    ..
                })
            )));
            let rules: Vec<&RuleSpec> = ops
                .iter()
                .filter_map(|op| match op {
                    PlannedOp::Rule(r) => Some(r),
                    _ => None,
                })
                .collect();
            // auto-route catch-all rules at 8798..8800 must NOT be installed when auto_route == false.
            assert!(
                rules.iter().all(|r| r.priority != PRIORITY
                    && r.priority != SUPPRESS_PREFIXLEN_PRIORITY
                    && r.priority != TUN_GUARD_PRIORITY),
                "unexpected auto-route rules in auto-redirect-only mode: {rules:?}"
            );
            assert!(rules.iter().any(|r| {
                r.priority == AUTO_REDIRECT_GUARD_PRIORITY
                    && r.iifname.as_deref() == Some("calibox0")
                    && r.action == RuleAction::Goto(BYPASS_PRIORITY)
            }));
            assert!(rules.iter().any(|r| {
                r.priority == AUTO_REDIRECT_GUARD_PRIORITY
                    && r.fwmark == Some((2026, None))
                    && r.action == RuleAction::Goto(BYPASS_PRIORITY)
            }));
            assert!(rules.iter().any(|r| {
                r.priority == AUTO_REDIRECT_PRIORITY
                    && r.fwmark == Some((0x2023, None))
                    && r.action == RuleAction::Lookup(TABLE_ID)
            }));
            let expected_net: IpNet = expected_dns_peer.parse().unwrap();
            assert!(rules.iter().any(|r| {
                r.priority == AUTO_REDIRECT_PRIORITY
                    && r.dst == Some(expected_net)
                    && r.action == RuleAction::Lookup(TABLE_ID)
            }));
            let expected_tun_src: IpNet = if v4 {
                "172.19.0.1/32".parse().unwrap()
            } else {
                "fd00:19::1/128".parse().unwrap()
            };
            assert!(rules.iter().any(|r| {
                r.priority == AUTO_REDIRECT_PRIORITY
                    && r.iifname.as_deref() == Some("lo")
                    && r.src == Some(expected_tun_src)
                    && r.action == RuleAction::Lookup(TABLE_ID)
            }));
        }

        let colliding = Config {
            linux: crate::LinuxOptions {
                auto_redirect_input_mark: 2026,
                ..Default::default()
            },
            ..cfg.clone()
        };
        assert!(validate(&colliding, &addrs).is_err());

        let zero_mark = Config {
            linux: crate::LinuxOptions {
                auto_redirect_input_mark: 0,
                ..Default::default()
            },
            ..cfg
        };
        assert!(validate(&zero_mark, &addrs).is_err());
    }
}
