use std::collections::{HashMap, HashSet};

use anyhow::{Context, Result, ensure};
use serde::Deserialize;
use serde_json::Value;

use crate::{Config, Inbound, Node, ResolvedPerf, SimdMode, Tun};

pub(crate) fn validate_interface_name(name: &str) -> Result<()> {
    ensure!(
        !name.is_empty() && name.trim() == name && !name.contains('\0') && !name.contains('/'),
        "invalid interface-name '{name}'"
    );
    #[cfg(unix)]
    ensure!(
        name.len() < 16,
        "interface-name '{name}' exceeds 15 bytes (IFNAMSIZ - 1)"
    );
    #[cfg(not(unix))]
    ensure!(name.len() <= 255, "interface-name '{name}' is too long");
    Ok(())
}

/// Client-facing proxy listeners. Server protocols and tproxy keep their configured address.
fn is_local_proxy(inbound: &Inbound) -> bool {
    matches!(
        inbound.node.kind.as_str(),
        "http" | "https" | "socks5" | "mixed"
    )
}

impl Config {
    /// Whether any HTTP, SOCKS5 or mixed inbound is reachable from other machines.
    /// `None` when there is no such inbound.
    pub fn allow_lan(&self) -> Option<bool> {
        let mut found = None;
        for inbound in self.inbounds.iter().filter(|i| is_local_proxy(i)) {
            found = Some(found == Some(true) || !inbound.listen.ip().is_loopback());
        }
        found
    }

    /// Moves HTTP, SOCKS5 and mixed inbounds between loopback and all interfaces, keeping the
    /// port and address family. An inbound already bound to a specific LAN address stays there
    /// when `allow` is true.
    pub fn set_allow_lan(&mut self, allow: bool) {
        use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
        for inbound in self.inbounds.iter_mut().filter(|i| is_local_proxy(i)) {
            let ip = inbound.listen.ip();
            if allow != ip.is_loopback() {
                continue;
            }
            inbound.listen.set_ip(match (ip, allow) {
                (IpAddr::V4(_), true) => Ipv4Addr::UNSPECIFIED.into(),
                (IpAddr::V4(_), false) => Ipv4Addr::LOCALHOST.into(),
                (IpAddr::V6(_), true) => Ipv6Addr::UNSPECIFIED.into(),
                (IpAddr::V6(_), false) => Ipv6Addr::LOCALHOST.into(),
            });
        }
    }

    pub fn validate(&self) -> Result<()> {
        ensure!(
            !self.inbounds.is_empty() && !self.route.is_empty(),
            "inbounds and route required"
        );
        let mut names = HashSet::new();
        let mut tcp_addresses: Vec<(Option<&str>, std::net::IpAddr, u16, u16)> = Vec::new();
        let mut udp_addresses: Vec<(Option<&str>, std::net::IpAddr, u16, u16)> = Vec::new();
        self.dns.validate_mode()?;
        self.perf.validate()?;
        let global_perf = self.perf.resolve();
        self.sniffer.validate()?;
        self.mitm.validate()?;
        self.capture.validate()?;
        if self.dns.enable {
            ensure!(self.dns.listen.port() != 0, "DNS port must be nonzero");
            tcp_addresses.push((
                None,
                self.dns.listen.ip(),
                self.dns.listen.port(),
                self.dns.listen.port(),
            ));
            udp_addresses.push((
                None,
                self.dns.listen.ip(),
                self.dns.listen.port(),
                self.dns.listen.port(),
            ));
        }
        for i in &self.inbounds {
            if let Some(iface) = &i.node.interface_name {
                validate_interface_name(iface)?;
            }
            ensure!(
                i.node.bind_address.is_none(),
                "bind-address is outbound-only; set the inbound bind IP in listen"
            );
            ensure!(
                !i.node.name.trim().is_empty() && (i.extra || names.insert(&i.node.name)),
                "duplicate or empty inbound"
            );
            ensure!(
                i.listen.port() != 0,
                "conflicting listen address {}",
                i.listen
            );
            let iface = i.node.interface_name.as_deref();
            let (uses_tcp, uses_udp) = inbound_transports(i);
            if uses_tcp {
                ensure!(
                    reserve_port_range(
                        &mut tcp_addresses,
                        iface,
                        i.listen.ip(),
                        i.listen.port(),
                        i.listen.port()
                    ),
                    "conflicting listen address {}",
                    i.listen
                );
            }
            if uses_udp {
                ensure!(
                    reserve_port_range(
                        &mut udp_addresses,
                        iface,
                        i.listen.ip(),
                        i.listen.port(),
                        i.listen.port()
                    ),
                    "conflicting listen address {}",
                    i.listen
                );
            }
            if let Some(spec) = i.node.hop_ports() {
                for (first, last) in parse_hop_port_ranges(spec)? {
                    let listen_port = i.listen.port();
                    if first <= listen_port && listen_port <= last {
                        if first < listen_port {
                            ensure!(
                                reserve_port_range(
                                    &mut udp_addresses,
                                    iface,
                                    i.listen.ip(),
                                    first,
                                    listen_port - 1
                                ),
                                "conflicting listen address {} (hop-ports)",
                                i.listen
                            );
                        }
                        if listen_port < last {
                            ensure!(
                                reserve_port_range(
                                    &mut udp_addresses,
                                    iface,
                                    i.listen.ip(),
                                    listen_port + 1,
                                    last
                                ),
                                "conflicting listen address {} (hop-ports)",
                                i.listen
                            );
                        }
                    } else {
                        ensure!(
                            reserve_port_range(
                                &mut udp_addresses,
                                iface,
                                i.listen.ip(),
                                first,
                                last
                            ),
                            "conflicting listen address {} (hop-ports)",
                            i.listen
                        );
                    }
                }
            }
        }
        for o in &self.outbounds {
            if let Some(iface) = &o.interface_name {
                validate_interface_name(iface)?;
            }
            if let Some(mark) = o.routing_mark {
                ensure!(
                    (1..=i32::MAX as u32).contains(&mark),
                    "invalid outbound routing-mark {mark}"
                );
            }
            if o.kind == "reject" {
                ensure!(
                    o.interface_name.is_none()
                        && o.bind_address.is_none()
                        && o.routing_mark.is_none(),
                    "reject outbound {} cannot configure interface-name, bind-address, or routing-mark",
                    o.name
                );
            }
        }
        if self.api.enable {
            let api = self.api.listen;
            ensure!(
                api.port() != 0
                    && reserve_port_range(
                        &mut tcp_addresses,
                        None,
                        api.ip(),
                        api.port(),
                        api.port()
                    ),
                "invalid API listen address"
            );
            ensure!(
                api.ip().is_loopback()
                    || self
                        .api
                        .secret
                        .as_ref()
                        .is_some_and(|s| !s.trim().is_empty()),
                "non-loopback API requires secret"
            );
        }
        if let Some(tun) = &self.proxy.tun {
            self.inbound(&tun.inbound)?;
        }
        validate_adtp_ftcp_tun_conflicts(self.proxy.tun.as_ref(), &self.inbounds, &self.outbounds)?;
        validate_adtp_node_perf(&global_perf, &self.inbounds, &self.outbounds)?;
        if let Some(system) = &self.proxy.system_proxy {
            let listener = self.inbound(&system.inbound)?;
            ensure!(
                matches!(listener.node.kind.as_str(), "http" | "socks5" | "mixed"),
                "system-proxy requires HTTP, SOCKS5 or mixed"
            );
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, Deserialize)]
#[serde(rename_all = "kebab-case")]
enum AdtpNodePerfProfile {
    LowMemory,
    Balanced,
    MaxThroughput,
}

#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields, rename_all = "kebab-case")]
struct AdtpPerfWire {
    profile: Option<AdtpNodePerfProfile>,
    gf256_fec: Option<SimdMode>,
    checksum: Option<SimdMode>,
    conn_window: Option<usize>,
    stream_window: Option<usize>,
    fec_max_window: Option<u8>,
    replay_window_packets: Option<usize>,
    slab_pool_bytes: Option<usize>,
}

fn adtp_profile_defaults(profile: AdtpNodePerfProfile) -> (usize, usize, u8, usize, usize) {
    match profile {
        AdtpNodePerfProfile::LowMemory => (1024 * 1024, 256 * 1024, 16, 512, 512 * 1024),
        AdtpNodePerfProfile::Balanced => (4 * 1024 * 1024, 1024 * 1024, 32, 2048, 2 * 1024 * 1024),
        AdtpNodePerfProfile::MaxThroughput => {
            (16 * 1024 * 1024, 4 * 1024 * 1024, 64, 4096, 8 * 1024 * 1024)
        }
    }
}

fn validate_adtp_node_perf(
    global_perf: &ResolvedPerf,
    inbounds: &[Inbound],
    outbounds: &[Node],
) -> Result<()> {
    let adtp_nodes = inbounds
        .iter()
        .map(|i| ("inbound", &i.node))
        .chain(outbounds.iter().map(|o| ("outbound", o)));
    for (role, node) in adtp_nodes {
        if node.adtp_transport_type().is_none() {
            continue;
        }
        let Some(tcfg) = node
            .option("transport")
            .and_then(Value::as_object)
            .and_then(|t| t.get("config"))
            .and_then(Value::as_object)
        else {
            continue;
        };
        let Some(perf_val) = tcfg.get("perf") else {
            continue;
        };
        if perf_val.is_null() {
            continue;
        }
        ensure!(
            perf_val.is_object(),
            "{role} {}: transport.config.perf must be an object",
            node.name
        );
        let wire: AdtpPerfWire = serde_json::from_value(perf_val.clone()).with_context(|| {
            format!(
                "{role} {}: invalid transport.config.perf configuration",
                node.name
            )
        })?;
        // Ensure `gf256_fec` and `checksum` are kept validated by serde deserialization.
        let _ = (wire.gf256_fec, wire.checksum);

        let (base_conn, base_stream, base_fec, base_replay, base_slab) = match wire.profile {
            Some(profile) => adtp_profile_defaults(profile),
            None => (
                global_perf.adtp_conn_window_bytes,
                global_perf.adtp_stream_window_bytes,
                global_perf.adtp_fec_max_window,
                global_perf.adtp_replay_window,
                global_perf.adtp_slab_pool_bytes,
            ),
        };
        let conn_window = wire.conn_window.unwrap_or(base_conn);
        let stream_window = wire.stream_window.unwrap_or(base_stream);
        let fec_max_window = wire.fec_max_window.unwrap_or(base_fec);
        let replay_window_packets = wire.replay_window_packets.unwrap_or(base_replay);
        let slab_pool_bytes = wire.slab_pool_bytes.unwrap_or(base_slab);

        ensure!(
            conn_window >= 64 * 1024,
            "{role} {}: transport.config.perf.conn-window must be at least 65536",
            node.name
        );
        ensure!(
            stream_window >= 16 * 1024,
            "{role} {}: transport.config.perf.stream-window must be at least 16384",
            node.name
        );
        ensure!(
            stream_window <= conn_window,
            "{role} {}: transport.config.perf.stream-window ({stream_window}) cannot exceed conn-window ({conn_window})",
            node.name
        );
        ensure!(
            (1..=64).contains(&fec_max_window),
            "{role} {}: transport.config.perf.fec-max-window must be in 1..=64",
            node.name
        );
        ensure!(
            replay_window_packets >= 64,
            "{role} {}: transport.config.perf.replay-window-packets must be at least 64",
            node.name
        );
        ensure!(
            slab_pool_bytes > 0,
            "{role} {}: transport.config.perf.slab-pool-bytes must be greater than 0",
            node.name
        );
    }
    Ok(())
}

fn parse_cidr(raw: &str) -> Option<(std::net::IpAddr, u8)> {
    let (addr_str, prefix_str) = raw.trim().split_once('/')?;
    let addr: std::net::IpAddr = addr_str.trim().parse().ok()?;
    let prefix: u8 = prefix_str.trim().parse().ok()?;
    let max = if addr.is_ipv4() { 32 } else { 128 };
    (prefix <= max).then_some((addr, prefix))
}

fn canonicalize_cidr(cidr: (std::net::IpAddr, u8)) -> (std::net::IpAddr, u8) {
    match cidr {
        (std::net::IpAddr::V6(v6), prefix) if prefix >= 96 => match v6.to_ipv4_mapped() {
            Some(v4) => (std::net::IpAddr::V4(v4), prefix - 96),
            None => (std::net::IpAddr::V6(v6), prefix),
        },
        other => other,
    }
}

fn cidrs_overlap(a: (std::net::IpAddr, u8), b: (std::net::IpAddr, u8)) -> bool {
    let a = canonicalize_cidr(a);
    let b = canonicalize_cidr(b);
    match (a.0, b.0) {
        (std::net::IpAddr::V4(ip_a), std::net::IpAddr::V4(ip_b)) => {
            let prefix = a.1.min(b.1);
            if prefix == 0 {
                return true;
            }
            let mask = u32::MAX << (32 - prefix);
            (u32::from(ip_a) & mask) == (u32::from(ip_b) & mask)
        }
        (std::net::IpAddr::V6(ip_a), std::net::IpAddr::V6(ip_b)) => {
            let prefix = a.1.min(b.1);
            if prefix == 0 {
                return true;
            }
            let mask = u128::MAX << (128 - prefix);
            (u128::from(ip_a) & mask) == (u128::from(ip_b) & mask)
        }
        _ => false,
    }
}

fn validate_adtp_ftcp_tun_conflicts(
    tun: Option<&Tun>,
    inbounds: &[Inbound],
    outbounds: &[Node],
) -> Result<()> {
    let tun_cidrs: Vec<(&str, (std::net::IpAddr, u8))> = tun
        .map(|t| {
            t.options
                .addresses
                .iter()
                .filter_map(|s| Some((s.as_str(), parse_cidr(s)?)))
                .collect()
        })
        .unwrap_or_default();
    let mut seen_names: HashMap<&str, (&'static str, &str)> = HashMap::new();
    let mut seen_cidrs: Vec<(&'static str, &str, &str, (std::net::IpAddr, u8))> = Vec::new();

    let adtp_nodes = inbounds
        .iter()
        .map(|i| ("inbound", &i.node))
        .chain(outbounds.iter().map(|o| ("outbound", o)));
    for (role, node) in adtp_nodes {
        if node.adtp_transport_type() != Some("adtp-ftcp-tun") {
            continue;
        }
        let Some(tcfg) = node
            .option("transport")
            .and_then(Value::as_object)
            .and_then(|t| t.get("config"))
            .and_then(Value::as_object)
        else {
            continue;
        };
        if let Some(val) = tcfg.get("tun-name")
            && !val.is_null()
        {
            let tun_name = val.as_str().with_context(|| {
                format!(
                    "{role} {}: adtp-ftcp-tun tun-name must be a string",
                    node.name
                )
            })?;
            if !tun_name.is_empty() {
                if let Some(tun) = tun {
                    ensure!(
                        tun_name != tun.options.device,
                        "{role} {}: adtp-ftcp-tun tun-name {tun_name:?} conflicts with proxy.tun device {:?}",
                        node.name,
                        tun.options.device
                    );
                }
                if let Some((other_role, other_name)) =
                    seen_names.insert(tun_name, (role, node.name.as_str()))
                {
                    anyhow::bail!(
                        "{role} {}: adtp-ftcp-tun tun-name {tun_name:?} duplicates {other_role} {other_name}",
                        node.name
                    );
                }
            }
        }
        if let Some(val) = tcfg.get("tun-ip")
            && !val.is_null()
        {
            let tun_ip_raw = val.as_str().with_context(|| {
                format!(
                    "{role} {}: adtp-ftcp-tun tun-ip must be a CIDR string",
                    node.name
                )
            })?;
            let adtp_cidr = parse_cidr(tun_ip_raw).with_context(|| {
                format!(
                    "{role} {}: invalid adtp-ftcp-tun tun-ip {tun_ip_raw:?} (expected 'IP/prefix' CIDR)",
                    node.name
                )
            })?;
            for &(tun_addr_raw, tun_cidr) in &tun_cidrs {
                ensure!(
                    !cidrs_overlap(adtp_cidr, tun_cidr),
                    "{role} {}: adtp-ftcp-tun tun-ip {tun_ip_raw:?} overlaps proxy.tun address {tun_addr_raw:?}",
                    node.name
                );
            }
            for &(other_role, other_name, other_raw, other_cidr) in &seen_cidrs {
                ensure!(
                    !cidrs_overlap(adtp_cidr, other_cidr),
                    "{role} {}: adtp-ftcp-tun tun-ip {tun_ip_raw:?} overlaps {other_role} {other_name} tun-ip {other_raw:?}",
                    node.name
                );
            }
            seen_cidrs.push((role, node.name.as_str(), tun_ip_raw, adtp_cidr));
        }
    }
    Ok(())
}

fn ips_collide(a: std::net::IpAddr, b: std::net::IpAddr) -> bool {
    let a = a.to_canonical();
    let b = b.to_canonical();
    if a == b {
        return true;
    }
    match (a, b) {
        (std::net::IpAddr::V4(x), std::net::IpAddr::V4(y)) => {
            x.is_unspecified() || y.is_unspecified()
        }
        (std::net::IpAddr::V6(x), std::net::IpAddr::V6(y)) => {
            x.is_unspecified() || y.is_unspecified()
        }
        (std::net::IpAddr::V6(v6), std::net::IpAddr::V4(_))
        | (std::net::IpAddr::V4(_), std::net::IpAddr::V6(v6)) => v6.is_unspecified(),
    }
}

fn interfaces_collide(a: Option<&str>, b: Option<&str>) -> bool {
    match (a, b) {
        (Some(x), Some(y)) => x == y,
        _ => true,
    }
}

fn reserve_port_range<'a>(
    existing: &mut Vec<(Option<&'a str>, std::net::IpAddr, u16, u16)>,
    iface: Option<&'a str>,
    ip: std::net::IpAddr,
    first: u16,
    last: u16,
) -> bool {
    if existing
        .iter()
        .any(|&(other_iface, other_ip, other_first, other_last)| {
            first <= other_last
                && other_first <= last
                && interfaces_collide(iface, other_iface)
                && ips_collide(ip, other_ip)
        })
    {
        return false;
    }
    existing.push((iface, ip, first, last));
    true
}

fn parse_hop_port_ranges(spec: &str) -> Result<Vec<(u16, u16)>> {
    let mut ranges = Vec::new();
    for item in spec.split(',') {
        let (first, last) = item.split_once('-').unwrap_or((item, item));
        let first: u16 = first.trim().parse().context("invalid HY2 hop port")?;
        let last: u16 = last.trim().parse().context("invalid HY2 hop port")?;
        ensure!(first != 0 && first <= last, "invalid HY2 hop port range");
        ranges.push((first, last));
    }
    ranges.sort_unstable();
    for pair in ranges.windows(2) {
        ensure!(pair[0].1 < pair[1].0, "overlapping HY2 hop port ranges");
    }
    Ok(ranges)
}

fn inbound_transports(inbound: &Inbound) -> (bool, bool) {
    match inbound.node.adtp_transport_type() {
        Some("adtp-udp") => return (false, true),
        Some("adtp-udp-obfs") => return (false, true),
        Some("adtp-udp-quic") => return (false, true),
        Some("adtp-ftcp-driver") => return (true, true),
        Some("adtp-ftcp-tun" | "adtp-ftcp-raw") => return (true, false),
        _ => {}
    }
    match inbound.node.kind.as_str() {
        "hy2" | "wireguard" => (false, true),
        "ss" | "ss2022" => (
            true,
            inbound
                .node
                .option("enable-udp")
                .and_then(Value::as_bool)
                .unwrap_or(true),
        ),
        "tproxy" => (
            inbound
                .node
                .option("enable-tcp")
                .and_then(Value::as_bool)
                .unwrap_or(true),
            inbound
                .node
                .option("enable-udp")
                .and_then(Value::as_bool)
                .unwrap_or(true),
        ),
        _ => (true, false),
    }
}
