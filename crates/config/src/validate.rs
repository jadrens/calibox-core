use std::collections::HashSet;

use anyhow::{Context, Result, ensure};
use calibox_transport::{
    ftcp::{FtcpMode, FtcpModes},
    privilege::Capabilities,
};
use serde::Deserialize;
use serde_json::Value;

use crate::{Config, Inbound, Node, ResolvedPerf, Role, SimdMode};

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
    inbound.node.protocol().is_some_and(|p| p.local_proxy)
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
        self.dns.validate_mode()?;
        self.perf.validate()?;
        self.stats.validate()?;
        let global_perf = self.perf.resolve();
        self.sniffer.validate()?;
        self.mitm.validate()?;
        self.capture.validate()?;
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
            i.node
                .validate_ftcp_modes(true)
                .with_context(|| format!("inbound {}", i.node.name))?;
            i.node
                .validate_tsubasa(true)
                .with_context(|| format!("inbound {}", i.node.name))?;
        }
        self.reserve_ports()?;
        for o in &self.outbounds {
            if let Some(iface) = &o.interface_name {
                validate_interface_name(iface)?;
            }
            o.validate_ftcp_modes(false)
                .with_context(|| format!("outbound {}", o.name))?;
            o.validate_tsubasa(false)
                .with_context(|| format!("outbound {}", o.name))?;
            if let Some(mark) = o.routing_mark {
                ensure!(
                    (1..=i32::MAX as u32).contains(&mark),
                    "invalid outbound routing-mark {mark}"
                );
            }
            if o.role() == Role::Reject {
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
        self.ftcp_tun_conflicts()?;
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

    /// Fails if two listeners need the same port. Returns the reserved port map.
    fn reserve_ports(&self) -> Result<PortTracker> {
        let mut ports = PortTracker::default();
        if self.dns.enable {
            ensure!(self.dns.listen.port() != 0, "DNS port must be nonzero");
            let _ = ports.try_reserve(
                None,
                self.dns.listen.ip(),
                true,
                true,
                self.dns.listen.port(),
            );
        }
        for i in &self.inbounds {
            match ports.try_reserve_inbound(i)? {
                Ok(()) => {}
                Err(InboundPortConflict::Listen) => {
                    anyhow::bail!("conflicting listen address {}", i.listen);
                }
                Err(InboundPortConflict::HopPorts) => {
                    anyhow::bail!("conflicting listen address {} (hop-ports)", i.listen);
                }
            }
        }
        if self.api.enable {
            let api = self.api.listen;
            ensure!(
                api.port() != 0 && ports.try_reserve(None, api.ip(), true, false, api.port()),
                "invalid API listen address"
            );
        }
        Ok(ports)
    }

    /// Decides which modes every `adtp-ftcp` node may try with these privileges. `auto` also
    /// leaves out what would get in the way of another part of the configuration. Returns what
    /// was left out and why.
    pub fn settle_ftcp_modes(&mut self, caps: &Capabilities) -> Result<Vec<String>> {
        let tun_taken = self.ftcp_tun_conflicts()?;
        let ports = self.reserve_ports()?;
        let mut settled = Vec::new();
        let mut notes = Vec::new();
        for (key, node) in self.nodes() {
            if node.disabled_reason().is_some() {
                continue;
            }
            let Some(modes) = node.ftcp_modes()? else {
                continue;
            };
            let auto = modes == FtcpModes::Auto;
            let inbound_tls = matches!(key, NodeKey::Inbound(_)) && node.is_adtp_ftcp_tls();
            let transport_name = node.adtp_transport().map_or("adtp-ftcp", |t| t.name);
            let candidates: &[FtcpMode] = if inbound_tls && auto {
                &[FtcpMode::Raw]
            } else {
                modes.candidates()
            };
            let udp_taken = match key {
                NodeKey::Inbound(i) => {
                    let inbound = &self.inbounds[i];
                    let port = inbound.listen.port();
                    let iface = node.interface_name.as_deref();
                    ports.has_udp_conflict(iface, inbound.listen.ip(), port, port)
                }
                NodeKey::Outbound(_) => false,
            };
            let mut skipped = Vec::new();
            let kept: Vec<FtcpMode> = (candidates.iter().copied())
                .filter(|&mode| {
                    let reason = if inbound_tls && mode != FtcpMode::Raw {
                        "adtp-ftcp-tls server only supports raw".to_owned()
                    } else if !mode.available(caps) {
                        format!("needs {}", mode.needs(caps).join(" and "))
                    } else if auto && mode == FtcpMode::Driver && udp_taken && !caps.windows_ftcp {
                        "another listener has the UDP port".to_owned()
                    } else if auto && mode == FtcpMode::Tun && tun_taken.contains(&key) {
                        "tun-name or tun-ip is already in use".to_owned()
                    } else {
                        return true;
                    };
                    skipped.push(format!("{mode}: {reason}"));
                    false
                })
                .collect();
            if skipped.is_empty() {
                if inbound_tls && auto {
                    settled.push((key, kept));
                }
                continue;
            }
            let (role, name, skipped) = (key.role(), &node.name, skipped.join("; "));
            ensure!(
                !kept.is_empty(),
                "{role} {name}: no ftcp-mode can be used here: {skipped}"
            );
            // Windows has one mode only, so there was no choice.
            if !(auto && caps.windows_ftcp) {
                notes.push(format!(
                    "{role} {name}: {transport_name} goes without {skipped}"
                ));
            }
            settled.push((key, kept));
        }
        for (key, kept) in settled {
            let node = match key {
                NodeKey::Inbound(i) => &mut self.inbounds[i].node,
                NodeKey::Outbound(i) => &mut self.outbounds[i],
            };
            node.keep_ftcp_modes(&kept);
        }
        Ok(notes)
    }

    /// Fails if the device or the subnet of an `adtp-ftcp` or `adtp-ftcp-tls` node belongs to somebody else.
    /// Returns the nodes with `ftcp-mode: auto` for which that is so, as they can do without.
    fn ftcp_tun_conflicts(&self) -> Result<Vec<NodeKey>> {
        let device = self.proxy.tun.as_ref().map(|t| t.options.device.as_str());
        let addresses = self.proxy.tun.iter().flat_map(|t| &t.options.addresses);
        let mut names: Vec<(String, &str)> = Vec::new();
        let mut subnets: Vec<(String, &str, Cidr)> = Vec::new();
        names.extend(device.map(|name| ("proxy.tun".to_owned(), name)));
        for raw in addresses {
            if let Some(cidr) = parse_cidr(raw) {
                subnets.push(("proxy.tun".to_owned(), raw, cidr));
            }
        }

        let mut nodes = Vec::new();
        for (key, node) in self.nodes() {
            if matches!(key, NodeKey::Inbound(_)) && node.is_adtp_ftcp_tls() {
                continue;
            }
            if let Some(modes) = node.ftcp_modes()?
                && modes.contains(FtcpMode::Tun)
            {
                nodes.push((key, node, modes == FtcpModes::Auto));
            }
        }
        // Those that insist on their TUN device come first.
        nodes.sort_by_key(|&(_, _, auto)| auto);

        let mut giving_way = Vec::new();
        for (key, node, auto) in nodes {
            let owner = format!("{} {}", key.role(), node.name);
            let text = |name: &str| -> Result<Option<&str>> {
                match node
                    .option("transport")
                    .and_then(|t| t.get("config")?.get(name))
                {
                    None | Some(Value::Null) => Ok(None),
                    Some(value) => {
                        let text = value.as_str();
                        text.map(Some)
                            .with_context(|| format!("{owner}: {name} must be a string"))
                    }
                }
            };
            let name = text("tun-name")?.filter(|name| !name.is_empty());
            let subnet = match text("tun-ip")? {
                Some(raw) => {
                    let cidr = parse_cidr(raw).with_context(|| {
                        format!("{owner}: invalid tun-ip {raw:?} (expected 'IP/prefix' CIDR)")
                    })?;
                    Some((raw, cidr))
                }
                None => None,
            };
            let conflict = names
                .iter()
                .find(|(_, other)| Some(*other) == name)
                .map(|(other, name)| format!("tun-name {name:?} conflicts with {other}"))
                .or_else(|| {
                    let (raw, cidr) = subnet?;
                    let (other, other_raw, _) =
                        (subnets.iter()).find(|(_, _, other)| cidrs_overlap(cidr, *other))?;
                    Some(format!("tun-ip {raw:?} overlaps {other_raw:?} of {other}"))
                });
            match conflict {
                Some(_) if auto => {
                    giving_way.push(key);
                    continue;
                }
                Some(conflict) => anyhow::bail!("{owner}: {conflict}"),
                None => {}
            }
            names.extend(name.map(|name| (owner.clone(), name)));
            subnets.extend(subnet.map(|(raw, cidr)| (owner.clone(), raw, cidr)));
        }
        Ok(giving_way)
    }

    fn nodes(&self) -> impl Iterator<Item = (NodeKey, &Node)> {
        let inbounds = self.inbounds.iter().enumerate();
        let outbounds = self.outbounds.iter().enumerate();
        inbounds
            .map(|(i, inbound)| (NodeKey::Inbound(i), &inbound.node))
            .chain(outbounds.map(|(i, node)| (NodeKey::Outbound(i), node)))
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum NodeKey {
    Inbound(usize),
    Outbound(usize),
}

impl NodeKey {
    fn role(self) -> &'static str {
        match self {
            Self::Inbound(_) => "inbound",
            Self::Outbound(_) => "outbound",
        }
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
        if !node.uses_adtp_transport() {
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

type Cidr = (std::net::IpAddr, u8);

fn parse_cidr(raw: &str) -> Option<Cidr> {
    let (addr_str, prefix_str) = raw.trim().split_once('/')?;
    let addr: std::net::IpAddr = addr_str.trim().parse().ok()?;
    let prefix: u8 = prefix_str.trim().parse().ok()?;
    let max = if addr.is_ipv4() { 32 } else { 128 };
    (prefix <= max).then_some((addr, prefix))
}

fn canonicalize_cidr(cidr: Cidr) -> Cidr {
    match cidr {
        (std::net::IpAddr::V6(v6), prefix) if prefix >= 96 => match v6.to_ipv4_mapped() {
            Some(v4) => (std::net::IpAddr::V4(v4), prefix - 96),
            None => (std::net::IpAddr::V6(v6), prefix),
        },
        other => other,
    }
}

fn cidrs_overlap(a: Cidr, b: Cidr) -> bool {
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

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InboundPortConflict {
    Listen,
    HopPorts,
}

struct PortRange {
    iface: Option<String>,
    ip: std::net::IpAddr,
    first: u16,
    last: u16,
}

/// Tracks reserved TCP and UDP listen port ranges across interfaces and IP addresses.
#[derive(Default)]
pub struct PortTracker {
    tcp: Vec<PortRange>,
    udp: Vec<PortRange>,
}

impl PortTracker {
    pub fn has_tcp_conflict(
        &self,
        iface: Option<&str>,
        ip: std::net::IpAddr,
        first: u16,
        last: u16,
    ) -> bool {
        range_conflicts(&self.tcp, iface, ip, first, last)
    }

    pub fn has_udp_conflict(
        &self,
        iface: Option<&str>,
        ip: std::net::IpAddr,
        first: u16,
        last: u16,
    ) -> bool {
        range_conflicts(&self.udp, iface, ip, first, last)
    }

    pub fn try_reserve(
        &mut self,
        iface: Option<&str>,
        ip: std::net::IpAddr,
        uses_tcp: bool,
        uses_udp: bool,
        port: u16,
    ) -> bool {
        if uses_tcp && self.has_tcp_conflict(iface, ip, port, port) {
            return false;
        }
        if uses_udp && self.has_udp_conflict(iface, ip, port, port) {
            return false;
        }
        if uses_tcp {
            self.tcp.push(PortRange {
                iface: iface.map(str::to_owned),
                ip,
                first: port,
                last: port,
            });
        }
        if uses_udp {
            self.udp.push(PortRange {
                iface: iface.map(str::to_owned),
                ip,
                first: port,
                last: port,
            });
        }
        true
    }

    pub fn try_reserve_inbound(
        &mut self,
        inbound: &Inbound,
    ) -> Result<std::result::Result<(), InboundPortConflict>> {
        let iface = inbound.node.interface_name.as_deref();
        let ip = inbound.listen.ip();
        let listen_port = inbound.listen.port();
        let (uses_tcp, uses_udp) = inbound.node.listen_networks();

        let mut hop_subranges = Vec::new();
        if let Some(spec) = inbound.node.hop_ports() {
            for (first, last) in parse_hop_port_ranges(spec)? {
                if first <= listen_port && listen_port <= last {
                    if first < listen_port {
                        hop_subranges.push((first, listen_port - 1));
                    }
                    if listen_port < last {
                        hop_subranges.push((listen_port + 1, last));
                    }
                } else {
                    hop_subranges.push((first, last));
                }
            }
        }

        if (uses_tcp && self.has_tcp_conflict(iface, ip, listen_port, listen_port))
            || (uses_udp && self.has_udp_conflict(iface, ip, listen_port, listen_port))
        {
            return Ok(Err(InboundPortConflict::Listen));
        }
        if hop_subranges
            .iter()
            .any(|&(first, last)| self.has_udp_conflict(iface, ip, first, last))
        {
            return Ok(Err(InboundPortConflict::HopPorts));
        }

        if uses_tcp {
            self.tcp.push(PortRange {
                iface: iface.map(str::to_owned),
                ip,
                first: listen_port,
                last: listen_port,
            });
        }
        if uses_udp {
            self.udp.push(PortRange {
                iface: iface.map(str::to_owned),
                ip,
                first: listen_port,
                last: listen_port,
            });
        }
        for (first, last) in hop_subranges {
            self.udp.push(PortRange {
                iface: iface.map(str::to_owned),
                ip,
                first,
                last,
            });
        }
        Ok(Ok(()))
    }
}

fn range_conflicts(
    existing: &[PortRange],
    iface: Option<&str>,
    ip: std::net::IpAddr,
    first: u16,
    last: u16,
) -> bool {
    existing.iter().any(|other| {
        other.first <= last
            && first <= other.last
            && interfaces_collide(other.iface.as_deref(), iface)
            && ips_collide(other.ip, ip)
    })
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
