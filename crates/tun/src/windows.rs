//! Windows Wintun device and route management via tun-rs and `netsh`.
use std::{collections::HashSet, io, net::IpAddr, process::Command};

use anyhow::{Context, Result, bail, ensure};
use ipnet::IpNet;
use tun_rs::{AsyncDevice, DeviceBuilder};

use crate::{Config, Stack, outbound::OutboundInterfaces, stack::PacketDevice};

impl PacketDevice for &AsyncDevice {
    async fn read_packet(&self, buf: &mut [u8]) -> io::Result<usize> {
        self.recv(buf).await
    }

    async fn write_packet(&self, packet: &[u8]) -> io::Result<usize> {
        self.send(packet).await
    }
}

pub(crate) fn validate(config: &Config) -> Result<Vec<IpNet>> {
    ensure!(
        config.stack == Stack::Smoltcp,
        "Windows Wintun currently supports only the smoltcp stack"
    );
    ensure!(
        !config.auto_redirect,
        "auto-redirect is supported only on Linux"
    );
    ensure!(
        !config.auto_route_lan,
        "enable-auto-route-lan is supported only on Linux"
    );
    ensure!(
        config.exclude_interface.is_empty()
            && config.exclude_uid.is_empty()
            && config.exclude_uid_range.is_empty(),
        "exclude-interface and exclude-uid are supported only on Linux"
    );
    if !config.auto_route {
        ensure!(!config.strict_route, "strict-route requires auto-route");
        ensure!(
            config.route_exclude_address.is_empty(),
            "route-exclude-address requires auto-route"
        );
    }

    let name = &config.device;
    ensure!(
        !name.is_empty() && name.len() <= 128 && !name.contains('\0'),
        "invalid Windows Wintun adapter name"
    );

    let mut addresses = Vec::new();
    for (i, entry) in config.addresses.iter().enumerate() {
        let net: IpNet = entry
            .parse()
            .with_context(|| format!("invalid TUN CIDR at addresses[{i}]"))?;
        ensure!(
            !net.addr().is_multicast() && !net.addr().is_unspecified(),
            "invalid TUN unicast address {net}"
        );
        addresses.push(net);
    }
    if config.auto_route {
        ensure!(!addresses.is_empty(), "auto-route requires TUN addresses");
    }
    // Wintun adapters are created with a single IPv4 address; a second one
    // would be dropped silently and its traffic would go nowhere.
    ensure!(
        addresses.iter().filter(|a| a.addr().is_ipv4()).count() <= 1,
        "Windows Wintun supports only one IPv4 TUN address"
    );
    let has_v6 = addresses.iter().any(|a| a.addr().is_ipv6());
    let min_mtu = if has_v6 { 1280 } else { 576 };
    ensure!(
        config.mtu >= min_mtu,
        "invalid TUN mtu {} (minimum is {min_mtu})",
        config.mtu
    );
    let mut unique = HashSet::new();
    for entry in &config.route_exclude_address {
        let net: IpNet = entry
            .parse()
            .context("invalid route-exclude-address CIDR")?;
        ensure!(
            net.prefix_len() > 0 && net == net.trunc() && unique.insert(net),
            "expected unique non-default network CIDRs in route-exclude-address"
        );
    }
    Ok(addresses)
}

pub(crate) async fn open(config: &Config) -> Result<AsyncDevice> {
    let addresses = validate(config)?;
    let mut builder = DeviceBuilder::new()
        .name(&config.device)
        .mtu(config.mtu)
        .enable(true);
    let mut primary_v4 = false;
    for net in &addresses {
        match net {
            IpNet::V4(v4) if !primary_v4 => {
                builder = builder.ipv4(v4.addr(), v4.prefix_len(), None);
                primary_v4 = true;
            }
            IpNet::V4(_) => {}
            IpNet::V6(v6) => {
                builder = builder.ipv6(v6.addr(), v6.prefix_len());
            }
        }
    }
    builder.build_async().with_context(|| {
        format!(
            "open Windows Wintun adapter {} (requires Administrator privileges and wintun.dll)",
            config.device
        )
    })
}

fn run_netsh_output(args: &[String]) -> Result<Vec<u8>> {
    let output = Command::new("netsh")
        .args(args)
        .output()
        .context("failed to execute netsh")?;
    ensure!(
        output.status.success(),
        "netsh {} failed: {}",
        args.join(" "),
        String::from_utf8_lossy(&output.stderr).trim()
    );
    Ok(output.stdout)
}

fn run_netsh(args: &[String]) -> Result<()> {
    run_netsh_output(args)?;
    Ok(())
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct DefaultRoute {
    if_index: u32,
    gateway: Option<IpAddr>,
    metric: u32,
}

fn parse_netsh_default_route(
    output: &str,
    ipv6: bool,
    exclude_if_index: u32,
) -> Option<DefaultRoute> {
    let default_prefix = if ipv6 { "::/0" } else { "0.0.0.0/0" };
    let mut best: Option<DefaultRoute> = None;
    for line in output.lines() {
        let tokens: Vec<&str> = line.split_whitespace().collect();
        let Some(pos) = tokens.iter().position(|&t| t == default_prefix) else {
            continue;
        };
        if pos == 0 || pos + 1 >= tokens.len() {
            continue;
        }
        let Ok(metric) = tokens[pos - 1].parse::<u32>() else {
            continue;
        };
        let Ok(if_index) = tokens[pos + 1].parse::<u32>() else {
            continue;
        };
        if if_index == exclude_if_index {
            continue;
        }
        let gateway = tokens.get(pos + 2).and_then(|raw| {
            let trimmed = raw.split('%').next().unwrap_or(raw);
            let ip: IpAddr = trimmed.parse().ok()?;
            if ip.is_ipv6() == ipv6 && !ip.is_unspecified() {
                Some(ip)
            } else {
                None
            }
        });
        let candidate = DefaultRoute {
            if_index,
            gateway,
            metric,
        };
        if best.as_ref().is_none_or(|b| candidate.metric < b.metric) {
            best = Some(candidate);
        }
    }
    best
}

fn default_route(ipv6: bool, exclude_if_index: u32) -> Result<Option<DefaultRoute>> {
    let family = if ipv6 { "ipv6" } else { "ipv4" };
    let args: Vec<String> = vec![
        "interface".into(),
        family.into(),
        "show".into(),
        "route".into(),
    ];
    let output = Command::new("netsh")
        .args(&args)
        .output()
        .context("failed to execute netsh")?;
    if !output.status.success() {
        return Ok(None);
    }
    let text = String::from_utf8_lossy(&output.stdout);
    Ok(parse_netsh_default_route(&text, ipv6, exclude_if_index))
}

#[derive(Default)]
pub(crate) struct Routes {
    undo: Vec<Vec<String>>,
    bound_outbound: bool,
    /// Present with auto-route: what is needed to keep the binding current.
    outbound: Option<OutboundState>,
}

struct OutboundState {
    tun_if_index: u32,
    need_v4: bool,
    need_v6: bool,
    initial: OutboundInterfaces,
}

fn resolve_outbound(tun_if_index: u32, need_v4: bool, need_v6: bool) -> OutboundInterfaces {
    let lookup = |ipv6| {
        default_route(ipv6, tun_if_index)
            .ok()
            .flatten()
            .map(|r| r.if_index)
    };
    OutboundInterfaces {
        v4: need_v4.then(|| lookup(false)).flatten(),
        v6: need_v6.then(|| lookup(true)).flatten(),
    }
}

impl Routes {
    fn add(&mut self, args: Vec<String>, del_args: Vec<String>) -> Result<()> {
        run_netsh(&args)?;
        self.undo.push(del_args);
        Ok(())
    }

    fn add_excluded(&mut self, family: &str, net: IpNet, gw: &DefaultRoute) -> Result<()> {
        let cidr = net.to_string();
        let iface = format!("interface={}", gw.if_index);
        let mut add_args = vec![
            "interface".into(),
            family.into(),
            "add".into(),
            "route".into(),
            cidr.clone(),
            iface.clone(),
        ];
        let mut del_args = vec![
            "interface".into(),
            family.into(),
            "delete".into(),
            "route".into(),
            cidr,
            iface,
        ];
        if let Some(nexthop) = gw.gateway {
            let nh = format!("nexthop={nexthop}");
            add_args.push(nh.clone());
            del_args.push(nh);
        }
        add_args.push("metric=1".into());
        add_args.push("store=active".into());
        del_args.push("store=active".into());
        self.add(add_args, del_args)
    }

    fn add_split_routes(&mut self, family: &str, splits: [&str; 2], if_index: u32) -> Result<()> {
        for split in splits {
            self.add(
                vec![
                    "interface".into(),
                    family.into(),
                    "add".into(),
                    "route".into(),
                    split.into(),
                    format!("interface={if_index}"),
                    "metric=1".into(),
                    "store=active".into(),
                ],
                vec![
                    "interface".into(),
                    family.into(),
                    "delete".into(),
                    "route".into(),
                    split.into(),
                    format!("interface={if_index}"),
                    "store=active".into(),
                ],
            )?;
        }
        Ok(())
    }

    pub(crate) fn install(config: &Config, device: &AsyncDevice) -> Result<Self> {
        let mut routes = Self::default();
        if !config.auto_route {
            return Ok(routes);
        }
        let if_index = device.if_index()?;
        let addresses = config.addresses()?;
        let has_v4 = addresses.iter().any(IpAddr::is_ipv4);
        let has_v6 = addresses.iter().any(IpAddr::is_ipv6);
        let excluded: Vec<IpNet> = config
            .route_exclude_address
            .iter()
            .map(|s| s.parse())
            .collect::<Result<Vec<_>, _>>()?;

        let default_v4 = if has_v4 {
            default_route(false, if_index)?
        } else {
            None
        };
        let default_v6 = if has_v6 {
            default_route(true, if_index)?
        } else {
            None
        };
        let initial = OutboundInterfaces {
            v4: default_v4.as_ref().map(|r| r.if_index),
            v6: default_v6.as_ref().map(|r| r.if_index),
        };
        calibox_transport::net::set_outbound_interface(initial.v4, initial.v6);
        routes.bound_outbound = true;
        routes.outbound = Some(OutboundState {
            tun_if_index: if_index,
            need_v4: has_v4,
            need_v6: has_v6,
            initial,
        });

        if has_v4 {
            let excluded_v4: Vec<IpNet> = excluded
                .iter()
                .copied()
                .filter(|n| n.addr().is_ipv4())
                .collect();
            if !excluded_v4.is_empty() {
                for net in excluded_v4 {
                    let Some(gw) = default_v4.as_ref() else {
                        bail!(
                            "route-exclude-address {net} requires an existing IPv4 default gateway"
                        );
                    };
                    routes.add_excluded("ipv4", net, gw)?;
                }
            }
            routes.add_split_routes("ipv4", ["0.0.0.0/1", "128.0.0.0/1"], if_index)?;
        } else if config.strict_route {
            // Route unconfigured IPv4 to Loopback Pseudo-Interface 1 so traffic cannot leak.
            routes.add_split_routes("ipv4", ["0.0.0.0/1", "128.0.0.0/1"], 1)?;
        }

        if has_v6 {
            let excluded_v6: Vec<IpNet> = excluded
                .iter()
                .copied()
                .filter(|n| n.addr().is_ipv6())
                .collect();
            if !excluded_v6.is_empty() {
                for net in excluded_v6 {
                    let Some(gw) = default_v6.as_ref() else {
                        bail!(
                            "route-exclude-address {net} requires an existing IPv6 default gateway"
                        );
                    };
                    routes.add_excluded("ipv6", net, gw)?;
                }
            }
            routes.add_split_routes("ipv6", ["::/1", "8000::/1"], if_index)?;
        } else if config.strict_route {
            // Route unconfigured IPv6 to Loopback Pseudo-Interface 1 so traffic cannot leak.
            let undo_len = routes.undo.len();
            if let Err(err) = routes.add_split_routes("ipv6", ["::/1", "8000::/1"], 1) {
                for args in routes.undo.drain(undo_len..).rev() {
                    let _ = run_netsh(&args);
                }
                tracing::warn!(
                    %err,
                    "skipping IPv6 strict-route block: IPv6 routing is unavailable on host"
                );
            }
        }
        Ok(routes)
    }
}

impl Routes {
    /// Keeps the outbound interface binding in step with the physical default
    /// route for as long as the TUN runs. Never returns.
    pub(crate) async fn follow_default_route(&self) {
        let Some(state) = &self.outbound else {
            return std::future::pending().await;
        };
        let (tun_if_index, need_v4, need_v6) = (state.tun_if_index, state.need_v4, state.need_v6);
        crate::outbound::follow_default_route(
            state.initial,
            need_v4,
            need_v6,
            std::sync::Arc::new(move || resolve_outbound(tun_if_index, need_v4, need_v6)),
            |next| calibox_transport::net::set_outbound_interface(next.v4, next.v6),
            calibox_transport::net::subscribe_network_changes(),
        )
        .await
    }
}

impl Drop for Routes {
    fn drop(&mut self) {
        if self.bound_outbound {
            calibox_transport::net::set_outbound_interface(None, None);
        }
        for args in self.undo.iter().rev() {
            if let Err(error) = run_netsh(args) {
                tracing::warn!(%error, "Windows Wintun route cleanup failed");
            }
        }
    }
}
