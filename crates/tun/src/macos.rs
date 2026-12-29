//! macOS utun device and route management via tun-rs and BSD `route`.
use std::{io, net::IpAddr, process::Command};

use anyhow::{Context, Result, bail, ensure};
use ipnet::IpNet;
use tun_rs::{AsyncDevice, DeviceBuilder};

use crate::{Config, Stack, outbound::OutboundInterfaces, stack::PacketDevice};

impl PacketDevice for &AsyncDevice {
    const LOCAL: bool = true;

    async fn read_packet(&self, buf: &mut [u8]) -> io::Result<usize> {
        self.recv(buf).await
    }

    async fn write_packet(&self, packet: &[u8]) -> io::Result<usize> {
        self.send(packet).await
    }

    fn try_read_packet_vec(&self, buf: &mut Vec<u8>) -> io::Result<Option<usize>> {
        match self.try_recv(buf) {
            Ok(n) => Ok(Some(n)),
            Err(err) if err.kind() == io::ErrorKind::WouldBlock => Ok(None),
            Err(err) => Err(err),
        }
    }

    fn try_write_packet(&self, packet: &[u8]) -> io::Result<bool> {
        match self.try_send(packet) {
            Ok(n) if n == packet.len() => Ok(true),
            Ok(_) => Err(io::Error::new(
                io::ErrorKind::WriteZero,
                "partial TUN packet write",
            )),
            Err(err) if err.kind() == io::ErrorKind::WouldBlock => Ok(false),
            Err(err) => Err(err),
        }
    }
}

pub(crate) fn validate(config: &Config) -> Result<Vec<IpNet>> {
    ensure!(
        config.file_descriptor.is_none(),
        "inherited TUN file descriptors are supported only on Linux and Android"
    );
    ensure!(
        config.stack == Stack::Smoltcp,
        "macOS utun currently supports only the smoltcp stack"
    );
    ensure!(
        !config.auto_route_lan,
        "auto-route-lan is supported only on Linux"
    );
    if !config.auto_route {
        ensure!(!config.strict_route, "strict-route requires auto-route");
        ensure!(
            config.route_exclude_address.is_empty(),
            "route-exclude-address requires auto-route"
        );
    }

    let name = &config.device;
    let valid_utun = name == "utun"
        || name
            .strip_prefix("utun")
            .is_some_and(|n| !n.is_empty() && n.parse::<u16>().is_ok());
    ensure!(
        valid_utun,
        "macOS TUN device name must be \"utun\" or \"utun<N>\""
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
    let has_v6 = addresses.iter().any(|a| a.addr().is_ipv6());
    let min_mtu = if has_v6 { 1280 } else { 576 };
    ensure!(
        config.mtu >= min_mtu,
        "invalid TUN mtu {} (minimum is {min_mtu})",
        config.mtu
    );
    let mut unique = std::collections::HashSet::new();
    for entry in &config.route_exclude_address {
        let net: IpNet = entry
            .parse()
            .context("invalid route-exclude-address CIDR")?;
        ensure!(
            net.prefix_len() > 0 && net == net.trunc() && unique.insert(net),
            "expected unique non-default network CIDRs in route-exclude-address"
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
    Ok(addresses)
}

pub(crate) async fn open(config: &Config) -> Result<(AsyncDevice, String)> {
    let addresses = validate(config)?;
    let mut builder = DeviceBuilder::new().mtu(config.mtu).enable(true);
    if config.device != "utun" {
        builder = builder.name(&config.device);
    }
    let mut extra_v4 = Vec::new();
    let mut primary_v4 = false;
    for net in &addresses {
        match net {
            IpNet::V4(v4) if !primary_v4 => {
                builder = builder.ipv4(v4.addr(), v4.prefix_len(), None);
                primary_v4 = true;
            }
            IpNet::V4(v4) => extra_v4.push(*v4),
            IpNet::V6(v6) => {
                builder = builder.ipv6(v6.addr(), v6.prefix_len());
            }
        }
    }
    let device = builder.build_async().with_context(|| {
        format!(
            "open macOS utun {} (requires root privileges)",
            config.device
        )
    })?;
    let ifname = device.name()?;
    for v4 in extra_v4 {
        let status = Command::new("ifconfig")
            .args([
                &ifname,
                "inet",
                &v4.addr().to_string(),
                &v4.addr().to_string(),
                "alias",
            ])
            .status()
            .context("ifconfig failed for secondary utun address")?;
        ensure!(status.success(), "ifconfig alias failed on {ifname}");
    }
    Ok((device, ifname))
}

fn run_route(args: &[String]) -> Result<Vec<u8>> {
    let output = Command::new("route")
        .args(args)
        .output()
        .context("failed to execute macOS route command")?;
    ensure!(
        output.status.success(),
        "route {} failed: {}",
        args.join(" "),
        String::from_utf8_lossy(&output.stderr).trim()
    );
    Ok(output.stdout)
}

unsafe extern "C" {
    fn if_nametoindex(ifname: *const std::ffi::c_char) -> u32;
}

struct DefaultRouteInfo {
    gateway: Option<String>,
    ifindex: Option<u32>,
}

fn default_route_info(ipv6: bool, exclude_ifname: &str) -> Result<DefaultRouteInfo> {
    let args: Vec<String> = if ipv6 {
        vec!["-n", "get", "-inet6", "default"]
    } else {
        vec!["-n", "get", "default"]
    }
    .into_iter()
    .map(String::from)
    .collect();
    let output = Command::new("route").args(&args).output()?;
    if !output.status.success() {
        return Ok(DefaultRouteInfo {
            gateway: None,
            ifindex: None,
        });
    }
    let text = String::from_utf8_lossy(&output.stdout);
    let mut gateway = None;
    let mut ifindex = None;
    for line in text.lines() {
        let trimmed = line.trim();
        if gateway.is_none()
            && let Some(gw) = trimmed.strip_prefix("gateway:")
        {
            let gw = gw.trim();
            if !gw.is_empty() {
                gateway = Some(gw.to_owned());
            }
        }
        if ifindex.is_none()
            && let Some(iface) = trimmed.strip_prefix("interface:")
        {
            let iface = iface.trim();
            if !iface.is_empty()
                && iface != exclude_ifname
                && let Ok(c_iface) = std::ffi::CString::new(iface)
            {
                // SAFETY: `c_iface` is a valid NUL-terminated C string.
                let idx = unsafe { if_nametoindex(c_iface.as_ptr()) };
                if idx != 0 {
                    ifindex = Some(idx);
                }
            }
        }
    }
    Ok(DefaultRouteInfo { gateway, ifindex })
}

#[derive(Default)]
pub(crate) struct Routes {
    undo: Vec<Vec<String>>,
    bound_outbound: bool,
    /// Present with auto-route: what is needed to keep the binding current.
    outbound: Option<OutboundState>,
}

struct OutboundState {
    ifname: String,
    need_v4: bool,
    need_v6: bool,
    initial: OutboundInterfaces,
}

fn resolve_outbound(ifname: &str, need_v4: bool, need_v6: bool) -> OutboundInterfaces {
    let lookup = |ipv6| {
        default_route_info(ipv6, ifname)
            .ok()
            .and_then(|d| d.ifindex)
    };
    OutboundInterfaces {
        v4: need_v4.then(|| lookup(false)).flatten(),
        v6: need_v6.then(|| lookup(true)).flatten(),
    }
}

impl Routes {
    fn add(&mut self, args: Vec<String>, del_args: Vec<String>) -> Result<()> {
        run_route(&args)?;
        self.undo.push(del_args);
        Ok(())
    }

    pub(crate) fn install(config: &Config, ifname: &str) -> Result<Self> {
        let mut routes = Self::default();
        if !config.auto_route {
            return Ok(routes);
        }
        let addresses = config.addresses()?;
        let has_v4 = addresses.iter().any(IpAddr::is_ipv4);
        let has_v6 = addresses.iter().any(IpAddr::is_ipv6);
        let excluded: Vec<IpNet> = config
            .route_exclude_address
            .iter()
            .map(|s| s.parse())
            .collect::<Result<Vec<_>, _>>()?;

        let default_v4 = if has_v4 {
            Some(default_route_info(false, ifname)?)
        } else {
            None
        };
        let default_v6 = if has_v6 {
            Some(default_route_info(true, ifname)?)
        } else {
            None
        };
        let initial = OutboundInterfaces {
            v4: default_v4.as_ref().and_then(|d| d.ifindex),
            v6: default_v6.as_ref().and_then(|d| d.ifindex),
        };
        calibox_transport::net::set_outbound_interface(initial.v4, initial.v6);
        routes.bound_outbound = true;
        routes.outbound = Some(OutboundState {
            ifname: ifname.to_owned(),
            need_v4: has_v4,
            need_v6: has_v6,
            initial,
        });

        if has_v4 {
            let gw = default_v4.as_ref().and_then(|d| d.gateway.as_deref());
            for net in excluded.iter().filter(|n| n.addr().is_ipv4()) {
                let Some(gw) = gw else {
                    bail!("route-exclude-address {net} requires an existing IPv4 default gateway");
                };
                let cidr = net.to_string();
                routes.add(
                    vec![
                        "-n".into(),
                        "add".into(),
                        "-net".into(),
                        cidr.clone(),
                        gw.into(),
                    ],
                    vec!["-n".into(), "delete".into(), "-net".into(), cidr, gw.into()],
                )?;
            }
            for split in ["0.0.0.0/1", "128.0.0.0/1"] {
                routes.add(
                    vec![
                        "-n".into(),
                        "add".into(),
                        "-net".into(),
                        split.into(),
                        "-interface".into(),
                        ifname.into(),
                    ],
                    vec![
                        "-n".into(),
                        "delete".into(),
                        "-net".into(),
                        split.into(),
                        "-interface".into(),
                        ifname.into(),
                    ],
                )?;
            }
        } else if config.strict_route {
            for split in ["0.0.0.0/1", "128.0.0.0/1"] {
                routes.add(
                    vec![
                        "-n".into(),
                        "add".into(),
                        "-net".into(),
                        split.into(),
                        "127.0.0.1".into(),
                        "-reject".into(),
                    ],
                    vec!["-n".into(), "delete".into(), "-net".into(), split.into()],
                )?;
            }
        }

        if has_v6 {
            let gw = default_v6.as_ref().and_then(|d| d.gateway.as_deref());
            for net in excluded.iter().filter(|n| n.addr().is_ipv6()) {
                // The TUN has an IPv6 address by default, even if the network has no IPv6.
                let Some(gw) = gw else {
                    tracing::warn!(%net, "skipping route-exclude-address: the host has no IPv6 default gateway");
                    continue;
                };
                let cidr = net.to_string();
                routes.add(
                    vec![
                        "-n".into(),
                        "add".into(),
                        "-inet6".into(),
                        "-net".into(),
                        cidr.clone(),
                        gw.into(),
                    ],
                    vec![
                        "-n".into(),
                        "delete".into(),
                        "-inet6".into(),
                        "-net".into(),
                        cidr,
                        gw.into(),
                    ],
                )?;
            }
            for split in ["::/1", "8000::/1"] {
                routes.add(
                    vec![
                        "-n".into(),
                        "add".into(),
                        "-inet6".into(),
                        "-net".into(),
                        split.into(),
                        "-interface".into(),
                        ifname.into(),
                    ],
                    vec![
                        "-n".into(),
                        "delete".into(),
                        "-inet6".into(),
                        "-net".into(),
                        split.into(),
                        "-interface".into(),
                        ifname.into(),
                    ],
                )?;
            }
        } else if config.strict_route {
            for split in ["::/1", "8000::/1"] {
                routes.add(
                    vec![
                        "-n".into(),
                        "add".into(),
                        "-inet6".into(),
                        "-net".into(),
                        split.into(),
                        "::1".into(),
                        "-reject".into(),
                    ],
                    vec![
                        "-n".into(),
                        "delete".into(),
                        "-inet6".into(),
                        "-net".into(),
                        split.into(),
                    ],
                )?;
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
        let (ifname, need_v4, need_v6) = (state.ifname.clone(), state.need_v4, state.need_v6);
        crate::outbound::follow_default_route(
            state.initial,
            need_v4,
            need_v6,
            std::sync::Arc::new(move || resolve_outbound(&ifname, need_v4, need_v6)),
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
            if let Err(error) = run_route(args) {
                tracing::warn!(%error, "macOS TUN route cleanup failed");
            }
        }
    }
}
