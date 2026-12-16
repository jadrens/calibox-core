//! macOS utun device and route management via tun-rs and BSD `route`.
use std::{io, net::IpAddr, process::Command};

use anyhow::{Context, Result, bail, ensure};
use ipnet::IpNet;
use tun_rs::{AsyncDevice, DeviceBuilder};

use crate::{Config, Stack, stack::PacketDevice};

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
        "macOS utun currently supports only the smoltcp stack"
    );
    ensure!(
        !config.auto_redirect,
        "auto-redirect is supported only on Linux"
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
    for entry in &config.route_exclude_address {
        let net: IpNet = entry
            .parse()
            .context("invalid route-exclude-address CIDR")?;
        ensure!(
            net.prefix_len() > 0 && net == net.trunc(),
            "expected non-default network CIDRs in route-exclude-address"
        );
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

fn default_gateway(ipv6: bool) -> Result<Option<String>> {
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
        return Ok(None);
    }
    let text = String::from_utf8_lossy(&output.stdout);
    for line in text.lines() {
        let trimmed = line.trim();
        if let Some(gw) = trimmed.strip_prefix("gateway:") {
            let gw = gw.trim();
            if !gw.is_empty() {
                return Ok(Some(gw.to_owned()));
            }
        }
    }
    Ok(None)
}

#[derive(Default)]
pub(crate) struct Routes {
    undo: Vec<Vec<String>>,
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

        if has_v4 {
            let gw = default_gateway(false)?;
            for net in excluded.iter().filter(|n| n.addr().is_ipv4()) {
                let Some(gw) = gw.as_deref() else {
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
        }

        if has_v6 {
            let gw = default_gateway(true)?;
            for net in excluded.iter().filter(|n| n.addr().is_ipv6()) {
                let Some(gw) = gw.as_deref() else {
                    bail!("route-exclude-address {net} requires an existing IPv6 default gateway");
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

impl Drop for Routes {
    fn drop(&mut self) {
        for args in self.undo.iter().rev() {
            if let Err(error) = run_route(args) {
                tracing::warn!(%error, "macOS TUN route cleanup failed");
            }
        }
    }
}
