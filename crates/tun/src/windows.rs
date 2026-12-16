//! Windows Wintun device and route management via tun-rs and `netsh`.
use std::{io, net::IpAddr, process::Command};

use anyhow::{Context, Result, ensure};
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
        "Windows Wintun currently supports only the smoltcp stack"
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

fn run_netsh(args: &[String]) -> Result<()> {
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
    Ok(())
}

#[derive(Default)]
pub(crate) struct Routes {
    undo: Vec<Vec<String>>,
}

impl Routes {
    fn add(&mut self, args: Vec<String>, del_args: Vec<String>) -> Result<()> {
        run_netsh(&args)?;
        self.undo.push(del_args);
        Ok(())
    }

    pub(crate) fn install(config: &Config, device: &AsyncDevice) -> Result<Self> {
        let mut routes = Self::default();
        if !config.auto_route {
            return Ok(routes);
        }
        let if_index = device.if_index()?.to_string();
        let addresses = config.addresses()?;
        let has_v4 = addresses.iter().any(IpAddr::is_ipv4);
        let has_v6 = addresses.iter().any(IpAddr::is_ipv6);

        if has_v4 {
            for split in ["0.0.0.0/1", "128.0.0.0/1"] {
                routes.add(
                    vec![
                        "interface".into(),
                        "ipv4".into(),
                        "add".into(),
                        "route".into(),
                        split.into(),
                        format!("interface={if_index}"),
                        "metric=1".into(),
                        "store=active".into(),
                    ],
                    vec![
                        "interface".into(),
                        "ipv4".into(),
                        "delete".into(),
                        "route".into(),
                        split.into(),
                        format!("interface={if_index}"),
                        "store=active".into(),
                    ],
                )?;
            }
        }
        if has_v6 {
            for split in ["::/1", "8000::/1"] {
                routes.add(
                    vec![
                        "interface".into(),
                        "ipv6".into(),
                        "add".into(),
                        "route".into(),
                        split.into(),
                        format!("interface={if_index}"),
                        "metric=1".into(),
                        "store=active".into(),
                    ],
                    vec![
                        "interface".into(),
                        "ipv6".into(),
                        "delete".into(),
                        "route".into(),
                        split.into(),
                        format!("interface={if_index}"),
                        "store=active".into(),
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
            if let Err(error) = run_netsh(args) {
                tracing::warn!(%error, "Windows Wintun route cleanup failed");
            }
        }
    }
}
