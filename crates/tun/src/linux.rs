use std::io;

use anyhow::{Context, Result, bail, ensure};
use ipnet::IpNet;
use rtnetlink::packet_route::address::{AddressAttribute, AddressFlags};
use tun_rs::{AsyncDevice, DeviceBuilder};

use crate::{Config, Stack, routes::valid_interface_name, stack::PacketDevice};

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
        valid_interface_name(&config.device),
        "invalid Linux TUN device name"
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
    let has_v6 = addresses.iter().any(|a| a.addr().is_ipv6());
    let min_mtu = if has_v6 { 1280 } else { 576 };
    ensure!(
        config.mtu >= min_mtu,
        "invalid TUN mtu {} (minimum is {min_mtu})",
        config.mtu
    );

    if config.stack != Stack::Smoltcp {
        ensure!(
            !addresses.is_empty(),
            "system and mixed require a TUN address"
        );
        ensure!(
            addresses.iter().all(|a| !a.addr().is_loopback()),
            "system and mixed require non-loopback TUN addresses"
        );
    }
    crate::routes::validate(config, &addresses)?;
    Ok(addresses)
}

pub(crate) async fn open(config: &Config) -> Result<AsyncDevice> {
    let addresses = validate(config)?;
    let name = &config.device;
    let device = DeviceBuilder::new()
        .name(name)
        .mtu(config.mtu)
        .enable(true)
        .build_async()
        .with_context(|| format!("open TUN {name} (check /dev/net/tun and CAP_NET_ADMIN)"))?;

    if !addresses.is_empty() {
        let index = device.if_index()?;
        let (connection, handle, _) = rtnetlink::new_connection()?;
        let configure = async {
            for address in addresses {
                let mut request = handle
                    .address()
                    .add(index, address.addr(), address.prefix_len());
                // Do not install kernel prefix routes as a side effect of assigning an address.
                let mut flags = AddressFlags::Noprefixroute;
                if address.addr().is_ipv6() && (config.stack != Stack::Smoltcp || config.auto_route)
                {
                    // The point-to-point relay must bind immediately after RTM_NEWADDR.
                    flags |= AddressFlags::Nodad;
                }
                request
                    .message_mut()
                    .attributes
                    .push(AddressAttribute::Flags(flags));
                request
                    .execute()
                    .await
                    .with_context(|| format!("assign {address} to {name}"))?;
            }
            Ok::<_, anyhow::Error>(())
        };
        tokio::select! {
            _ = connection => bail!("netlink closed while configuring {name}"),
            result = configure => result?,
        }
    }
    Ok(device)
}
