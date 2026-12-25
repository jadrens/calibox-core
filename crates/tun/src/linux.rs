use std::io;
#[cfg(target_os = "linux")]
use std::sync::Arc;

use anyhow::{Context, Result, bail, ensure};
use ipnet::IpNet;
use rtnetlink::packet_route::address::{AddressAttribute, AddressFlags};
#[cfg(target_os = "linux")]
use tun_rs::{AsyncDevice, DeviceBuilder};

#[cfg(target_os = "linux")]
use crate::stack::PacketDevice;
use crate::{Config, Stack, routes::valid_interface_name};

#[cfg(target_os = "linux")]
impl PacketDevice for &AsyncDevice {
    const LOCAL: bool = true;

    async fn read_packet(&self, buf: &mut [u8]) -> io::Result<usize> {
        loop {
            match self.recv(buf).await {
                Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
                other => return other,
            }
        }
    }

    async fn write_packet(&self, packet: &[u8]) -> io::Result<usize> {
        loop {
            match self.send(packet).await {
                Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
                other => return other,
            }
        }
    }

    fn try_read_packet_vec(&self, buf: &mut Vec<u8>) -> io::Result<Option<usize>> {
        loop {
            match self.try_recv(buf) {
                Ok(n) => return Ok(Some(n)),
                Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
                Err(err) if err.kind() == io::ErrorKind::WouldBlock => return Ok(None),
                Err(err) => return Err(err),
            }
        }
    }

    fn try_write_packet(&self, packet: &[u8]) -> io::Result<bool> {
        loop {
            match self.try_send(packet) {
                Ok(n) if n == packet.len() => return Ok(true),
                Ok(_) => {
                    return Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "partial TUN packet write",
                    ));
                }
                Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
                Err(err) if err.kind() == io::ErrorKind::WouldBlock => return Ok(false),
                Err(err) => return Err(err),
            }
        }
    }
}

#[cfg(target_os = "linux")]
impl PacketDevice for Arc<AsyncDevice> {
    const LOCAL: bool = true;

    async fn read_packet(&self, buf: &mut [u8]) -> io::Result<usize> {
        (&**self).read_packet(buf).await
    }

    async fn write_packet(&self, packet: &[u8]) -> io::Result<usize> {
        (&**self).write_packet(packet).await
    }

    fn try_read_packet_vec(&self, buf: &mut Vec<u8>) -> io::Result<Option<usize>> {
        (&**self).try_read_packet_vec(buf)
    }

    fn try_write_packet(&self, packet: &[u8]) -> io::Result<bool> {
        (&**self).try_write_packet(packet)
    }
}

/// Preserves an open Linux TUN file descriptor and kernel link index across hot reloads
/// when `device`, `mtu`, and `addresses` are unchanged.
#[cfg(target_os = "linux")]
pub struct ReusableTun {
    device_name: String,
    mtu: u16,
    addresses: Vec<IpNet>,
    device: Arc<AsyncDevice>,
}

#[cfg(target_os = "linux")]
fn ensure_link_up_and_mtu(name: &str, mtu: u16) -> io::Result<()> {
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};

    let name_bytes = name.as_bytes();
    if name_bytes.is_empty() || name_bytes.len() >= libc::IFNAMSIZ {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid TUN interface name",
        ));
    }
    // SAFETY: standard socket syscall.
    let ctl_raw = unsafe { libc::socket(libc::AF_INET, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, 0) };
    if ctl_raw < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: freshly created descriptor.
    let ctl = unsafe { OwnedFd::from_raw_fd(ctl_raw) };

    // SAFETY: plain C struct zero-init.
    let mut base_ifr: libc::ifreq = unsafe { std::mem::zeroed() };
    for (dst, &b) in base_ifr.ifr_name.iter_mut().zip(name_bytes) {
        *dst = b as libc::c_char;
    }

    let mut mtu_req = base_ifr;
    // SAFETY: ctl is live and mtu_req has valid interface name.
    if unsafe {
        libc::ioctl(
            ctl.as_raw_fd(),
            libc::SIOCGIFMTU as libc::Ioctl,
            &mut mtu_req,
        )
    } < 0
    {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: reading union field populated by SIOCGIFMTU.
    let current_mtu = unsafe { mtu_req.ifr_ifru.ifru_mtu };
    if current_mtu != i32::from(mtu) {
        mtu_req.ifr_ifru.ifru_mtu = i32::from(mtu);
        // SAFETY: ctl is live and mtu_req is populated.
        if unsafe {
            libc::ioctl(
                ctl.as_raw_fd(),
                libc::SIOCSIFMTU as libc::Ioctl,
                &mut mtu_req,
            )
        } < 0
        {
            return Err(io::Error::last_os_error());
        }
    }

    let mut flags_req = base_ifr;
    // SAFETY: ctl is live and flags_req has valid interface name.
    if unsafe {
        libc::ioctl(
            ctl.as_raw_fd(),
            libc::SIOCGIFFLAGS as libc::Ioctl,
            &mut flags_req,
        )
    } < 0
    {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: reading/updating union field populated by SIOCGIFFLAGS.
    unsafe {
        if (i32::from(flags_req.ifr_ifru.ifru_flags) & libc::IFF_UP) == 0 {
            flags_req.ifr_ifru.ifru_flags |= (libc::IFF_UP | libc::IFF_RUNNING) as libc::c_short;
            if libc::ioctl(
                ctl.as_raw_fd(),
                libc::SIOCSIFFLAGS as libc::Ioctl,
                &mut flags_req,
            ) < 0
            {
                return Err(io::Error::last_os_error());
            }
        }
    }
    Ok(())
}

#[cfg(target_os = "linux")]
pub(crate) async fn open_or_reuse(
    config: &Config,
    slot: &parking_lot_like::Slot,
) -> Result<Arc<AsyncDevice>> {
    let addresses = validate(config)?;
    let cached = {
        let mut guard = slot.lock();
        if let Some(existing) = guard.as_ref()
            && existing.device_name == config.device
            && existing.mtu == config.mtu
            && existing.addresses == addresses
        {
            Some(existing.device.clone())
        } else {
            // Drop old device handle before opening a new one with potentially the same interface name.
            *guard = None;
            None
        }
    };
    if let Some(existing_dev) = cached {
        let dev_idx = existing_dev.if_index().ok();
        let kernel_idx = crate::netlink::if_index(&config.device).ok();
        if let (Some(d_idx), Some(k_idx)) = (dev_idx, kernel_idx)
            && d_idx == k_idx
            && ensure_link_up_and_mtu(&config.device, config.mtu).is_ok()
        {
            let missing = crate::netlink::NetlinkRoute::open()
                .and_then(|nl| nl.interface_addresses(k_idx))
                .ok()
                .map(|present| {
                    addresses
                        .iter()
                        .copied()
                        .filter(|want| !present.contains(want))
                        .collect::<Vec<_>>()
                });
            match missing {
                Some(missing) if missing.is_empty() => {
                    tracing::debug!(
                        device = %config.device,
                        ifindex = k_idx,
                        mtu = config.mtu,
                        "reusing verified Linux TUN device across generation reload"
                    );
                    return Ok(existing_dev);
                }
                Some(missing) => {
                    if assign_addresses(k_idx, config, &missing).await.is_ok() {
                        tracing::info!(
                            device = %config.device,
                            ifindex = k_idx,
                            ?missing,
                            "healed missing addresses on cached Linux TUN device"
                        );
                        return Ok(existing_dev);
                    }
                }
                None => {}
            }
        }
        tracing::warn!(
            device = %config.device,
            "cached Linux TUN device lost kernel state; reopening fresh TUN interface"
        );
        drop(existing_dev);
        slot.clear();
    }
    let dev = Arc::new(open(config).await?);
    *slot.lock() = Some(ReusableTun {
        device_name: config.device.clone(),
        mtu: config.mtu,
        addresses,
        device: dev.clone(),
    });
    Ok(dev)
}

#[cfg(target_os = "linux")]
pub(crate) mod parking_lot_like {
    use super::ReusableTun;
    use std::sync::{Mutex, MutexGuard};

    #[derive(Default)]
    pub struct Slot(Mutex<Option<ReusableTun>>);

    impl Slot {
        pub fn lock(&self) -> MutexGuard<'_, Option<ReusableTun>> {
            self.0.lock().unwrap_or_else(|e| e.into_inner())
        }

        pub fn clear(&self) {
            *self.lock() = None;
        }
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

async fn assign_addresses(index: u32, config: &Config, addresses: &[IpNet]) -> Result<()> {
    if addresses.is_empty() {
        return Ok(());
    }
    let name = &config.device;
    let (connection, handle, _) = rtnetlink::new_connection()?;
    let configure = async {
        for &address in addresses {
            let mut request = handle
                .address()
                .add(index, address.addr(), address.prefix_len());
            // Do not install kernel prefix routes as a side effect of assigning an address.
            let mut flags = AddressFlags::Noprefixroute;
            if address.addr().is_ipv6() && (config.stack != Stack::Smoltcp || config.auto_route) {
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
    Ok(())
}

#[cfg(target_os = "linux")]
pub(crate) async fn open(config: &Config) -> Result<AsyncDevice> {
    let addresses = validate(config)?;
    let name = &config.device;
    let device = DeviceBuilder::new()
        .name(name)
        .mtu(config.mtu)
        .enable(true)
        .build_async()
        .with_context(|| format!("open TUN {name} (check /dev/net/tun and CAP_NET_ADMIN)"))?;
    assign_addresses(device.if_index()?, config, &addresses).await?;
    Ok(device)
}

#[cfg(target_os = "android")]
fn open_android_tun(name: &str, mtu: u16) -> Result<(std::os::fd::OwnedFd, u32)> {
    use std::ffi::CString;
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};

    const TUNSETIFF: u32 = 0x4004_54ca;
    const IFF_TUN: libc::c_short = 0x0001;
    const IFF_NO_PI: libc::c_short = 0x1000;

    let name_bytes = name.as_bytes();
    ensure!(
        name_bytes.len() < libc::IFNAMSIZ,
        "TUN device name too long"
    );

    let raw_fd = ["/dev/tun", "/dev/net/tun"]
        .into_iter()
        .find_map(|path| {
            let c_path = CString::new(path).ok()?;
            // SAFETY: c_path is nul-terminated; flags require no extra args.
            let fd = unsafe {
                libc::open(
                    c_path.as_ptr(),
                    libc::O_RDWR | libc::O_CLOEXEC | libc::O_NONBLOCK,
                )
            };
            (fd >= 0).then_some(fd)
        })
        .ok_or_else(io::Error::last_os_error)
        .with_context(|| format!("open Android TUN {name} (/dev/tun or /dev/net/tun)"))?;
    // SAFETY: raw_fd is a freshly opened descriptor owned solely by `fd`.
    let fd = unsafe { OwnedFd::from_raw_fd(raw_fd) };

    // SAFETY: ifreq is a plain C struct safe to zero-initialize.
    let mut ifr: libc::ifreq = unsafe { std::mem::zeroed() };
    for (dst, &b) in ifr.ifr_name.iter_mut().zip(name_bytes) {
        *dst = b as libc::c_char;
    }
    ifr.ifr_ifru.ifru_flags = IFF_TUN | IFF_NO_PI;
    // SAFETY: fd is live and ifr has valid device name + TUN flags.
    if unsafe { libc::ioctl(fd.as_raw_fd(), TUNSETIFF as libc::Ioctl, &mut ifr) } < 0 {
        return Err(io::Error::last_os_error()).with_context(|| format!("TUNSETIFF {name} failed"));
    }

    // Configure MTU and bring interface UP via a temporary DGRAM socket.
    // SAFETY: standard socket syscall.
    let ctl_raw = unsafe { libc::socket(libc::AF_INET, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, 0) };
    if ctl_raw < 0 {
        return Err(io::Error::last_os_error()).context("socket for TUN interface setup");
    }
    // SAFETY: ctl_raw is newly opened.
    let ctl = unsafe { OwnedFd::from_raw_fd(ctl_raw) };

    // SAFETY: plain C ifreq copy.
    let mut mtu_req: libc::ifreq = unsafe { std::mem::zeroed() };
    mtu_req.ifr_name = ifr.ifr_name;
    mtu_req.ifr_ifru.ifru_mtu = i32::from(mtu);
    // SAFETY: ctl is live and mtu_req is properly populated.
    if unsafe {
        libc::ioctl(
            ctl.as_raw_fd(),
            libc::SIOCSIFMTU as libc::Ioctl,
            &mut mtu_req,
        )
    } < 0
    {
        return Err(io::Error::last_os_error())
            .with_context(|| format!("SIOCSIFMTU {name} failed"));
    }

    // SAFETY: plain C ifreq copy.
    let mut flags_req: libc::ifreq = unsafe { std::mem::zeroed() };
    flags_req.ifr_name = ifr.ifr_name;
    // SAFETY: ctl is live.
    if unsafe {
        libc::ioctl(
            ctl.as_raw_fd(),
            libc::SIOCGIFFLAGS as libc::Ioctl,
            &mut flags_req,
        )
    } < 0
    {
        return Err(io::Error::last_os_error())
            .with_context(|| format!("SIOCGIFFLAGS {name} failed"));
    }
    // SAFETY: accessing valid ifru_flags union field initialized by SIOCGIFFLAGS.
    unsafe {
        flags_req.ifr_ifru.ifru_flags |= (libc::IFF_UP | libc::IFF_RUNNING) as libc::c_short;
        if libc::ioctl(
            ctl.as_raw_fd(),
            libc::SIOCSIFFLAGS as libc::Ioctl,
            &mut flags_req,
        ) < 0
        {
            return Err(io::Error::last_os_error())
                .with_context(|| format!("SIOCSIFFLAGS {name} failed"));
        }
    }

    let c_name = CString::new(name_bytes)?;
    // SAFETY: c_name is nul-terminated.
    let index = unsafe { libc::if_nametoindex(c_name.as_ptr()) };
    ensure!(index != 0, "if_nametoindex failed for {name}");
    Ok((fd, index))
}

#[cfg(target_os = "android")]
pub(crate) async fn open(config: &Config) -> Result<crate::inherited::Device> {
    let addresses = validate(config)?;
    let (fd, index) = open_android_tun(&config.device, config.mtu)?;
    assign_addresses(index, config, &addresses).await?;
    crate::inherited::Device::from_owned_fd(fd).map_err(Into::into)
}
