//! macOS utun device, BSD routing (`NET_RT_DUMP2` + `route`), `auto-route-lan`,
//! and `networksetup` DNS management via `tun-rs` and `calibox-macos`.
#![cfg_attr(not(target_os = "macos"), allow(dead_code))]

#[cfg(target_os = "macos")]
use std::{ffi::CStr, io, mem::size_of};
use std::{
    fs,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    path::{Path, PathBuf},
    process::Command,
    sync::Arc,
};

#[cfg(target_os = "macos")]
use anyhow::bail;
use anyhow::{Context, Result, ensure};
use ipnet::IpNet;
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
#[cfg(target_os = "macos")]
use tun_rs::{AsyncDevice, DeviceBuilder};

use crate::{Config, Stack};
#[cfg(target_os = "macos")]
use crate::{lan, outbound::OutboundInterfaces, stack::PacketDevice};

const NETWORKSETUP: &str = "/usr/sbin/networksetup";
const ROUTE: &str = "/sbin/route";
const IFCONFIG: &str = "/sbin/ifconfig";
/// Only root can write here, unlike `/tmp`, and it outlives a restart, just as the DNS settings do.
const DNS_BACKUP_PATH: &str = "/var/db/calibox-tun-dns-backup.json";

#[cfg(target_os = "macos")]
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
    if !config.auto_route {
        ensure!(!config.strict_route, "strict-route requires auto-route");
        ensure!(!config.auto_route_lan, "auto-route-lan requires auto-route");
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

#[cfg(target_os = "macos")]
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
        let status = Command::new(IFCONFIG)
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

fn run_route_output(args: &[String]) -> Result<std::process::Output> {
    Command::new(ROUTE)
        .args(args)
        .output()
        .context("failed to execute macOS route command")
}

fn run_route(args: &[String]) -> Result<Vec<u8>> {
    let output = run_route_output(args)?;
    ensure!(
        output.status.success(),
        "route {} failed: {}",
        args.join(" "),
        String::from_utf8_lossy(&output.stderr).trim()
    );
    Ok(output.stdout)
}

#[cfg(target_os = "macos")]
fn if_name_to_index(name: &str) -> Option<u32> {
    let c_name = std::ffi::CString::new(name).ok()?;
    // SAFETY: `c_name` is a valid NUL-terminated C string.
    let idx = unsafe { libc::if_nametoindex(c_name.as_ptr()) };
    (idx != 0).then_some(idx)
}

#[cfg(target_os = "macos")]
fn if_index_to_name(idx: u32) -> Option<String> {
    let mut buf = [0 as libc::c_char; libc::IFNAMSIZ];
    // SAFETY: `buf` is writable for `IFNAMSIZ` bytes.
    let ptr = unsafe { libc::if_indextoname(idx, buf.as_mut_ptr()) };
    if ptr.is_null() {
        return None;
    }
    // SAFETY: kernel wrote a NUL-terminated interface name into `buf`.
    Some(
        unsafe { CStr::from_ptr(ptr) }
            .to_string_lossy()
            .into_owned(),
    )
}

fn darwin_sa_roundup(sa_len: u8) -> usize {
    if sa_len == 0 {
        4
    } else {
        ((sa_len as usize) + 3) & !3
    }
}

#[cfg(target_os = "macos")]
fn parse_bsd_netmask(sa: &[u8], family: i32) -> u8 {
    if sa.is_empty() || sa[0] == 0 {
        return 0;
    }
    let len = (sa[0] as usize).min(sa.len());
    let (offset, max_bytes) = match family {
        libc::AF_INET => (4, 4),
        libc::AF_INET6 => (8, 16),
        _ => return 0,
    };
    if len <= offset {
        return 0;
    }
    let end = len.min(offset + max_bytes);
    let mut prefix: u8 = 0;
    for &b in &sa[offset..end] {
        prefix = prefix.saturating_add(b.leading_ones() as u8);
        if b != 0xff {
            break;
        }
    }
    prefix
}

#[cfg(target_os = "macos")]
fn parse_route_ip(sa: &[u8]) -> Option<(i32, IpAddr)> {
    if sa.len() < 2 {
        return None;
    }
    let family = sa[1] as i32;
    match family {
        libc::AF_INET if sa.len() >= 8 => {
            let octets: [u8; 4] = sa[4..8].try_into().ok()?;
            Some((family, IpAddr::V4(Ipv4Addr::from(octets))))
        }
        libc::AF_INET6 if sa.len() >= 24 => {
            let mut octets: [u8; 16] = sa[8..24].try_into().ok()?;
            if octets[0] == 0xfe && (octets[1] & 0xc0) == 0x80 {
                octets[2] = 0;
                octets[3] = 0;
            }
            Some((family, IpAddr::V6(Ipv6Addr::from(octets))))
        }
        _ => None,
    }
}

#[cfg(target_os = "macos")]
struct KernelRoute {
    route: lan::Route,
    flags: i32,
}

#[cfg(target_os = "macos")]
fn dump_kernel_routes(ipv6: bool) -> Vec<KernelRoute> {
    let family = if ipv6 { libc::AF_INET6 } else { libc::AF_INET };
    let mut mib = [
        libc::CTL_NET,
        libc::PF_ROUTE,
        0,
        family,
        libc::NET_RT_DUMP2,
        0,
    ];
    let mut len: usize = 0;
    // SAFETY: null buffer queries the required sysctl byte length.
    if unsafe {
        libc::sysctl(
            mib.as_mut_ptr(),
            mib.len() as u32,
            std::ptr::null_mut(),
            &mut len,
            std::ptr::null_mut(),
            0,
        )
    } != 0
        || len == 0
    {
        return Vec::new();
    }
    let mut buf = vec![0u8; len.saturating_add(4096)];
    let mut actual = buf.len();
    // SAFETY: `buf` is writable for `actual` bytes.
    if unsafe {
        libc::sysctl(
            mib.as_mut_ptr(),
            mib.len() as u32,
            buf.as_mut_ptr().cast(),
            &mut actual,
            std::ptr::null_mut(),
            0,
        )
    } != 0
    {
        return Vec::new();
    }
    let data = &buf[..actual.min(buf.len())];
    let mut out = Vec::new();
    let mut pos = 0usize;
    while pos + size_of::<libc::rt_msghdr2>() <= data.len() {
        // SAFETY: unaligned read of plain integer header struct.
        let hdr = unsafe {
            data.as_ptr()
                .add(pos)
                .cast::<libc::rt_msghdr2>()
                .read_unaligned()
        };
        let msg_len = hdr.rtm_msglen as usize;
        if msg_len < size_of::<libc::rt_msghdr2>() || pos + msg_len > data.len() {
            break;
        }
        let flags = hdr.rtm_flags;
        let skip = libc::RTF_WASCLONED | libc::RTF_LLINFO | libc::RTF_MULTICAST;
        if (flags & libc::RTF_UP) != 0 && (flags & skip) == 0 {
            let mut off = pos + size_of::<libc::rt_msghdr2>();
            let end = pos + msg_len;
            let mut dst: Option<(i32, IpAddr)> = None;
            let mut gw: Option<IpAddr> = None;
            let mut mask_sa: Option<&[u8]> = None;

            for bit in 0..libc::RTAX_MAX {
                if (hdr.rtm_addrs & (1 << bit)) == 0 {
                    continue;
                }
                if off >= end {
                    break;
                }
                let sa_len = data[off];
                let step = darwin_sa_roundup(sa_len);
                let sa_end = (off + sa_len.max(1) as usize).min(end);
                let sa = if sa_len == 0 {
                    &[][..]
                } else {
                    &data[off..sa_end]
                };
                match bit {
                    libc::RTAX_DST => dst = parse_route_ip(sa),
                    libc::RTAX_GATEWAY => {
                        gw = parse_route_ip(sa)
                            .map(|(_, ip)| ip)
                            .filter(|ip| !ip.is_unspecified());
                    }
                    libc::RTAX_NETMASK => mask_sa = Some(sa),
                    _ => {}
                }
                off = off.saturating_add(step);
            }

            if let Some((dst_fam, dst_ip)) = dst
                && dst_fam == family
            {
                let prefix_len = if let Some(m) = mask_sa {
                    parse_bsd_netmask(m, dst_fam)
                } else if (flags & libc::RTF_HOST) != 0 {
                    if ipv6 { 128 } else { 32 }
                } else {
                    0
                };
                if let Ok(net) = IpNet::new(dst_ip, prefix_len) {
                    let system =
                        (flags & libc::RTF_STATIC) == 0 && (flags & libc::RTF_GATEWAY) == 0;
                    out.push(KernelRoute {
                        route: lan::Route {
                            net: net.trunc(),
                            if_index: u32::from(hdr.rtm_index),
                            gateway: gw,
                            system,
                        },
                        flags,
                    });
                }
            }
        }
        pos += msg_len;
    }
    out
}

#[cfg(target_os = "macos")]
fn routing_table(ipv6: bool, exclude_ifindex: u32) -> Vec<lan::Route> {
    dump_kernel_routes(ipv6)
        .into_iter()
        .map(|k| k.route)
        .filter(|r| r.if_index != exclude_ifindex)
        .collect()
}

fn is_split_default_prefix(net: IpNet) -> bool {
    matches!(
        net.to_string().as_str(),
        "0.0.0.0/1" | "128.0.0.0/1" | "::/1" | "8000::/1"
    )
}

#[cfg(target_os = "macos")]
fn sweep_stale_split_routes(current_ifindex: u32) {
    for ipv6 in [false, true] {
        for entry in dump_kernel_routes(ipv6) {
            if entry.route.if_index == current_ifindex || !is_split_default_prefix(entry.route.net)
            {
                continue;
            }
            let iface_missing = if_index_to_name(entry.route.if_index).is_none();
            let stale_reject = (entry.flags & libc::RTF_REJECT) != 0
                && entry.route.gateway.is_some_and(|ip| ip.is_loopback());
            if !iface_missing && !stale_reject {
                continue;
            }
            let cidr = entry.route.net.to_string();
            let mut args = vec!["-n".into(), "delete".into()];
            if ipv6 {
                args.push("-inet6".into());
            }
            args.push("-net".into());
            args.push(cidr.clone());
            if run_route(&args).is_ok() {
                tracing::info!(
                    route = %cidr,
                    if_index = entry.route.if_index,
                    "cleaned stale macOS split route"
                );
            }
        }
    }
}

fn format_gateway_for_route(gw: IpAddr, ifname: Option<&str>) -> String {
    match (gw, ifname) {
        (IpAddr::V6(v6), Some(name)) if v6.is_unicast_link_local() => format!("{v6}%{name}"),
        _ => gw.to_string(),
    }
}

fn split_subnet(net: IpNet) -> Option<[IpNet; 2]> {
    if net.prefix_len() >= net.max_prefix_len() {
        return None;
    }
    let half_prefix = net.prefix_len() + 1;
    match net.trunc() {
        IpNet::V4(v4) => {
            let base = u32::from(v4.network());
            let step = 1u32 << (32 - half_prefix);
            let a = IpNet::V4(ipnet::Ipv4Net::new(Ipv4Addr::from(base), half_prefix).ok()?);
            let b = IpNet::V4(
                ipnet::Ipv4Net::new(Ipv4Addr::from(base.checked_add(step)?), half_prefix).ok()?,
            );
            Some([a, b])
        }
        IpNet::V6(v6) => {
            let base = u128::from(v6.network());
            let step = 1u128 << (128 - half_prefix);
            let a = IpNet::V6(ipnet::Ipv6Net::new(Ipv6Addr::from(base), half_prefix).ok()?);
            let b = IpNet::V6(
                ipnet::Ipv6Net::new(Ipv6Addr::from(base.checked_add(step)?), half_prefix).ok()?,
            );
            Some([a, b])
        }
    }
}

fn route_add_args(net: IpNet, target: RouteTarget) -> (Vec<String>, Vec<String>) {
    let cidr = net.to_string();
    let family: &[&str] = if net.addr().is_ipv6() {
        &["-inet6"]
    } else {
        &[]
    };
    let mut add: Vec<String> = vec!["-n".into(), "add".into()];
    let mut del: Vec<String> = vec!["-n".into(), "delete".into()];
    for f in family {
        add.push((*f).into());
        del.push((*f).into());
    }
    add.push("-net".into());
    del.push("-net".into());
    add.push(cidr.clone());
    del.push(cidr);
    match target {
        RouteTarget::Interface(ifname) => {
            add.push("-interface".into());
            add.push(ifname.clone());
            del.push("-interface".into());
            del.push(ifname);
        }
        RouteTarget::Gateway(gw) => {
            add.push(gw.clone());
            del.push(gw);
        }
    }
    (add, del)
}

enum RouteTarget {
    Interface(String),
    Gateway(String),
}

struct DefaultRouteInfo {
    gateway: Option<IpAddr>,
    ifindex: Option<u32>,
    ifname: Option<String>,
}

fn is_virtual_ifname(name: &str) -> bool {
    name.starts_with("utun") || name.starts_with("tun") || name.starts_with("tap") || name == "lo0"
}

#[cfg(target_os = "macos")]
fn default_route_info(ipv6: bool, exclude_ifname: &str) -> Result<DefaultRouteInfo> {
    let exclude_idx = if_name_to_index(exclude_ifname);
    let mut best_unscoped: Option<(Option<IpAddr>, u32, String)> = None;
    let mut best_any: Option<(Option<IpAddr>, u32, String)> = None;

    for k in dump_kernel_routes(ipv6) {
        if k.route.net.prefix_len() != 0 || Some(k.route.if_index) == exclude_idx {
            continue;
        }
        let Some(name) = if_index_to_name(k.route.if_index) else {
            continue;
        };
        if name == exclude_ifname || is_virtual_ifname(&name) {
            continue;
        }
        let candidate = (k.route.gateway, k.route.if_index, name);
        if (k.flags & libc::RTF_IFSCOPE) == 0 {
            best_unscoped = Some(candidate);
            break;
        }
        if best_any.is_none() {
            best_any = Some(candidate);
        }
    }

    if let Some((gateway, ifindex, ifname)) = best_unscoped.or(best_any) {
        return Ok(DefaultRouteInfo {
            gateway,
            ifindex: Some(ifindex),
            ifname: Some(ifname),
        });
    }

    // Fallback to `route -n get default`.
    let args: Vec<String> = if ipv6 {
        vec!["-n", "get", "-inet6", "default"]
    } else {
        vec!["-n", "get", "default"]
    }
    .into_iter()
    .map(String::from)
    .collect();
    let output = Command::new(ROUTE).args(&args).output()?;
    if !output.status.success() {
        return Ok(DefaultRouteInfo {
            gateway: None,
            ifindex: None,
            ifname: None,
        });
    }
    let text = String::from_utf8_lossy(&output.stdout);
    let mut gateway: Option<IpAddr> = None;
    let mut ifname: Option<String> = None;
    let mut ifindex: Option<u32> = None;
    for line in text.lines() {
        let trimmed = line.trim();
        if gateway.is_none()
            && let Some(gw) = trimmed.strip_prefix("gateway:")
        {
            let gw = gw.trim();
            let ip_str = gw.split('%').next().unwrap_or(gw);
            gateway = ip_str.parse::<IpAddr>().ok();
        }
        if ifname.is_none()
            && let Some(iface) = trimmed.strip_prefix("interface:")
        {
            let iface = iface.trim();
            if !iface.is_empty() && iface != exclude_ifname && !is_virtual_ifname(iface) {
                ifindex = if_name_to_index(iface);
                if ifindex.is_some() {
                    ifname = Some(iface.to_owned());
                }
            }
        }
    }
    Ok(DefaultRouteInfo {
        gateway,
        ifindex,
        ifname,
    })
}

trait CmdRunner: Send + Sync {
    fn run(&self, program: &str, args: &[&str]) -> Result<String>;
}

struct SystemCmdRunner;

impl CmdRunner for SystemCmdRunner {
    fn run(&self, program: &str, args: &[&str]) -> Result<String> {
        let output = Command::new(program)
            .args(args)
            .output()
            .with_context(|| format!("failed to execute {program}"))?;
        ensure!(
            output.status.success(),
            "{program} {} failed: {}",
            args.join(" "),
            String::from_utf8_lossy(&output.stderr).trim()
        );
        Ok(String::from_utf8_lossy(&output.stdout).into_owned())
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct DnsSnapshot {
    service: String,
    servers: Vec<String>,
}

fn parse_dns_servers(text: &str) -> Vec<String> {
    let trimmed = text.trim();
    if trimmed.is_empty() || trimmed.starts_with("There aren't any DNS Servers") {
        return Vec::new();
    }
    trimmed
        .lines()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .collect()
}

fn flush_macos_dns(runner: &dyn CmdRunner) {
    let _ = runner.run("/usr/bin/dscacheutil", &["-flushcache"]);
    let _ = runner.run("/usr/bin/killall", &["-HUP", "mDNSResponder"]);
}

fn save_dns_backup(path: &Path, snaps: &[DnsSnapshot]) {
    if snaps.is_empty() {
        let _ = fs::remove_file(path);
        return;
    }
    let Ok(json) = serde_json::to_vec(snaps) else {
        return;
    };
    if let Some(parent) = path.parent() {
        let _ = fs::create_dir_all(parent);
    }
    let tmp = path.with_extension(format!("json.{}.tmp", std::process::id()));
    if fs::write(&tmp, json).is_ok() && fs::rename(&tmp, path).is_err() {
        let _ = fs::remove_file(&tmp);
    }
}

fn restore_dns_snapshots(runner: &dyn CmdRunner, snaps: &[DnsSnapshot]) -> Vec<DnsSnapshot> {
    let mut remaining = Vec::new();
    let mut restored_any = false;
    for snap in snaps {
        let res = if snap.servers.is_empty() {
            runner.run(NETWORKSETUP, &["-setdnsservers", &snap.service, "Empty"])
        } else {
            let mut args = Vec::with_capacity(2 + snap.servers.len());
            args.push("-setdnsservers");
            args.push(&snap.service);
            for s in &snap.servers {
                args.push(s);
            }
            runner.run(NETWORKSETUP, &args)
        };
        match res {
            Ok(_) => restored_any = true,
            Err(error) => {
                tracing::warn!(service = %snap.service, %error, "failed to restore macOS DNS servers");
                remaining.push(snap.clone());
            }
        }
    }
    if restored_any {
        flush_macos_dns(runner);
    }
    remaining
}

fn recover_stale_dns_with(runner: &dyn CmdRunner, backup_path: &Path) -> Vec<DnsSnapshot> {
    let Ok(raw) = fs::read_to_string(backup_path) else {
        return Vec::new();
    };
    match serde_json::from_str::<Vec<DnsSnapshot>>(&raw) {
        Ok(snaps) => {
            let remaining = restore_dns_snapshots(runner, &snaps);
            save_dns_backup(backup_path, &remaining);
            if remaining.is_empty() {
                tracing::info!("recovered stale macOS TUN DNS settings from crash backup");
            }
            remaining
        }
        Err(error) => {
            tracing::warn!(%error, "removing corrupted macOS TUN DNS backup file");
            let _ = fs::remove_file(backup_path);
            Vec::new()
        }
    }
}

struct DnsEntry {
    snapshot: DnsSnapshot,
    from_stale: bool,
    applied: bool,
}

struct DnsState {
    closed: bool,
    entries: Vec<DnsEntry>,
}

impl DnsState {
    fn snapshots(&self) -> Vec<DnsSnapshot> {
        self.entries.iter().map(|e| e.snapshot.clone()).collect()
    }
}

struct DnsGuard {
    runner: Arc<dyn CmdRunner>,
    dns_ips: Vec<String>,
    backup_path: PathBuf,
    state: Mutex<DnsState>,
}

impl DnsGuard {
    fn install(
        runner: Arc<dyn CmdRunner>,
        dns_ips: Vec<String>,
        services: Vec<String>,
        backup_path: PathBuf,
    ) -> Option<Self> {
        let unrecovered = recover_stale_dns_with(runner.as_ref(), &backup_path);
        if dns_ips.is_empty() || (services.is_empty() && unrecovered.is_empty()) {
            return None;
        }
        let entries = unrecovered
            .into_iter()
            .map(|snapshot| DnsEntry {
                snapshot,
                from_stale: true,
                applied: false,
            })
            .collect();
        let guard = Self {
            runner,
            dns_ips,
            backup_path,
            state: Mutex::new(DnsState {
                closed: false,
                entries,
            }),
        };
        guard.apply_services(services);
        let has_any = !guard.state.lock().entries.is_empty();
        has_any.then_some(guard)
    }

    fn apply_services(&self, services: Vec<String>) {
        let mut state = self.state.lock();
        if state.closed {
            return;
        }
        let mut changed = false;
        for service in services {
            if let Some(pos) = state
                .entries
                .iter()
                .position(|e| e.snapshot.service == service)
            {
                if state.entries[pos].applied {
                    continue;
                }
                let mut args = Vec::with_capacity(2 + self.dns_ips.len());
                args.push("-setdnsservers");
                args.push(&service);
                for ip in &self.dns_ips {
                    args.push(ip);
                }
                match self.runner.run(NETWORKSETUP, &args) {
                    Ok(_) => {
                        state.entries[pos].applied = true;
                        changed = true;
                    }
                    Err(error) => {
                        tracing::warn!(%service, %error, "failed to set macOS TUN DNS servers");
                    }
                }
                continue;
            }
            let prev = match self.runner.run(NETWORKSETUP, &["-getdnsservers", &service]) {
                Ok(out) => parse_dns_servers(&out),
                Err(error) => {
                    tracing::warn!(%service, %error, "failed to read current macOS DNS servers");
                    continue;
                }
            };
            state.entries.push(DnsEntry {
                snapshot: DnsSnapshot {
                    service: service.clone(),
                    servers: prev,
                },
                from_stale: false,
                applied: true,
            });
            save_dns_backup(&self.backup_path, &state.snapshots());
            let mut args = Vec::with_capacity(2 + self.dns_ips.len());
            args.push("-setdnsservers");
            args.push(&service);
            for ip in &self.dns_ips {
                args.push(ip);
            }
            match self.runner.run(NETWORKSETUP, &args) {
                Ok(_) => {
                    changed = true;
                }
                Err(error) => {
                    tracing::warn!(%service, %error, "failed to set macOS TUN DNS servers");
                    if let Some(last) = state.entries.last()
                        && !last.from_stale
                    {
                        state.entries.pop();
                        save_dns_backup(&self.backup_path, &state.snapshots());
                    }
                }
            }
        }
        if changed {
            flush_macos_dns(self.runner.as_ref());
        }
    }

    #[cfg(target_os = "macos")]
    fn refresh(&self) {
        if let Ok(active) = calibox_macos::list_active_network_services() {
            self.apply_services(active.into_iter().map(|s| s.name).collect());
        }
    }

    fn restore_and_close(&self) {
        let snaps = {
            let mut state = self.state.lock();
            if state.closed {
                return;
            }
            state.closed = true;
            state
                .entries
                .drain(..)
                .map(|e| e.snapshot)
                .collect::<Vec<_>>()
        };
        if snaps.is_empty() {
            return;
        }
        let remaining = restore_dns_snapshots(self.runner.as_ref(), &snaps);
        save_dns_backup(&self.backup_path, &remaining);
    }
}

impl Drop for DnsGuard {
    fn drop(&mut self) {
        self.restore_and_close();
    }
}

fn compute_tun_dns_ips(nets: &[IpNet], excluded: &[IpNet]) -> Vec<String> {
    let peers = crate::tun_dns_peers(nets, excluded);
    let mut out: Vec<String> = Vec::new();
    let has_v4_peer = peers.iter().any(IpAddr::is_ipv4);
    let has_v6_peer = peers.iter().any(IpAddr::is_ipv6);
    for ip in peers {
        out.push(ip.to_string());
    }
    if !has_v4_peer && let Some(net) = nets.iter().find(|n| n.addr().is_ipv4()) {
        out.push(net.addr().to_string());
    }
    if !has_v6_peer && let Some(net) = nets.iter().find(|n| n.addr().is_ipv6()) {
        out.push(net.addr().to_string());
    }
    out
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum RouteAddOutcome {
    Added,
    AlreadyExists,
    Failed,
}

fn run_route_add(args: &[String]) -> RouteAddOutcome {
    match run_route_output(args) {
        Ok(out) if out.status.success() => RouteAddOutcome::Added,
        Ok(out)
            if String::from_utf8_lossy(&out.stderr)
                .to_ascii_lowercase()
                .contains("file exists") =>
        {
            RouteAddOutcome::AlreadyExists
        }
        Ok(out) => {
            tracing::warn!(
                args = %args.join(" "),
                stderr = %String::from_utf8_lossy(&out.stderr).trim(),
                "macOS LAN route add failed"
            );
            RouteAddOutcome::Failed
        }
        Err(error) => {
            tracing::warn!(args = %args.join(" "), %error, "macOS LAN route add failed");
            RouteAddOutcome::Failed
        }
    }
}

fn run_route_del(args: &[String]) {
    if let Err(error) = run_route(args) {
        tracing::warn!(args = %args.join(" "), %error, "macOS LAN split-route cleanup failed");
    }
}

trait RouteRunner {
    fn add(&mut self, args: &[String]) -> RouteAddOutcome;
    fn del(&mut self, args: &[String]);
}

struct SystemRouteRunner;

impl RouteRunner for SystemRouteRunner {
    fn add(&mut self, args: &[String]) -> RouteAddOutcome {
        run_route_add(args)
    }

    fn del(&mut self, args: &[String]) {
        run_route_del(args);
    }
}

/// The gateway and the interface behind which it is.
type Pin = (IpNet, String);
type RouteArgs = Vec<String>;
/// A network, its halves and the gateway that must stay reachable.
type Split = (IpNet, [IpNet; 2], Option<Pin>);

#[derive(Default)]
struct LanState {
    closed: bool,
    pins: Vec<(Pin, Option<RouteArgs>)>,
    subnets: Vec<(IpNet, Vec<RouteArgs>)>,
}

impl LanState {
    fn reconcile(
        &mut self,
        ifname: &str,
        wanted: Vec<(IpNet, Option<Pin>)>,
        runner: &mut impl RouteRunner,
    ) {
        if self.closed {
            return;
        }
        let mut splittable: Vec<Split> = Vec::new();
        for (net, gw_pin) in wanted {
            let Some(halves) = split_subnet(net) else {
                continue;
            };
            if !splittable.iter().any(|(other, _, _)| *other == net) {
                splittable.push((net, halves, gw_pin));
            }
        }

        self.subnets.retain(|(net, undo)| {
            let keep = splittable.iter().any(|(w, _, _)| w == net);
            if !keep {
                for del in undo.iter().rev() {
                    runner.del(del);
                }
                tracing::info!(%net, "TUN no longer takes this LAN network");
            }
            keep
        });

        self.pins.retain(|(pin, undo)| {
            let keep = splittable
                .iter()
                .any(|(_, _, gw_pin)| gw_pin.as_ref() == Some(pin));
            if !keep && let Some(del) = undo {
                runner.del(del);
            }
            keep
        });

        let mut failed_pins: Vec<Pin> = Vec::new();
        for (_, _, gw_pin) in &splittable {
            let Some(pin) = gw_pin else {
                continue;
            };
            if self.pins.iter().any(|(p, _)| p == pin) || failed_pins.contains(pin) {
                continue;
            };
            let (add, del) = route_add_args(pin.0, RouteTarget::Interface(pin.1.clone()));
            match runner.add(&add) {
                RouteAddOutcome::Added => self.pins.push((pin.clone(), Some(del))),
                RouteAddOutcome::AlreadyExists => self.pins.push((pin.clone(), None)),
                RouteAddOutcome::Failed => failed_pins.push(pin.clone()),
            }
        }

        if !failed_pins.is_empty() {
            self.subnets.retain(|(net, undo)| {
                let pin_failed = splittable.iter().any(|(w, _, gw_pin)| {
                    w == net && gw_pin.as_ref().is_some_and(|p| failed_pins.contains(p))
                });
                if pin_failed {
                    for del in undo.iter().rev() {
                        runner.del(del);
                    }
                    tracing::info!(%net, "TUN no longer takes this LAN network");
                }
                !pin_failed
            });
        }

        for (net, halves, gw_pin) in &splittable {
            if gw_pin.as_ref().is_some_and(|p| failed_pins.contains(p)) {
                continue;
            }
            if self.subnets.iter().any(|(other, _)| other == net) {
                continue;
            }
            let mut undo = Vec::with_capacity(2);
            let mut ok = true;
            for &half in halves {
                let (add, del) = route_add_args(half, RouteTarget::Interface(ifname.to_owned()));
                match runner.add(&add) {
                    RouteAddOutcome::Added => undo.push(del),
                    RouteAddOutcome::AlreadyExists | RouteAddOutcome::Failed => {
                        ok = false;
                        break;
                    }
                }
            }
            if ok {
                tracing::info!(%net, "TUN takes this LAN network");
                self.subnets.push((*net, undo));
            } else {
                for del in undo.iter().rev() {
                    runner.del(del);
                }
            }
        }

        self.pins.retain(|(pin, undo)| {
            let used = self.subnets.iter().any(|(net, _)| {
                splittable
                    .iter()
                    .any(|(w, _, gw_pin)| w == net && gw_pin.as_ref() == Some(pin))
            });
            if !used && let Some(del) = undo {
                runner.del(del);
            }
            used
        });
    }

    fn clear(&mut self, runner: &mut impl RouteRunner) {
        self.closed = true;
        for (_, undo) in self.subnets.drain(..) {
            for del in undo.iter().rev() {
                runner.del(del);
            }
        }
        for (_, undo) in self.pins.drain(..) {
            if let Some(del) = undo {
                runner.del(&del);
            }
        }
    }
}

/// Captures LAN subnets behind the active physical default interface by splitting
/// each `/N` prefix into two `/(N+1)` halves pointing to `utun` (BSD forbids
/// duplicate `(dest, mask)` routes alongside `en0`'s connected route).
struct LanRoutes {
    ifname: String,
    tun_ifindex: u32,
    families: Vec<bool>,
    excluded: Vec<IpNet>,
    state: Mutex<LanState>,
}

impl LanRoutes {
    #[cfg(target_os = "macos")]
    fn update(&self) {
        let mut wanted: Vec<(IpNet, Option<Pin>)> = Vec::new();
        for &ipv6 in &self.families {
            let Ok(def) = default_route_info(ipv6, &self.ifname) else {
                continue;
            };
            let (Some(out_idx), Some(out_name)) = (def.ifindex, def.ifname) else {
                continue;
            };
            let table = routing_table(ipv6, self.tun_ifindex);
            let gw_pin = def
                .gateway
                .filter(|gw| lan::gateway(&table, out_idx, IpNet::from(*gw)).is_none())
                .map(|gw| (IpNet::from(gw), out_name));
            for net in lan::networks(&table, out_idx, &self.excluded) {
                wanted.push((net, gw_pin.clone()));
            }
        }
        self.state
            .lock()
            .reconcile(&self.ifname, wanted, &mut SystemRouteRunner);
    }

    fn cleanup_and_close(&self) {
        self.state.lock().clear(&mut SystemRouteRunner);
    }
}

impl Drop for LanRoutes {
    fn drop(&mut self) {
        self.state.get_mut().clear(&mut SystemRouteRunner);
    }
}

#[cfg(target_os = "macos")]
#[derive(Default)]
pub(crate) struct Routes {
    undo: Vec<Vec<String>>,
    bound_outbound: bool,
    outbound: Option<OutboundState>,
    lan: Option<Arc<LanRoutes>>,
    dns: Option<Arc<DnsGuard>>,
}

#[cfg(target_os = "macos")]
struct OutboundState {
    ifname: String,
    need_v4: bool,
    need_v6: bool,
    initial: OutboundInterfaces,
}

#[cfg(target_os = "macos")]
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

#[cfg(target_os = "macos")]
impl Routes {
    fn add(&mut self, args: Vec<String>, del_args: Vec<String>) -> Result<()> {
        run_route(&args)?;
        self.undo.push(del_args);
        Ok(())
    }

    fn add_ignore_exists(&mut self, args: Vec<String>, del_args: Vec<String>) -> Result<()> {
        let output = run_route_output(&args)?;
        if output.status.success() {
            self.undo.push(del_args);
            return Ok(());
        }
        let stderr = String::from_utf8_lossy(&output.stderr);
        if stderr.to_ascii_lowercase().contains("file exists") {
            return Ok(());
        }
        bail!("route {} failed: {}", args.join(" "), stderr.trim());
    }

    pub(crate) fn install(config: &Config, ifname: &str) -> Result<Self> {
        let mut routes = Self::default();
        if !config.auto_route {
            recover_stale_dns_with(&SystemCmdRunner, Path::new(DNS_BACKUP_PATH));
            return Ok(routes);
        }
        let nets = validate(config)?;
        let tun_ifindex = if_name_to_index(ifname).unwrap_or(0);
        sweep_stale_split_routes(tun_ifindex);

        let has_v4 = nets.iter().any(|n| n.addr().is_ipv4());
        let has_v6 = nets.iter().any(|n| n.addr().is_ipv6());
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

        if config.auto_route_lan {
            let families = [has_v4.then_some(false), has_v6.then_some(true)];
            let lan = Arc::new(LanRoutes {
                ifname: ifname.to_owned(),
                tun_ifindex,
                families: families.into_iter().flatten().collect(),
                excluded: excluded.clone(),
                state: Mutex::default(),
            });
            routes.lan = Some(lan);
        }

        if has_v4 {
            let table = routing_table(false, tun_ifindex);
            let def_gw = default_v4.as_ref().and_then(|d| d.gateway);
            let def_ifidx = default_v4.as_ref().and_then(|d| d.ifindex);
            let def_ifname = default_v4.as_ref().and_then(|d| d.ifname.as_deref());
            for net in excluded.iter().filter(|n| n.addr().is_ipv4()) {
                let gw = def_ifidx
                    .and_then(|idx| lan::gateway(&table, idx, *net))
                    .or(def_gw);
                if let Some(gw) = gw {
                    let (add, del) = route_add_args(
                        *net,
                        RouteTarget::Gateway(format_gateway_for_route(gw, def_ifname)),
                    );
                    routes.add_ignore_exists(add, del)?;
                } else if let Some(phys) = def_ifname {
                    let (add, del) = route_add_args(*net, RouteTarget::Interface(phys.to_owned()));
                    routes.add_ignore_exists(add, del)?;
                } else {
                    bail!("route-exclude-address {net} requires an existing IPv4 default route");
                }
            }
            for split in ["0.0.0.0/1", "128.0.0.0/1"] {
                let (add, del) =
                    route_add_args(split.parse()?, RouteTarget::Interface(ifname.to_owned()));
                routes.add(add, del)?;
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
            let table = routing_table(true, tun_ifindex);
            let def_gw = default_v6.as_ref().and_then(|d| d.gateway);
            let def_ifidx = default_v6.as_ref().and_then(|d| d.ifindex);
            let def_ifname = default_v6.as_ref().and_then(|d| d.ifname.as_deref());
            for net in excluded.iter().filter(|n| n.addr().is_ipv6()) {
                let gw = def_ifidx
                    .and_then(|idx| lan::gateway(&table, idx, *net))
                    .or(def_gw);
                if let Some(gw) = gw {
                    let (add, del) = route_add_args(
                        *net,
                        RouteTarget::Gateway(format_gateway_for_route(gw, def_ifname)),
                    );
                    routes.add_ignore_exists(add, del)?;
                } else if let Some(phys) = def_ifname {
                    let (add, del) = route_add_args(*net, RouteTarget::Interface(phys.to_owned()));
                    routes.add_ignore_exists(add, del)?;
                } else {
                    tracing::warn!(%net, "skipping route-exclude-address: the host has no IPv6 default gateway");
                }
            }
            for split in ["::/1", "8000::/1"] {
                let (add, del) =
                    route_add_args(split.parse()?, RouteTarget::Interface(ifname.to_owned()));
                routes.add(add, del)?;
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
                        "add".into(),
                        "-inet6".into(),
                        "-net".into(),
                        split.into(),
                    ]
                    .into_iter()
                    .enumerate()
                    .map(|(i, s)| if i == 1 { "delete".into() } else { s })
                    .collect(),
                )?;
            }
        }

        if let Some(lan) = routes.lan.as_ref() {
            lan.update();
        }

        if config.dns_enabled || config.dns_hijack {
            let dns_ips = compute_tun_dns_ips(&nets, &excluded);
            let services = calibox_macos::list_active_network_services()
                .map(|list| list.into_iter().map(|s| s.name).collect())
                .unwrap_or_default();
            routes.dns = DnsGuard::install(
                Arc::new(SystemCmdRunner),
                dns_ips,
                services,
                PathBuf::from(DNS_BACKUP_PATH),
            )
            .map(Arc::new);
        } else {
            recover_stale_dns_with(&SystemCmdRunner, Path::new(DNS_BACKUP_PATH));
        }

        Ok(routes)
    }

    /// Keeps the outbound interface binding, `auto-route-lan` split routes, and
    /// `networksetup` DNS settings in step with the physical default route.
    pub(crate) async fn follow_default_route(&self) {
        let Some(state) = &self.outbound else {
            return std::future::pending().await;
        };
        let (ifname, need_v4, need_v6) = (state.ifname.clone(), state.need_v4, state.need_v6);
        let lan = self.lan.clone();
        let dns = self.dns.clone();
        let mut net_changes = calibox_transport::net::subscribe_network_changes();

        let follow_outbound = crate::outbound::follow_default_route(
            state.initial,
            need_v4,
            need_v6,
            Arc::new(move || resolve_outbound(&ifname, need_v4, need_v6)),
            |next| calibox_transport::net::set_outbound_interface(next.v4, next.v6),
            calibox_transport::net::subscribe_network_changes(),
        );
        let follow_lan_and_dns = async move {
            if lan.is_none() && dns.is_none() {
                return std::future::pending().await;
            }
            loop {
                if net_changes.changed().await.is_err() {
                    return std::future::pending().await;
                }
                let lan_ref = lan.clone();
                let dns_ref = dns.clone();
                let _ = tokio::task::spawn_blocking(move || {
                    if let Some(l) = lan_ref {
                        l.update();
                    }
                    if let Some(d) = dns_ref {
                        d.refresh();
                    }
                })
                .await;
            }
        };

        tokio::select! {
            () = follow_outbound => {}
            () = follow_lan_and_dns => {}
        }
    }
}

#[cfg(target_os = "macos")]
impl Drop for Routes {
    fn drop(&mut self) {
        // Restore DNS and LAN routes synchronously before removing main split routes,
        // even if a background `spawn_blocking` refresh still holds an `Arc` clone.
        if let Some(dns) = self.dns.take() {
            dns.restore_and_close();
        }
        if let Some(lan) = self.lan.take() {
            lan.cleanup_and_close();
        }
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    #[derive(Default)]
    struct MockCmdRunner {
        calls: Arc<Mutex<Vec<Vec<String>>>>,
        responses: HashMap<String, String>,
    }

    impl CmdRunner for MockCmdRunner {
        fn run(&self, program: &str, args: &[&str]) -> Result<String> {
            let mut full = Vec::with_capacity(1 + args.len());
            full.push(program.to_owned());
            full.extend(args.iter().map(|s| (*s).to_owned()));
            let key = full.join(" ");
            self.calls.lock().push(full);
            Ok(self.responses.get(&key).cloned().unwrap_or_default())
        }
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn validate_checks_utun_name_stack_fd_and_auto_route_lan() {
        let mut cfg = Config {
            auto_route: true,
            auto_route_lan: true,
            ..Config::default()
        };
        assert!(validate(&cfg).is_ok());

        cfg.auto_route = false;
        assert!(validate(&cfg).is_err());

        cfg.auto_route_lan = false;
        cfg.file_descriptor = Some(3);
        assert!(validate(&cfg).is_err());

        cfg.file_descriptor = None;
        cfg.device = "calibox0".into();
        assert!(validate(&cfg).is_err());

        cfg.device = "utun7".into();
        cfg.stack = Stack::Mixed;
        assert!(validate(&cfg).is_err());
    }

    #[test]
    fn formats_link_local_gateways_and_splits_subnets() {
        assert_eq!(
            format_gateway_for_route("fe80::1".parse().unwrap(), Some("en0")),
            "fe80::1%en0"
        );
        assert_eq!(
            format_gateway_for_route("192.168.1.1".parse().unwrap(), Some("en0")),
            "192.168.1.1"
        );
        assert_eq!(
            format_gateway_for_route("2001:db8::1".parse().unwrap(), Some("en0")),
            "2001:db8::1"
        );

        let [a4, b4] = split_subnet("192.168.1.0/24".parse().unwrap()).unwrap();
        assert_eq!(a4, "192.168.1.0/25".parse().unwrap());
        assert_eq!(b4, "192.168.1.128/25".parse().unwrap());

        let [a6, b6] = split_subnet("2001:db8:1::/64".parse().unwrap()).unwrap();
        assert_eq!(a6, "2001:db8:1::/65".parse().unwrap());
        assert_eq!(b6, "2001:db8:1:0:8000::/65".parse().unwrap());

        assert!(split_subnet("192.168.1.1/32".parse().unwrap()).is_none());
        assert!(split_subnet("2001:db8::1/128".parse().unwrap()).is_none());
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn routing_table_is_readable_on_macos() {
        let table = routing_table(false, u32::MAX);
        assert!(!table.is_empty());
    }

    #[test]
    fn dns_guard_snapshots_sets_restores_and_recovers() {
        let backup = std::env::temp_dir().join(format!(
            "calibox-macos-dns-test-{}.json",
            std::process::id()
        ));
        let _ = fs::remove_file(&backup);

        let calls = Arc::new(Mutex::new(Vec::new()));
        let mut responses = HashMap::new();
        responses.insert(
            format!("{NETWORKSETUP} -getdnsservers Wi-Fi"),
            "There aren't any DNS Servers set on Wi-Fi.\n".into(),
        );
        let runner = Arc::new(MockCmdRunner {
            calls: calls.clone(),
            responses,
        });

        {
            let _guard = DnsGuard::install(
                runner.clone(),
                vec!["172.19.0.2".into()],
                vec!["Wi-Fi".into()],
                backup.clone(),
            )
            .expect("DnsGuard should install");
            assert!(backup.exists());
            let rec = calls.lock().clone();
            assert!(rec.contains(&vec![
                NETWORKSETUP.into(),
                "-setdnsservers".into(),
                "Wi-Fi".into(),
                "172.19.0.2".into()
            ]));
        }

        assert!(!backup.exists());
        let rec = calls.lock().clone();
        assert!(rec.contains(&vec![
            NETWORKSETUP.into(),
            "-setdnsservers".into(),
            "Wi-Fi".into(),
            "Empty".into()
        ]));

        // Stale recovery
        let stale = vec![DnsSnapshot {
            service: "Ethernet".into(),
            servers: vec!["1.1.1.1".into(), "8.8.8.8".into()],
        }];
        fs::write(&backup, serde_json::to_vec(&stale).unwrap()).unwrap();
        let rec_calls = Arc::new(Mutex::new(Vec::new()));
        let rec_runner = MockCmdRunner {
            calls: rec_calls.clone(),
            responses: HashMap::new(),
        };
        recover_stale_dns_with(&rec_runner, &backup);
        assert!(!backup.exists());
        let rec2 = rec_calls.lock().clone();
        assert!(rec2.contains(&vec![
            NETWORKSETUP.into(),
            "-setdnsservers".into(),
            "Ethernet".into(),
            "1.1.1.1".into(),
            "8.8.8.8".into()
        ]));
    }

    #[test]
    fn lan_routes_keeps_shared_gateway_pin_and_moves_it_across_interfaces() {
        use std::collections::BTreeMap;

        // Simulates BSD's single-(dest, mask) kernel routing table: `route add` returns
        // AlreadyExists when a prefix is already present, and `route delete` removes it
        // only when the target interface matches.
        #[derive(Default)]
        struct FakeRouteTable {
            routes: BTreeMap<String, String>,
        }

        impl RouteRunner for FakeRouteTable {
            fn add(&mut self, args: &[String]) -> RouteAddOutcome {
                // ["-n", "add", (optional "-inet6"), "-net", cidr, "-interface", iface]
                let net_pos = args.iter().position(|a| a == "-net").unwrap();
                let cidr = &args[net_pos + 1];
                let iface = &args[net_pos + 3];
                if self.routes.contains_key(cidr) {
                    return RouteAddOutcome::AlreadyExists;
                }
                self.routes.insert(cidr.clone(), iface.clone());
                RouteAddOutcome::Added
            }

            fn del(&mut self, args: &[String]) {
                let net_pos = args.iter().position(|a| a == "-net").unwrap();
                let cidr = &args[net_pos + 1];
                let iface = &args[net_pos + 3];
                if self.routes.get(cidr) == Some(iface) {
                    self.routes.remove(cidr);
                }
            }
        }

        let mut table = FakeRouteTable::default();
        let mut state = LanState::default();
        let gw: IpNet = "192.168.1.1/32".parse().unwrap();
        let net_a: IpNet = "10.0.0.0/8".parse().unwrap();
        let net_b: IpNet = "192.168.1.0/24".parse().unwrap();

        // Both LAN subnets share the same default gateway pin on en0.
        state.reconcile(
            "utun7",
            vec![
                (net_a, Some((gw, "en0".into()))),
                (net_b, Some((gw, "en0".into()))),
            ],
            &mut table,
        );
        assert_eq!(
            table.routes.get("192.168.1.1/32").map(String::as_str),
            Some("en0")
        );
        assert_eq!(
            table.routes.get("10.0.0.0/9").map(String::as_str),
            Some("utun7")
        );
        assert_eq!(
            table.routes.get("192.168.1.0/25").map(String::as_str),
            Some("utun7")
        );

        // First subnet disappears while second subnet still needs the gateway pin.
        state.reconcile("utun7", vec![(net_b, Some((gw, "en0".into())))], &mut table);
        assert!(!table.routes.contains_key("10.0.0.0/9"));
        assert!(!table.routes.contains_key("10.128.0.0/9"));
        assert_eq!(
            table.routes.get("192.168.1.1/32").map(String::as_str),
            Some("en0"),
            "shared gateway pin must remain while 192.168.1.0/24 is still routed into utun"
        );
        assert_eq!(
            table.routes.get("192.168.1.0/25").map(String::as_str),
            Some("utun7")
        );

        // Default route switches from en0 to en1 on the same LAN subnet.
        state.reconcile("utun7", vec![(net_b, Some((gw, "en1".into())))], &mut table);
        assert_eq!(
            table.routes.get("192.168.1.1/32").map(String::as_str),
            Some("en1"),
            "gateway pin must move to the new default physical interface"
        );

        // Teardown removes both split routes and our gateway pin, but preserves external pins.
        state.clear(&mut table);
        assert!(table.routes.is_empty());

        table.routes.insert("192.168.1.1/32".into(), "en1".into());
        state.reconcile("utun7", vec![(net_b, Some((gw, "en1".into())))], &mut table);
        state.clear(&mut table);
        assert_eq!(
            table.routes.get("192.168.1.1/32").map(String::as_str),
            Some("en1"),
            "pre-existing external gateway route must not be deleted"
        );
    }

    #[test]
    fn dns_backup_never_captures_tun_dns_after_failed_restore() {
        let backup = std::env::temp_dir().join(format!(
            "calibox-macos-dns-fail-test-{}.json",
            std::process::id()
        ));
        let _ = fs::remove_file(&backup);

        struct StatefulDnsRunner {
            servers: Mutex<HashMap<String, Vec<String>>>,
            fail_next_sets: Mutex<usize>,
        }

        impl CmdRunner for StatefulDnsRunner {
            fn run(&self, program: &str, args: &[&str]) -> Result<String> {
                if program != NETWORKSETUP {
                    return Ok(String::new());
                }
                match args {
                    ["-getdnsservers", svc] => {
                        let map = self.servers.lock();
                        let list = map.get(*svc).cloned().unwrap_or_default();
                        if list.is_empty() {
                            Ok(format!("There aren't any DNS Servers set on {svc}.\n"))
                        } else {
                            Ok(format!("{}\n", list.join("\n")))
                        }
                    }
                    ["-setdnsservers", svc, rest @ ..] => {
                        let mut fail = self.fail_next_sets.lock();
                        if *fail > 0 {
                            *fail -= 1;
                            anyhow::bail!("simulated preferences lock contention");
                        }
                        drop(fail);
                        let next = if rest == ["Empty"] {
                            Vec::new()
                        } else {
                            rest.iter().map(|s| (*s).to_owned()).collect()
                        };
                        self.servers.lock().insert((*svc).to_owned(), next);
                        Ok(String::new())
                    }
                    _ => Ok(String::new()),
                }
            }
        }

        // Simulate crash after Run 1: backup holds user's 1.1.1.1, OS holds our 172.19.0.2.
        let orig = vec![DnsSnapshot {
            service: "Wi-Fi".into(),
            servers: vec!["1.1.1.1".into()],
        }];
        fs::write(&backup, serde_json::to_vec(&orig).unwrap()).unwrap();

        let runner = Arc::new(StatefulDnsRunner {
            servers: Mutex::new(HashMap::from([("Wi-Fi".into(), vec!["172.19.0.2".into()])])),
            // First `-setdnsservers` (during stale recovery) fails; later ones succeed.
            fail_next_sets: Mutex::new(1),
        });

        {
            let _guard = DnsGuard::install(
                runner.clone(),
                vec!["172.19.0.2".into()],
                vec!["Wi-Fi".into()],
                backup.clone(),
            );
            let saved: Vec<DnsSnapshot> =
                serde_json::from_slice(&fs::read(&backup).expect("backup must stay on disk"))
                    .unwrap();
            assert_eq!(
                saved, orig,
                "backup must keep user's 1.1.1.1 rather than overwriting with 172.19.0.2"
            );
        }

        // After clean drop, Wi-Fi must hold user's 1.1.1.1, not our 172.19.0.2.
        assert_eq!(
            runner.servers.lock().get("Wi-Fi").cloned(),
            Some(vec!["1.1.1.1".into()])
        );
        assert!(!backup.exists());

        // Also test failed restore during Drop (e.g. reload contention): backup must remain
        // so the reloaded generation still recovers 1.1.1.1 instead of snapshotting 172.19.0.2.
        {
            let _guard = DnsGuard::install(
                runner.clone(),
                vec!["172.19.0.2".into()],
                vec!["Wi-Fi".into()],
                backup.clone(),
            )
            .unwrap();
            assert_eq!(
                runner.servers.lock().get("Wi-Fi").cloned(),
                Some(vec!["172.19.0.2".into()])
            );
            *runner.fail_next_sets.lock() = 1;
        }
        assert!(
            backup.exists(),
            "failed restore on drop must keep backup file for next generation"
        );
        {
            let _reloaded = DnsGuard::install(
                runner.clone(),
                vec!["172.19.0.2".into()],
                vec!["Wi-Fi".into()],
                backup.clone(),
            )
            .unwrap();
            let saved: Vec<DnsSnapshot> =
                serde_json::from_slice(&fs::read(&backup).unwrap()).unwrap();
            assert_eq!(saved, orig);
        }
        assert_eq!(
            runner.servers.lock().get("Wi-Fi").cloned(),
            Some(vec!["1.1.1.1".into()])
        );
        assert!(!backup.exists());

        // Teardown via `restore_and_close` restores DNS immediately even while a
        // background refresh task holds an `Arc<DnsGuard>`, and blocks late refreshes.
        let shared = Arc::new(
            DnsGuard::install(
                runner.clone(),
                vec!["172.19.0.2".into()],
                vec!["Wi-Fi".into()],
                backup.clone(),
            )
            .unwrap(),
        );
        let bg_clone = shared.clone();
        shared.restore_and_close();
        assert_eq!(
            runner.servers.lock().get("Wi-Fi").cloned(),
            Some(vec!["1.1.1.1".into()]),
            "DNS must be restored before Routes::drop finishes even with a live Arc clone"
        );
        assert!(!backup.exists());
        bg_clone.apply_services(vec!["Wi-Fi".into()]);
        assert_eq!(
            runner.servers.lock().get("Wi-Fi").cloned(),
            Some(vec!["1.1.1.1".into()]),
            "late background refresh after close must not re-apply TUN DNS"
        );
        assert!(!backup.exists());
    }
}
