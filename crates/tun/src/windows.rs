//! Windows Wintun device, pure-Rust `iphlpapi` routes, DNS settings, and dynamic WFP guard.
use std::{
    collections::HashSet,
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    os::windows::ffi::OsStrExt,
    path::{Path, PathBuf},
};

use anyhow::{Context, Result, bail, ensure};
use ipnet::IpNet;
use tun_rs::{AsyncDevice, DeviceBuilder};
use windows_sys::Win32::{
    Foundation::{ERROR_NOT_FOUND, ERROR_OBJECT_ALREADY_EXISTS, NO_ERROR},
    NetworkManagement::{
        IpHelper::{
            ConvertInterfaceAliasToLuid, ConvertInterfaceLuidToGuid, CreateIpForwardEntry2,
            DNS_INTERFACE_SETTINGS, DNS_INTERFACE_SETTINGS_VERSION1, DNS_SETTING_IPV6,
            DNS_SETTING_NAMESERVER, DeleteIpForwardEntry2, FreeMibTable, GetIpForwardTable2,
            GetIpInterfaceEntry, IP_ADDRESS_PREFIX, MIB_IPFORWARD_ROW2, MIB_IPFORWARD_TABLE2,
            MIB_IPINTERFACE_ROW, SetIpInterfaceEntry,
        },
        Ndis::NET_LUID_LH,
    },
    Networking::WinSock::{
        ADDRESS_FAMILY, AF_INET, AF_INET6, IN_ADDR, IN_ADDR_0, IN6_ADDR, IN6_ADDR_0,
        MIB_IPPROTO_NETMGMT, SOCKADDR_IN, SOCKADDR_IN6, SOCKADDR_IN6_0, SOCKADDR_INET,
    },
    System::LibraryLoader::{GetModuleHandleW, GetProcAddress},
};

use crate::{Config, Stack, outbound::OutboundInterfaces, stack::PacketDevice, windows_wfp};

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

/// Resolve `wintun.dll` safely without searching the untrusted current working directory.
fn resolve_wintun_dll_from(exe_dir: Option<&Path>, system_root: Option<&Path>) -> Option<PathBuf> {
    if let Some(dir) = exe_dir {
        let candidate = dir.join("wintun.dll");
        if candidate.is_file() {
            return Some(candidate);
        }
    }
    if let Some(root) = system_root {
        let candidate = root.join("System32").join("wintun.dll");
        if candidate.is_file() {
            return Some(candidate);
        }
    }
    None
}

fn resolve_wintun_dll() -> Result<PathBuf> {
    let exe_dir = std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(Path::to_path_buf));
    let sys_root = std::env::var_os("SystemRoot").map(PathBuf::from);
    resolve_wintun_dll_from(exe_dir.as_deref(), sys_root.as_deref()).ok_or_else(|| {
        anyhow::anyhow!(
            "wintun.dll not found next to the executable or in System32; place the official signed wintun.dll beside calibox-core.exe"
        )
    })
}

pub(crate) async fn open(config: &Config) -> Result<AsyncDevice> {
    let addresses = validate(config)?;
    let wintun_dll = resolve_wintun_dll()?;
    let mut builder = DeviceBuilder::new()
        .name(&config.device)
        .mtu(config.mtu)
        .wintun_file(wintun_dll.to_string_lossy().into_owned())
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
            "open Windows Wintun adapter {} using {} (requires Administrator privileges)",
            config.device,
            wintun_dll.display()
        )
    })
}

struct MibTableGuard(*mut MIB_IPFORWARD_TABLE2);
impl Drop for MibTableGuard {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: returned by GetIpForwardTable2.
            unsafe {
                FreeMibTable(self.0.cast());
            }
        }
    }
}

fn to_wide_nul(s: &str) -> Vec<u16> {
    std::ffi::OsStr::new(s)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect()
}

fn ip_to_sockaddr_inet(ip: IpAddr) -> SOCKADDR_INET {
    match ip {
        IpAddr::V4(v4) => SOCKADDR_INET {
            Ipv4: SOCKADDR_IN {
                sin_family: AF_INET,
                sin_port: 0,
                sin_addr: IN_ADDR {
                    S_un: IN_ADDR_0 {
                        S_addr: u32::from_ne_bytes(v4.octets()),
                    },
                },
                sin_zero: [0; 8],
            },
        },
        IpAddr::V6(v6) => SOCKADDR_INET {
            Ipv6: SOCKADDR_IN6 {
                sin6_family: AF_INET6,
                sin6_port: 0,
                sin6_flowinfo: 0,
                sin6_addr: IN6_ADDR {
                    u: IN6_ADDR_0 { Byte: v6.octets() },
                },
                Anonymous: SOCKADDR_IN6_0 { sin6_scope_id: 0 },
            },
        },
    }
}

fn sockaddr_inet_to_ip(si: &SOCKADDR_INET) -> Option<IpAddr> {
    // SAFETY: `si_family` identifies the active union field.
    match unsafe { si.si_family } {
        AF_INET => {
            let addr = unsafe { si.Ipv4.sin_addr.S_un.S_addr };
            Some(IpAddr::V4(Ipv4Addr::from(u32::from_be(addr))))
        }
        AF_INET6 => {
            let bytes = unsafe { si.Ipv6.sin6_addr.u.Byte };
            Some(IpAddr::V6(Ipv6Addr::from(bytes)))
        }
        _ => None,
    }
}

fn ipnet_to_prefix(net: IpNet) -> IP_ADDRESS_PREFIX {
    let trunc = net.trunc();
    IP_ADDRESS_PREFIX {
        Prefix: ip_to_sockaddr_inet(trunc.addr()),
        PrefixLength: trunc.prefix_len(),
    }
}

fn make_forward_row(if_index: u32, dest: IpNet, gateway: Option<IpAddr>) -> MIB_IPFORWARD_ROW2 {
    // Match Microsoft's documented `InitializeIpForwardEntry` defaults without calling
    // the unimplemented stub exported by Wine's `iphlpapi.dll`.
    // SAFETY: MIB_IPFORWARD_ROW2 is plain data where all-zero is a valid base state.
    let mut row: MIB_IPFORWARD_ROW2 = unsafe { std::mem::zeroed() };
    row.InterfaceIndex = if_index;
    row.DestinationPrefix = ipnet_to_prefix(dest);
    let nh = gateway.unwrap_or_else(|| match dest {
        IpNet::V4(_) => IpAddr::V4(Ipv4Addr::UNSPECIFIED),
        IpNet::V6(_) => IpAddr::V6(Ipv6Addr::UNSPECIFIED),
    });
    row.NextHop = ip_to_sockaddr_inet(nh);
    row.ValidLifetime = u32::MAX;
    row.PreferredLifetime = u32::MAX;
    row.Metric = 0;
    row.Protocol = MIB_IPPROTO_NETMGMT;
    row
}

fn interface_metric(family: ADDRESS_FAMILY, if_index: u32) -> Option<(bool, u32)> {
    // SAFETY: zero-initialized plain data struct filled by GetIpInterfaceEntry.
    let mut row: MIB_IPINTERFACE_ROW = unsafe { std::mem::zeroed() };
    row.Family = family;
    row.InterfaceIndex = if_index;
    // SAFETY: valid writable MIB_IPINTERFACE_ROW.
    if unsafe { GetIpInterfaceEntry(&mut row) } == NO_ERROR {
        Some((row.UseAutomaticMetric, row.Metric))
    } else {
        None
    }
}

fn set_interface_metric(family: ADDRESS_FAMILY, if_index: u32, automatic: bool, metric: u32) {
    // SAFETY: zero-initialized plain data struct populated via GetIpInterfaceEntry first.
    let mut row: MIB_IPINTERFACE_ROW = unsafe { std::mem::zeroed() };
    row.Family = family;
    row.InterfaceIndex = if_index;
    if unsafe { GetIpInterfaceEntry(&mut row) } != NO_ERROR {
        return;
    }
    row.UseAutomaticMetric = automatic;
    row.Metric = metric;
    row.SitePrefixLength = 0;
    let rc = unsafe { SetIpInterfaceEntry(&mut row) };
    if rc != NO_ERROR {
        tracing::warn!(
            win32 = rc,
            if_index,
            family,
            metric,
            "SetIpInterfaceEntry failed"
        );
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct DefaultRoute {
    if_index: u32,
    gateway: Option<IpAddr>,
    metric: u32,
}

fn default_route(ipv6: bool, exclude_if_index: u32) -> Result<Option<DefaultRoute>> {
    let family = if ipv6 { AF_INET6 } else { AF_INET };
    let mut table: *mut MIB_IPFORWARD_TABLE2 = std::ptr::null_mut();
    // SAFETY: allocates table on NO_ERROR, freed by MibTableGuard.
    let rc = unsafe { GetIpForwardTable2(family, &mut table) };
    if rc != NO_ERROR || table.is_null() {
        return Ok(None);
    }
    let _guard = MibTableGuard(table);
    let count = unsafe { (*table).NumEntries } as usize;
    let rows = unsafe { std::slice::from_raw_parts((*table).Table.as_ptr(), count) };

    let mut best: Option<DefaultRoute> = None;
    for row in rows {
        if row.DestinationPrefix.PrefixLength != 0 || row.InterfaceIndex == exclude_if_index {
            continue;
        }
        let iface_metric = interface_metric(family, row.InterfaceIndex)
            .map(|(_, m)| m)
            .unwrap_or(0);
        let eff_metric = row.Metric.saturating_add(iface_metric);
        let gateway = sockaddr_inet_to_ip(&row.NextHop).filter(|ip| !ip.is_unspecified());
        let candidate = DefaultRoute {
            if_index: row.InterfaceIndex,
            gateway,
            metric: eff_metric,
        };
        if best.as_ref().is_none_or(|b| candidate.metric < b.metric) {
            best = Some(candidate);
        }
    }
    Ok(best)
}

fn is_split_default_prefix(net: IpNet) -> bool {
    matches!(
        net.to_string().as_str(),
        "0.0.0.0/1" | "128.0.0.0/1" | "::/1" | "8000::/1"
    )
}

fn row_prefix_to_ipnet(prefix: &IP_ADDRESS_PREFIX) -> Option<IpNet> {
    let ip = sockaddr_inet_to_ip(&prefix.Prefix)?;
    IpNet::new(ip, prefix.PrefixLength).ok().map(|n| n.trunc())
}

/// Remove orphaned split-default routes left behind after an unclean crash.
fn sweep_stale_split_routes(tun_name: &str, current_if_index: u32) {
    let mut old_luid: Option<u64> = None;
    let wide = to_wide_nul(tun_name);
    let mut luid = NET_LUID_LH { Value: 0 };
    if unsafe { ConvertInterfaceAliasToLuid(wide.as_ptr(), &mut luid) } == NO_ERROR {
        old_luid = Some(unsafe { luid.Value });
    }
    for family in [AF_INET, AF_INET6] {
        let mut table: *mut MIB_IPFORWARD_TABLE2 = std::ptr::null_mut();
        if unsafe { GetIpForwardTable2(family, &mut table) } != NO_ERROR || table.is_null() {
            continue;
        }
        let _guard = MibTableGuard(table);
        let count = unsafe { (*table).NumEntries } as usize;
        let rows = unsafe { std::slice::from_raw_parts((*table).Table.as_ptr(), count) };
        for row in rows {
            if row.InterfaceIndex == current_if_index || row.Protocol != MIB_IPPROTO_NETMGMT {
                continue;
            }
            let Some(net) = row_prefix_to_ipnet(&row.DestinationPrefix) else {
                continue;
            };
            if !is_split_default_prefix(net) {
                continue;
            }
            let row_luid = unsafe { row.InterfaceLuid.Value };
            let iface_missing = interface_metric(family, row.InterfaceIndex).is_none();
            if iface_missing || old_luid == Some(row_luid) {
                let rc = unsafe { DeleteIpForwardEntry2(row) };
                if rc == NO_ERROR {
                    tracing::info!(route = %net, if_index = row.InterfaceIndex, "cleaned stale Wintun split route");
                }
            }
        }
    }
}

type SetInterfaceDnsSettingsFn =
    unsafe extern "system" fn(windows_sys::core::GUID, *const DNS_INTERFACE_SETTINGS) -> u32;

/// Dynamically resolve `SetInterfaceDnsSettings` from `iphlpapi.dll` (Win10 1809+) so binaries
/// still load cleanly on Wine 10.0 and older Windows releases where the export is absent.
fn load_set_interface_dns_settings() -> Option<SetInterfaceDnsSettingsFn> {
    let mod_name = to_wide_nul("iphlpapi.dll");
    // SAFETY: `iphlpapi.dll` is already loaded by the process.
    let hmod = unsafe { GetModuleHandleW(mod_name.as_ptr()) };
    if hmod.is_null() {
        return None;
    }
    let proc_ptr = unsafe { GetProcAddress(hmod, c"SetInterfaceDnsSettings".as_ptr().cast()) }?;
    // SAFETY: signature matches Microsoft docs for SetInterfaceDnsSettings.
    Some(unsafe { std::mem::transmute::<_, SetInterfaceDnsSettingsFn>(proc_ptr) })
}

struct DnsGuard {
    guid: windows_sys::core::GUID,
    has_v4: bool,
    has_v6: bool,
}

impl Drop for DnsGuard {
    fn drop(&mut self) {
        let Some(func) = load_set_interface_dns_settings() else {
            return;
        };
        for (enabled, ipv6) in [(self.has_v4, false), (self.has_v6, true)] {
            if !enabled {
                continue;
            }
            let flags = if ipv6 {
                u64::from(DNS_SETTING_NAMESERVER | DNS_SETTING_IPV6)
            } else {
                u64::from(DNS_SETTING_NAMESERVER)
            };
            let settings = DNS_INTERFACE_SETTINGS {
                Version: DNS_INTERFACE_SETTINGS_VERSION1,
                Flags: flags,
                Domain: std::ptr::null_mut(),
                NameServer: std::ptr::null_mut(),
                SearchList: std::ptr::null_mut(),
                RegistrationEnabled: 0,
                RegisterAdapterName: 0,
                EnableLLMNR: 0,
                QueryAdapterName: 0,
                ProfileNameServer: std::ptr::null_mut(),
            };
            let rc = unsafe { func(self.guid, &settings) };
            if rc != NO_ERROR {
                tracing::warn!(win32 = rc, ipv6, "failed to clear Wintun DNS settings");
            }
        }
    }
}

fn format_dns_list(ips: &[IpAddr]) -> String {
    ips.iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join(",")
}

fn configure_adapter_dns(
    config: &Config,
    if_index: u32,
    nets: &[IpNet],
    excluded: &[IpNet],
) -> Option<DnsGuard> {
    if !(config.dns_enabled || config.dns_hijack) {
        return None;
    }
    let Some(func) = load_set_interface_dns_settings() else {
        tracing::warn!(
            "SetInterfaceDnsSettings is unavailable on this Windows/Wine version; configure Wintun DNS manually if needed"
        );
        return None;
    };
    let wide = to_wide_nul(&config.device);
    let mut luid = NET_LUID_LH { Value: 0 };
    if unsafe { ConvertInterfaceAliasToLuid(wide.as_ptr(), &mut luid) } != NO_ERROR {
        tracing::warn!(device = %config.device, if_index, "cannot resolve Wintun LUID for DNS setup");
        return None;
    }
    let mut guid = windows_sys::core::GUID::from_u128(0);
    if unsafe { ConvertInterfaceLuidToGuid(&luid, &mut guid) } != NO_ERROR {
        tracing::warn!(device = %config.device, "cannot convert Wintun LUID to GUID for DNS setup");
        return None;
    }

    let peers = crate::tun_dns_peers(nets, excluded);
    let mut v4_dns: Vec<IpAddr> = peers.iter().copied().filter(IpAddr::is_ipv4).collect();
    let mut v6_dns: Vec<IpAddr> = peers.iter().copied().filter(IpAddr::is_ipv6).collect();
    if v4_dns.is_empty()
        && let Some(net) = nets.iter().find(|n| n.addr().is_ipv4())
    {
        v4_dns.push(net.addr());
    }
    if v6_dns.is_empty()
        && let Some(net) = nets.iter().find(|n| n.addr().is_ipv6())
    {
        v6_dns.push(net.addr());
    }

    let mut applied_v4 = false;
    let mut applied_v6 = false;
    for (servers, ipv6) in [(&v4_dns, false), (&v6_dns, true)] {
        if servers.is_empty() {
            continue;
        }
        let mut wide_list = to_wide_nul(&format_dns_list(servers));
        let flags = if ipv6 {
            u64::from(DNS_SETTING_NAMESERVER | DNS_SETTING_IPV6)
        } else {
            u64::from(DNS_SETTING_NAMESERVER)
        };
        let settings = DNS_INTERFACE_SETTINGS {
            Version: DNS_INTERFACE_SETTINGS_VERSION1,
            Flags: flags,
            Domain: std::ptr::null_mut(),
            NameServer: wide_list.as_mut_ptr(),
            SearchList: std::ptr::null_mut(),
            RegistrationEnabled: 0,
            RegisterAdapterName: 0,
            EnableLLMNR: 0,
            QueryAdapterName: 0,
            ProfileNameServer: std::ptr::null_mut(),
        };
        let rc = unsafe { func(guid, &settings) };
        if rc == NO_ERROR {
            if ipv6 {
                applied_v6 = true;
            } else {
                applied_v4 = true;
            }
        } else {
            tracing::warn!(win32 = rc, ipv6, "SetInterfaceDnsSettings failed");
        }
    }
    (applied_v4 || applied_v6).then_some(DnsGuard {
        guid,
        has_v4: applied_v4,
        has_v6: applied_v6,
    })
}

#[derive(Default)]
pub(crate) struct Routes {
    undo_routes: Vec<MIB_IPFORWARD_ROW2>,
    saved_metrics: Vec<(ADDRESS_FAMILY, u32, bool, u32)>,
    _dns_guard: Option<DnsGuard>,
    _wfp_guard: Option<windows_wfp::WfpGuard>,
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
    fn add_route(&mut self, if_index: u32, dest: IpNet, gateway: Option<IpAddr>) -> Result<()> {
        let row = make_forward_row(if_index, dest, gateway);
        // SAFETY: `row` is initialized by InitializeIpForwardEntry.
        let rc = unsafe { CreateIpForwardEntry2(&row) };
        if rc != NO_ERROR && rc != ERROR_OBJECT_ALREADY_EXISTS {
            bail!("CreateIpForwardEntry2({dest} via if {if_index}) failed (win32={rc})");
        }
        if rc == NO_ERROR {
            self.undo_routes.push(row);
        }
        Ok(())
    }

    fn set_tun_metric(&mut self, family: ADDRESS_FAMILY, if_index: u32) {
        if let Some((auto, metric)) = interface_metric(family, if_index) {
            self.saved_metrics.push((family, if_index, auto, metric));
        }
        set_interface_metric(family, if_index, false, 1);
    }

    pub(crate) fn install(config: &Config, device: &AsyncDevice) -> Result<Self> {
        let mut routes = Self::default();
        if !config.auto_route {
            return Ok(routes);
        }
        let if_index = device.if_index()?;
        sweep_stale_split_routes(&config.device, if_index);

        let nets = validate(config)?;
        let has_v4 = nets.iter().any(|n| n.addr().is_ipv4());
        let has_v6 = nets.iter().any(|n| n.addr().is_ipv6());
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
            routes.set_tun_metric(AF_INET, if_index);
            for &net in excluded.iter().filter(|n| n.addr().is_ipv4()) {
                let Some(gw) = default_v4.as_ref() else {
                    bail!("route-exclude-address {net} requires an existing IPv4 default gateway");
                };
                routes.add_route(gw.if_index, net, gw.gateway)?;
            }
            for split in ["0.0.0.0/1", "128.0.0.0/1"] {
                routes.add_route(if_index, split.parse()?, None)?;
            }
        } else if config.strict_route {
            for split in ["0.0.0.0/1", "128.0.0.0/1"] {
                routes.add_route(1, split.parse()?, None)?;
            }
        }

        if has_v6 {
            routes.set_tun_metric(AF_INET6, if_index);
            for &net in excluded.iter().filter(|n| n.addr().is_ipv6()) {
                let Some(gw) = default_v6.as_ref() else {
                    bail!("route-exclude-address {net} requires an existing IPv6 default gateway");
                };
                routes.add_route(gw.if_index, net, gw.gateway)?;
            }
            for split in ["::/1", "8000::/1"] {
                routes.add_route(if_index, split.parse()?, None)?;
            }
        } else if config.strict_route {
            let undo_len = routes.undo_routes.len();
            let mut failed = None;
            for split in ["::/1", "8000::/1"] {
                if let Err(err) = routes.add_route(1, split.parse()?, None) {
                    failed = Some(err);
                    break;
                }
            }
            if let Some(err) = failed {
                for row in routes.undo_routes.drain(undo_len..).rev() {
                    let _ = unsafe { DeleteIpForwardEntry2(&row) };
                }
                tracing::warn!(
                    %err,
                    "skipping IPv6 strict-route block: IPv6 routing is unavailable on host"
                );
            }
        }

        routes._dns_guard = configure_adapter_dns(config, if_index, &nets, &excluded);
        if config.dns_hijack {
            routes._wfp_guard = windows_wfp::install_dns_leak_guard(if_index);
        }
        Ok(routes)
    }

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
        for row in self.undo_routes.drain(..).rev() {
            let rc = unsafe { DeleteIpForwardEntry2(&row) };
            if rc != NO_ERROR && rc != ERROR_NOT_FOUND {
                tracing::warn!(win32 = rc, "Windows Wintun route cleanup failed");
            }
        }
        for (family, if_index, auto, metric) in self.saved_metrics.drain(..).rev() {
            set_interface_metric(family, if_index, auto, metric);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolve_wintun_dll_prefers_exe_sibling_then_system32() {
        let base = std::env::temp_dir().join(format!("calibox-wintun-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let exe_dir = base.join("bin");
        let sys_root = base.join("Windows");
        let sys32 = sys_root.join("System32");
        std::fs::create_dir_all(&exe_dir).unwrap();
        std::fs::create_dir_all(&sys32).unwrap();

        assert!(resolve_wintun_dll_from(Some(&exe_dir), Some(&sys_root)).is_none());

        let sys_dll = sys32.join("wintun.dll");
        std::fs::write(&sys_dll, b"sys").unwrap();
        assert_eq!(
            resolve_wintun_dll_from(Some(&exe_dir), Some(&sys_root)),
            Some(sys_dll)
        );

        let exe_dll = exe_dir.join("wintun.dll");
        std::fs::write(&exe_dll, b"exe").unwrap();
        assert_eq!(
            resolve_wintun_dll_from(Some(&exe_dir), Some(&sys_root)),
            Some(exe_dll)
        );
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn ipnet_prefix_and_dns_list_formatting_roundtrip() {
        let v4: IpNet = "10.0.0.5/24".parse().unwrap();
        let row4 = make_forward_row(7, v4, Some("192.168.1.1".parse().unwrap()));
        assert_eq!(
            row_prefix_to_ipnet(&row4.DestinationPrefix),
            Some(v4.trunc())
        );
        assert_eq!(
            sockaddr_inet_to_ip(&row4.NextHop),
            Some("192.168.1.1".parse().unwrap())
        );

        let v6: IpNet = "2001:db8::5/64".parse().unwrap();
        let row6 = make_forward_row(9, v6, None);
        assert_eq!(
            row_prefix_to_ipnet(&row6.DestinationPrefix),
            Some(v6.trunc())
        );
        assert!(sockaddr_inet_to_ip(&row6.NextHop).unwrap().is_unspecified());

        assert_eq!(
            format_dns_list(&[
                "172.19.0.2".parse().unwrap(),
                "fdfe:dcba:9876::2".parse().unwrap(),
            ]),
            "172.19.0.2,fdfe:dcba:9876::2"
        );
        assert!(is_split_default_prefix("0.0.0.0/1".parse().unwrap()));
        assert!(is_split_default_prefix("8000::/1".parse().unwrap()));
        assert!(!is_split_default_prefix("10.0.0.0/8".parse().unwrap()));
    }
}
