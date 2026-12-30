//! Windows Wintun device, pure-Rust `iphlpapi` routes, DNS settings, and dynamic WFP guard.
use std::{
    collections::{HashSet, VecDeque},
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    os::windows::ffi::OsStrExt,
    path::Path,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    task::{Poll, Waker},
};

use anyhow::{Context, Result, bail, ensure};
use calibox_windows::driver::{self, Known, Trusted};
use ipnet::IpNet;
use parking_lot::{Condvar, Mutex};
use tun_rs::{DeviceBuilder, InterruptEvent, SyncDevice};
use windows_sys::Win32::{
    Foundation::{ERROR_NOT_FOUND, ERROR_OBJECT_ALREADY_EXISTS, FreeLibrary, HMODULE, NO_ERROR},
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
        MIB_IPPROTO_LOCAL, MIB_IPPROTO_NETMGMT, SOCKADDR_IN, SOCKADDR_IN6, SOCKADDR_IN6_0,
        SOCKADDR_INET,
    },
    System::LibraryLoader::{
        GetModuleHandleW, GetProcAddress, LOAD_LIBRARY_SEARCH_SYSTEM32, LoadLibraryExW,
    },
};

use crate::{Config, Stack, lan, outbound::OutboundInterfaces, stack::PacketDevice, windows_wfp};

const WINTUN_RING_CAPACITY: u32 = 0x40_0000;
const RX_POOL_BUFFERS: usize = 192;
const RX_DRAIN_BATCH: usize = 64;

struct RxQueue {
    ready: VecDeque<(Vec<u8>, usize)>,
    free: Vec<Vec<u8>>,
    waker: Option<Waker>,
    error: Option<io::Error>,
    closed: bool,
}

struct RxShared {
    queue: Mutex<RxQueue>,
    free_cv: Condvar,
}

pub(crate) struct Device {
    dev: Arc<SyncDevice>,
    if_index: u32,
    buf_cap: usize,
    rx: Arc<RxShared>,
    interrupt: Arc<InterruptEvent>,
    closed: Arc<AtomicBool>,
    reader: Option<std::thread::JoinHandle<()>>,
    _trusted: Trusted,
}

impl Device {
    fn start(dev: SyncDevice, mtu: u16, trusted: Trusted) -> Result<Self> {
        let if_index = dev.if_index()?;
        let buf_cap = usize::from(mtu).max(1500) + 64;
        let dev = Arc::new(dev);
        let interrupt = Arc::new(InterruptEvent::new()?);
        let closed = Arc::new(AtomicBool::new(false));
        let free = (0..(RX_POOL_BUFFERS - RX_DRAIN_BATCH))
            .map(|_| vec![0u8; buf_cap])
            .collect();
        let rx = Arc::new(RxShared {
            queue: Mutex::new(RxQueue {
                ready: VecDeque::with_capacity(RX_POOL_BUFFERS),
                free,
                waker: None,
                error: None,
                closed: false,
            }),
            free_cv: Condvar::new(),
        });
        let reader_dev = dev.clone();
        let reader_rx = rx.clone();
        let reader_intr = interrupt.clone();
        let reader_closed = closed.clone();
        let reader = std::thread::Builder::new()
            .name("calibox-wintun-rx".into())
            .spawn(move || {
                wintun_reader_loop(reader_dev, reader_rx, reader_intr, reader_closed, buf_cap);
            })
            .context("spawn Wintun reader thread")?;
        Ok(Self {
            dev,
            if_index,
            buf_cap,
            rx,
            interrupt,
            closed,
            reader: Some(reader),
            _trusted: trusted,
        })
    }

    pub(crate) fn if_index(&self) -> u32 {
        self.if_index
    }
}

impl Drop for Device {
    fn drop(&mut self) {
        self.closed.store(true, Ordering::Release);
        let _ = self.interrupt.trigger();
        let _ = self.dev.shutdown();
        let waker = {
            let mut q = self.rx.queue.lock();
            q.closed = true;
            self.rx.free_cv.notify_all();
            q.waker.take()
        };
        if let Some(w) = waker {
            w.wake();
        }
        if let Some(handle) = self.reader.take() {
            let _ = handle.join();
        }
    }
}

struct ReaderExitGuard<'a>(&'a RxShared);

impl Drop for ReaderExitGuard<'_> {
    fn drop(&mut self) {
        let waker = {
            let mut q = self.0.queue.lock();
            q.closed = true;
            q.waker.take()
        };
        if let Some(w) = waker {
            w.wake();
        }
    }
}

fn wintun_reader_loop(
    dev: Arc<SyncDevice>,
    rx: Arc<RxShared>,
    interrupt: Arc<InterruptEvent>,
    closed: Arc<AtomicBool>,
    buf_cap: usize,
) {
    let _exit_guard = ReaderExitGuard(&rx);
    let mut local: Vec<Vec<u8>> = (0..RX_DRAIN_BATCH).map(|_| vec![0u8; buf_cap]).collect();
    let mut lens = [0usize; RX_DRAIN_BATCH];
    let mut hot = false;

    loop {
        if closed.load(Ordering::Acquire) {
            return;
        }
        if local.is_empty() {
            let mut q = rx.queue.lock();
            while !q.closed && q.free.is_empty() {
                rx.free_cv.wait(&mut q);
            }
            if q.closed {
                return;
            }
            while local.len() < RX_DRAIN_BATCH {
                let Some(buf) = q.free.pop() else { break };
                local.push(buf);
            }
            if local.is_empty() {
                return;
            }
        }

        let first_len = 'wait: loop {
            if closed.load(Ordering::Acquire) {
                return;
            }
            let spins = if hot { 32 } else { 1 };
            hot = false;
            for s in 0..spins {
                match dev.try_recv(&mut local[0]) {
                    Ok(n) => break 'wait Ok(n),
                    Err(err) if err.kind() == io::ErrorKind::Interrupted => {
                        if closed.load(Ordering::Acquire) {
                            return;
                        }
                    }
                    Err(err) if err.kind() == io::ErrorKind::WouldBlock => {
                        if s + 1 < spins {
                            std::hint::spin_loop();
                        }
                    }
                    Err(err) => break 'wait Err(err),
                }
            }
            if let Err(err) = dev.wait_readable_intr(&interrupt) {
                if closed.load(Ordering::Acquire) {
                    return;
                }
                if err.kind() == io::ErrorKind::Interrupted {
                    continue 'wait;
                }
                rx.queue.lock().error = Some(err);
                return;
            }
        };

        let mut count = 0usize;
        let mut fatal_err = None;
        match first_len {
            Ok(n) => {
                hot = true;
                lens[0] = n;
                count = 1;
                while count < local.len() {
                    match dev.try_recv(&mut local[count]) {
                        Ok(n) => {
                            lens[count] = n;
                            count += 1;
                        }
                        Err(err) if err.kind() == io::ErrorKind::Interrupted => {
                            if closed.load(Ordering::Acquire) {
                                break;
                            }
                        }
                        Err(err) if err.kind() == io::ErrorKind::WouldBlock => break,
                        Err(err) => {
                            fatal_err = Some(err);
                            break;
                        }
                    }
                }
            }
            Err(err) => fatal_err = Some(err),
        }

        let (waker, stop) = {
            let mut q = rx.queue.lock();
            if q.closed {
                return;
            }
            for (buf, &len) in local.drain(..count).zip(&lens[..count]) {
                q.ready.push_back((buf, len));
            }
            while local.len() < RX_DRAIN_BATCH {
                let Some(buf) = q.free.pop() else { break };
                local.push(buf);
            }
            if let Some(err) = fatal_err {
                if !closed.load(Ordering::Acquire) {
                    q.error = Some(err);
                }
                q.closed = true;
            }
            (q.waker.take(), q.closed)
        };
        if let Some(w) = waker {
            w.wake();
        }
        if stop {
            return;
        }
    }
}

impl PacketDevice for &Device {
    const LOCAL: bool = true;

    async fn read_packet(&self, buf: &mut [u8]) -> io::Result<usize> {
        std::future::poll_fn(|cx| {
            let mut q = self.rx.queue.lock();
            if let Some((pkt, n)) = q.ready.pop_front() {
                if n > buf.len() {
                    q.free.push(pkt);
                    self.rx.free_cv.notify_one();
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "destination buffer too small",
                    )));
                }
                buf[..n].copy_from_slice(&pkt[..n]);
                q.free.push(pkt);
                self.rx.free_cv.notify_one();
                return Poll::Ready(Ok(n));
            }
            if let Some(err) = q.error.take() {
                return Poll::Ready(Err(err));
            }
            if q.closed || self.closed.load(Ordering::Acquire) {
                return Poll::Ready(Ok(0));
            }
            if !q.waker.as_ref().is_some_and(|w| w.will_wake(cx.waker())) {
                q.waker = Some(cx.waker().clone());
            }
            Poll::Pending
        })
        .await
    }

    async fn read_packet_vec(&self, buf: &mut Vec<u8>) -> io::Result<usize> {
        std::future::poll_fn(|cx| {
            let mut q = self.rx.queue.lock();
            if let Some((mut pkt, n)) = q.ready.pop_front() {
                if buf.len() < self.buf_cap {
                    buf.resize(self.buf_cap, 0);
                }
                std::mem::swap(buf, &mut pkt);
                q.free.push(pkt);
                self.rx.free_cv.notify_one();
                return Poll::Ready(Ok(n));
            }
            if let Some(err) = q.error.take() {
                return Poll::Ready(Err(err));
            }
            if q.closed || self.closed.load(Ordering::Acquire) {
                return Poll::Ready(Ok(0));
            }
            if !q.waker.as_ref().is_some_and(|w| w.will_wake(cx.waker())) {
                q.waker = Some(cx.waker().clone());
            }
            Poll::Pending
        })
        .await
    }

    fn try_read_packet_vec(&self, buf: &mut Vec<u8>) -> io::Result<Option<usize>> {
        let mut q = self.rx.queue.lock();
        if let Some((mut pkt, n)) = q.ready.pop_front() {
            if buf.len() < self.buf_cap {
                buf.resize(self.buf_cap, 0);
            }
            std::mem::swap(buf, &mut pkt);
            q.free.push(pkt);
            self.rx.free_cv.notify_one();
            return Ok(Some(n));
        }
        if let Some(err) = q.error.take() {
            return Err(err);
        }
        Ok(None)
    }

    fn try_write_packet(&self, packet: &[u8]) -> io::Result<bool> {
        match self.dev.try_send(packet) {
            Ok(n) if n == packet.len() => Ok(true),
            Ok(_) => Err(io::Error::new(
                io::ErrorKind::WriteZero,
                "partial Wintun packet write",
            )),
            Err(err) if err.kind() == io::ErrorKind::WouldBlock => Ok(false),
            Err(err) => Err(err),
        }
    }

    async fn write_packet(&self, packet: &[u8]) -> io::Result<usize> {
        match self.dev.try_send(packet) {
            Ok(n) => return Ok(n),
            Err(err) if err.kind() == io::ErrorKind::WouldBlock => {}
            Err(err) => return Err(err),
        }
        let dev = self.dev.clone();
        let interrupt = self.interrupt.clone();
        let owned = packet.to_vec();
        tokio::task::spawn_blocking(move || dev.send_intr(&owned, &interrupt))
            .await
            .map_err(io::Error::other)?
    }
}

pub(crate) fn validate(config: &Config) -> Result<Vec<IpNet>> {
    if !config.auto_route {
        ensure!(!config.strict_route, "strict-route requires auto-route");
        ensure!(!config.auto_route_lan, "auto-route-lan requires auto-route");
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

/// `tools/package-windows.py` downloads the same files.
#[cfg(target_arch = "x86_64")]
const WINTUN_VERSION: &str = "0.14.1 amd64";
#[cfg(target_arch = "x86_64")]
const WINTUN_SHA256: &str = "e5da8447dc2c320edc0fc52fa01885c103de8c118481f683643cacc3220dafce";
#[cfg(target_arch = "aarch64")]
const WINTUN_VERSION: &str = "0.14.1 arm64";
#[cfg(target_arch = "aarch64")]
const WINTUN_SHA256: &str = "f7ba89005544be9d85231a9e0d5f23b2d15b3311667e2dad0debd344918a3f80";
const WINTUN_DLL: Known = Known::File(WINTUN_SHA256);

struct ModuleGuard(HMODULE);

impl Drop for ModuleGuard {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: valid HMODULE returned by LoadLibraryExW.
            unsafe {
                FreeLibrary(self.0);
            }
        }
    }
}

fn trusted_wintun(dir: Option<&Path>) -> Result<Trusted> {
    let res = match dir {
        Some(dir) => driver::trusted_in(dir, "wintun.dll", WINTUN_DLL),
        None => driver::trusted("wintun.dll", WINTUN_DLL),
    };
    match res {
        Ok(trusted) => Ok(trusted),
        Err(err) if err.kind() == io::ErrorKind::NotFound => {
            bail!(
                "{err}; place the official Wintun {WINTUN_VERSION} wintun.dll next to calibox-core.exe"
            )
        }
        Err(err) if err.kind() == io::ErrorKind::InvalidData => {
            bail!(
                "wintun.dll does not match official Wintun {WINTUN_VERSION} (expected SHA-256 {WINTUN_SHA256}); place the unmodified official wintun.dll next to calibox-core.exe"
            )
        }
        Err(err) => Err(err).context("verify wintun.dll next to calibox-core.exe"),
    }
}

fn preload_verified_wintun(trusted: &Trusted) -> Result<(String, ModuleGuard)> {
    let path_str = trusted
        .path
        .to_str()
        .ok_or_else(|| anyhow::anyhow!("wintun.dll final path is not valid UTF-8"))?
        .to_owned();
    let wide = to_wide_nul(&path_str);
    // Pre-load the locked final path with LOAD_LIBRARY_SEARCH_SYSTEM32 so dependencies resolve
    // only from System32 and tun-rs's subsequent LoadLibraryExW attaches to this exact module.
    // SAFETY: `wide` is NUL-terminated and absolute.
    let module = unsafe {
        LoadLibraryExW(
            wide.as_ptr(),
            std::ptr::null_mut(),
            LOAD_LIBRARY_SEARCH_SYSTEM32,
        )
    };
    if module.is_null() {
        return Err(io::Error::last_os_error())
            .with_context(|| format!("load verified {}", trusted.path.display()));
    }
    let guard = ModuleGuard(module);
    // SAFETY: `wide` is NUL-terminated.
    ensure!(
        unsafe { GetModuleHandleW(wide.as_ptr()) } == module,
        "loaded wintun.dll handle does not match verified final path"
    );
    Ok((path_str, guard))
}

pub(crate) async fn open(config: &Config) -> Result<Device> {
    let addresses = validate(config)?;
    let trusted = trusted_wintun(None)?;
    let (wintun_path, preloaded) = preload_verified_wintun(&trusted)?;
    let wide = to_wide_nul(&wintun_path);
    let mut builder = DeviceBuilder::new()
        .name(&config.device)
        .mtu(config.mtu)
        .wintun_file(wintun_path)
        .with(|b| {
            b.ring_capacity(WINTUN_RING_CAPACITY);
        })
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
    let sync_dev = builder.build_sync().with_context(|| {
        format!(
            "open Windows Wintun adapter {} using {} (requires Administrator privileges)",
            config.device,
            trusted.path.display()
        )
    })?;
    // SAFETY: `wide` is NUL-terminated; `trusted` and `preloaded` stayed alive across DLL loading.
    ensure!(
        unsafe { GetModuleHandleW(wide.as_ptr()) } == preloaded.0,
        "tun-rs did not attach to verified wintun.dll"
    );
    drop(preloaded);
    if config.stack != Stack::Smoltcp {
        disable_interface_dad(sync_dev.if_index()?);
    }
    Device::start(sync_dev, config.mtu, trusted)
}

fn disable_interface_dad(if_index: u32) {
    for family in [AF_INET, AF_INET6] {
        // SAFETY: zero-initialized plain data struct populated via GetIpInterfaceEntry.
        let mut row: MIB_IPINTERFACE_ROW = unsafe { std::mem::zeroed() };
        row.Family = family;
        row.InterfaceIndex = if_index;
        if unsafe { GetIpInterfaceEntry(&mut row) } != NO_ERROR || row.DadTransmits == 0 {
            continue;
        }
        row.DadTransmits = 0;
        row.SitePrefixLength = 0;
        let _ = unsafe { SetIpInterfaceEntry(&mut row) };
    }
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

/// The routes of all interfaces, except for those of the TUN.
fn routing_table(ipv6: bool, tun_if_index: u32) -> Vec<lan::Route> {
    let family = if ipv6 { AF_INET6 } else { AF_INET };
    let mut table: *mut MIB_IPFORWARD_TABLE2 = std::ptr::null_mut();
    // SAFETY: allocates table on NO_ERROR, freed by MibTableGuard.
    let rc = unsafe { GetIpForwardTable2(family, &mut table) };
    if rc != NO_ERROR || table.is_null() {
        return Vec::new();
    }
    let _guard = MibTableGuard(table);
    // SAFETY: the table has `NumEntries` rows and lives until the end of this function.
    let rows = unsafe {
        std::slice::from_raw_parts((*table).Table.as_ptr(), (*table).NumEntries as usize)
    };
    rows.iter()
        .filter(|row| row.InterfaceIndex != tun_if_index)
        .filter_map(|row| {
            Some(lan::Route {
                net: row_prefix_to_ipnet(&row.DestinationPrefix)?,
                if_index: row.InterfaceIndex,
                gateway: sockaddr_inet_to_ip(&row.NextHop).filter(|ip| !ip.is_unspecified()),
                system: row.Protocol == MIB_IPPROTO_LOCAL,
            })
        })
        .collect()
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
            let row_luid = unsafe { row.InterfaceLuid.Value };
            if !(is_split_default_prefix(net) || old_luid == Some(row_luid)) {
                continue;
            }
            // `strict-route` blocks a family with such routes to the loopback interface, which a
            // killed process leaves behind.
            let loopback = row.InterfaceIndex == 1;
            let iface_missing = interface_metric(family, row.InterfaceIndex).is_none();
            if loopback || iface_missing || old_luid == Some(row_luid) {
                let rc = unsafe { DeleteIpForwardEntry2(row) };
                if rc == NO_ERROR {
                    tracing::info!(route = %net, if_index = row.InterfaceIndex, "cleaned stale Wintun route");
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

fn should_configure_adapter_dns(config: &Config) -> bool {
    config.dns_enabled || config.dns_hijack
}

fn should_install_dns_leak_guard(config: &Config) -> bool {
    config.dns_hijack
}

fn configure_adapter_dns(
    config: &Config,
    if_index: u32,
    nets: &[IpNet],
    excluded: &[IpNet],
) -> Option<DnsGuard> {
    if !should_configure_adapter_dns(config) {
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
    lan: Option<LanRoutes>,
    strict: Option<StrictRoute>,
}

/// The networks of the LAN in the TUN, with `auto-route-lan`.
struct LanRoutes {
    tun_if_index: u32,
    families: Vec<bool>,
    excluded: Vec<IpNet>,
    installed: Mutex<Vec<(IpNet, MIB_IPFORWARD_ROW2)>>,
}

impl LanRoutes {
    /// Makes the routes fit the network that the host is in now.
    fn update(&self) {
        let mut wanted = Vec::new();
        for &ipv6 in &self.families {
            let Ok(Some(outbound)) = default_route(ipv6, self.tun_if_index) else {
                continue;
            };
            let table = routing_table(ipv6, self.tun_if_index);
            wanted.extend(lan::networks(&table, outbound.if_index, &self.excluded));
        }
        let mut installed = self.installed.lock();
        installed.retain(|(net, row)| {
            let keep = wanted.contains(net);
            if !keep {
                delete_route(row);
                tracing::info!(%net, "TUN no longer takes this LAN network");
            }
            keep
        });
        for net in wanted {
            if installed.iter().any(|(other, _)| *other == net) {
                continue;
            }
            let row = make_forward_row(self.tun_if_index, net, None);
            // SAFETY: `row` is a complete route.
            match unsafe { CreateIpForwardEntry2(&row) } {
                NO_ERROR => {
                    tracing::info!(%net, "TUN takes this LAN network");
                    installed.push((net, row));
                }
                // The connected network of the TUN itself.
                ERROR_OBJECT_ALREADY_EXISTS => {}
                rc => tracing::warn!(%net, win32 = rc, "cannot route a LAN network into TUN"),
            }
        }
    }
}

/// Keeps other programs from going around the TUN, with `strict-route`.
struct StrictRoute {
    tun_if_index: u32,
    excluded: Vec<IpNet>,
    lan: bool,
    guard: windows_wfp::StrictGuard,
}

impl StrictRoute {
    fn update(&self) -> Result<()> {
        let mut bypasses = Vec::new();
        for ipv6 in [false, true] {
            let table = routing_table(ipv6, self.tun_if_index);
            bypasses.extend(
                lan::bypasses(&table, ipv6, &self.excluded, self.lan)
                    .into_iter()
                    .map(|(if_index, allowed)| windows_wfp::Bypass {
                        if_index,
                        ipv6,
                        allowed,
                    }),
            );
        }
        self.guard.update(bypasses)
    }
}

impl Drop for LanRoutes {
    fn drop(&mut self) {
        for (_, row) in self.installed.get_mut().drain(..) {
            delete_route(&row);
        }
    }
}

fn delete_route(row: &MIB_IPFORWARD_ROW2) {
    // SAFETY: `row` is a route that CreateIpForwardEntry2 has taken.
    let rc = unsafe { DeleteIpForwardEntry2(row) };
    if rc != NO_ERROR && rc != ERROR_NOT_FOUND {
        tracing::warn!(win32 = rc, "Windows Wintun route cleanup failed");
    }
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

    pub(crate) fn install(config: &Config, device: &Device) -> Result<Self> {
        let mut routes = Self::default();
        let if_index = device.if_index();
        let nets = validate(config)?;
        if config.auto_route || config.stack != Stack::Smoltcp {
            sweep_stale_split_routes(&config.device, if_index);
        }
        if config.stack != Stack::Smoltcp {
            let mut v4_done = false;
            let mut v6_done = false;
            for net in &nets {
                let is_v4 = net.addr().is_ipv4();
                let done = if is_v4 { &mut v4_done } else { &mut v6_done };
                if *done {
                    continue;
                }
                *done = true;
                let host_prefix = if is_v4 { 32 } else { 128 };
                if net.prefix_len() == host_prefix {
                    let peer = crate::stack::peer_ip_for_net(*net)?;
                    routes.add_route(if_index, IpNet::from(peer), None)?;
                }
            }
        }
        if !config.auto_route {
            return Ok(routes);
        }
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

        if config.auto_route_lan {
            let families = [has_v4.then_some(false), has_v6.then_some(true)];
            let lan = LanRoutes {
                tun_if_index: if_index,
                families: families.into_iter().flatten().collect(),
                excluded: excluded.clone(),
                installed: Mutex::default(),
            };
            routes.lan = Some(lan);
        }

        if has_v4 {
            let table = routing_table(false, if_index);
            routes.set_tun_metric(AF_INET, if_index);
            for &net in excluded.iter().filter(|n| n.addr().is_ipv4()) {
                let Some(gw) = default_v4.as_ref() else {
                    bail!("route-exclude-address {net} requires an existing IPv4 default gateway");
                };
                routes.add_route(gw.if_index, net, lan::gateway(&table, gw.if_index, net))?;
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
            let table = routing_table(true, if_index);
            routes.set_tun_metric(AF_INET6, if_index);
            for &net in excluded.iter().filter(|n| n.addr().is_ipv6()) {
                let Some(gw) = default_v6.as_ref() else {
                    tracing::warn!(%net, "skipping route-exclude-address: the host has no IPv6 default gateway");
                    continue;
                };
                routes.add_route(gw.if_index, net, lan::gateway(&table, gw.if_index, net))?;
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

        // Last, so that the exclusions are there before.
        if let Some(lan) = &routes.lan {
            lan.update();
        }
        if config.strict_route {
            let strict = StrictRoute {
                tun_if_index: if_index,
                excluded: excluded.clone(),
                lan: !config.auto_route_lan,
                guard: windows_wfp::StrictGuard::open().context("strict-route")?,
            };
            strict.update().context("strict-route")?;
            routes.strict = Some(strict);
        }
        routes._dns_guard = configure_adapter_dns(config, if_index, &nets, &excluded);
        if should_install_dns_leak_guard(config) {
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
        let networks = async {
            let mut changes = calibox_transport::net::subscribe_network_changes();
            while self.lan.is_some() || self.strict.is_some() {
                // The timer is for changes that nobody has reported.
                let recheck = tokio::time::sleep(std::time::Duration::from_secs(60));
                tokio::select! {
                    Ok(()) = changes.changed() => {}
                    () = recheck => {}
                }
                if let Some(lan) = &self.lan {
                    lan.update();
                }
                if let Some(Err(error)) = self.strict.as_ref().map(StrictRoute::update) {
                    tracing::warn!(%error, "strict-route does not cover the new network");
                }
            }
        };
        let outbound = crate::outbound::follow_default_route(
            state.initial,
            need_v4,
            need_v6,
            std::sync::Arc::new(move || resolve_outbound(tun_if_index, need_v4, need_v6)),
            |next| calibox_transport::net::set_outbound_interface(next.v4, next.v6),
            calibox_transport::net::subscribe_network_changes(),
        );
        tokio::join!(outbound, networks);
    }
}

impl Drop for Routes {
    fn drop(&mut self) {
        if self.bound_outbound {
            calibox_transport::net::set_outbound_interface(None, None);
        }
        self.lan = None;
        for row in self.undo_routes.drain(..).rev() {
            delete_route(&row);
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
    fn trusted_wintun_explains_missing_and_mismatched_dll() {
        let base = std::env::temp_dir().join(format!("calibox-wintun-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let exe_dir = base.join("bin");
        let other_dir = base.join("other");
        std::fs::create_dir_all(&exe_dir).unwrap();
        std::fs::create_dir_all(&other_dir).unwrap();

        std::fs::write(other_dir.join("wintun.dll"), b"elsewhere").unwrap();
        let missing = trusted_wintun(Some(&exe_dir)).err().unwrap().to_string();
        assert!(missing.contains(WINTUN_VERSION), "{missing}");
        assert!(missing.contains("calibox-core.exe"), "{missing}");

        std::fs::write(exe_dir.join("wintun.dll"), b"tampered").unwrap();
        let mismatch = trusted_wintun(Some(&exe_dir)).err().unwrap().to_string();
        assert!(mismatch.contains(WINTUN_VERSION), "{mismatch}");
        assert!(mismatch.contains(WINTUN_SHA256), "{mismatch}");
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

    #[test]
    fn validate_accepts_system_and_mixed_stacks_and_enforces_address_constraints() {
        for stack in [Stack::Smoltcp, Stack::Mixed, Stack::System] {
            let cfg = Config {
                stack,
                addresses: vec!["172.19.0.1/30".into(), "fdfe:dcba:9876::1/126".into()],
                ..Config::default()
            };
            assert!(validate(&cfg).is_ok(), "{stack:?}");

            let host_cfg = Config {
                stack,
                addresses: vec!["172.19.0.1/32".into(), "fdfe:dcba:9876::1/128".into()],
                ..Config::default()
            };
            assert!(validate(&host_cfg).is_ok(), "{stack:?} host prefix");
        }

        for stack in [Stack::Mixed, Stack::System] {
            let empty = Config {
                stack,
                addresses: Vec::new(),
                ..Config::default()
            };
            assert!(validate(&empty).is_err(), "{stack:?} empty addresses");

            let lo4 = Config {
                stack,
                addresses: vec!["127.0.0.1/8".into()],
                ..Config::default()
            };
            assert!(validate(&lo4).is_err(), "{stack:?} ipv4 loopback");

            let lo6 = Config {
                stack,
                addresses: vec!["::1/128".into()],
                ..Config::default()
            };
            assert!(validate(&lo6).is_err(), "{stack:?} ipv6 loopback");
        }
    }

    #[test]
    fn auto_route_lan_needs_auto_route() {
        let mut config = Config {
            auto_route: true,
            auto_route_lan: true,
            ..Config::default()
        };
        assert!(validate(&config).is_ok());
        config.auto_route = false;
        assert!(validate(&config).is_err());
    }

    #[test]
    fn the_routing_table_is_readable() {
        let table = routing_table(false, u32::MAX);
        assert!(table.iter().any(|route| route.net.addr().is_loopback()));
        assert!(routing_table(false, table[0].if_index).len() < table.len());
    }

    #[test]
    fn windows_dns_matrix_honors_hijack_without_dns_enabled() {
        for (dns_enabled, dns_hijack, want_adapter_dns, want_wfp_guard) in [
            (false, false, false, false),
            (false, true, true, true),
            (true, false, true, false),
            (true, true, true, true),
        ] {
            let cfg = Config {
                dns_enabled,
                dns_hijack,
                ..Config::default()
            };
            assert_eq!(should_configure_adapter_dns(&cfg), want_adapter_dns);
            assert_eq!(should_install_dns_leak_guard(&cfg), want_wfp_guard);
        }
    }
}
