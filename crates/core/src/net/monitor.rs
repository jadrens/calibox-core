use std::net::IpAddr;

mod monitor {
    use std::{
        collections::HashSet,
        hash::{BuildHasher, DefaultHasher, Hash, Hasher, RandomState},
        net::{IpAddr, Ipv4Addr, Ipv6Addr},
        sync::{
            OnceLock, RwLock,
            atomic::{AtomicU64, Ordering},
        },
    };
    use tokio::sync::watch;

    pub(super) struct NetMonitor {
        local_ips: RwLock<HashSet<IpAddr>>,
        generation: AtomicU64,
        addr_generation: AtomicU64,
        /// A hash of the network state at the start, random if it is unknown.
        network: u64,
        tx: watch::Sender<u64>,
    }

    static MONITOR: OnceLock<NetMonitor> = OnceLock::new();

    impl NetMonitor {
        pub(super) fn get() -> &'static Self {
            MONITOR.get_or_init(|| {
                let (initial_ips, network) = collect_initial_state();
                let (tx, _rx) = watch::channel(0u64);
                let monitor = Self {
                    local_ips: RwLock::new(initial_ips),
                    generation: AtomicU64::new(0),
                    addr_generation: AtomicU64::new(1),
                    network: network.unwrap_or_else(|| RandomState::new().hash_one(0)),
                    tx,
                };
                spawn_platform_watcher();
                monitor
            })
        }

        pub(super) fn is_local_ip(&self, ip: IpAddr) -> bool {
            let ip = ip.to_canonical();
            self.local_ips
                .read()
                .unwrap_or_else(|e| e.into_inner())
                .contains(&ip)
        }

        #[cfg(any(target_os = "linux", target_os = "android", windows))]
        pub(super) fn replace_local_ips(&self, ips: HashSet<IpAddr>) {
            *self.local_ips.write().unwrap_or_else(|e| e.into_inner()) = ips;
            self.addr_generation.fetch_add(1, Ordering::AcqRel);
        }

        pub(super) fn subscribe(&self) -> watch::Receiver<u64> {
            self.tx.subscribe()
        }

        pub(super) fn generation(&self) -> u64 {
            self.generation.load(Ordering::Acquire)
        }

        #[cfg_attr(not(windows), allow(dead_code))]
        pub(super) fn addr_generation(&self) -> u64 {
            self.addr_generation.load(Ordering::Acquire)
        }

        pub(super) fn network_key(&self) -> u64 {
            hash(&(self.network, self.generation()))
        }

        pub(super) fn notify_changed(&self, reason: &'static str) -> u64 {
            #[cfg(all(unix, not(any(target_os = "linux", target_os = "android"))))]
            {
                let refreshed = collect_ifaddrs_ips();
                if !refreshed.is_empty() {
                    *self.local_ips.write().unwrap_or_else(|e| e.into_inner()) = refreshed;
                }
            }
            #[cfg(windows)]
            {
                if let Some((refreshed, _)) = windows_watch::snapshot_windows_state() {
                    self.replace_local_ips(refreshed);
                }
            }
            let next = self.generation.fetch_add(1, Ordering::AcqRel) + 1;
            self.addr_generation.fetch_add(1, Ordering::AcqRel);
            self.tx.send_replace(next);
            tracing::info!(
                generation = next,
                reason,
                "physical network change detected"
            );
            next
        }
    }

    fn base_loopback_ips() -> HashSet<IpAddr> {
        HashSet::from([
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            IpAddr::V6(Ipv6Addr::LOCALHOST),
        ])
    }

    #[cfg(unix)]
    pub(super) fn collect_ifaddrs_ips() -> HashSet<IpAddr> {
        let mut out = base_loopback_ips();
        let mut addrs: *mut libc::ifaddrs = std::ptr::null_mut();
        // SAFETY: getifaddrs allocates a linked list of interface addresses into `addrs`.
        if unsafe { libc::getifaddrs(&mut addrs) } != 0 {
            return out;
        }
        let mut cur = addrs;
        while !cur.is_null() {
            // SAFETY: `cur` is a valid node in the list returned by getifaddrs.
            let ifa = unsafe { &*cur };
            if !ifa.ifa_addr.is_null() {
                // SAFETY: `ifa_addr` is non-null and its `sa_family` determines its layout.
                let family = unsafe { (*ifa.ifa_addr).sa_family } as libc::c_int;
                match family {
                    libc::AF_INET => {
                        // SAFETY: sa_family == AF_INET guarantees sockaddr_in layout.
                        let sin = unsafe { &*(ifa.ifa_addr.cast::<libc::sockaddr_in>()) };
                        out.insert(IpAddr::V4(Ipv4Addr::from(u32::from_be(
                            sin.sin_addr.s_addr,
                        ))));
                    }
                    libc::AF_INET6 => {
                        // SAFETY: sa_family == AF_INET6 guarantees sockaddr_in6 layout.
                        let sin6 = unsafe { &*(ifa.ifa_addr.cast::<libc::sockaddr_in6>()) };
                        out.insert(
                            IpAddr::V6(Ipv6Addr::from(sin6.sin6_addr.s6_addr)).to_canonical(),
                        );
                    }
                    _ => {}
                }
            }
            cur = ifa.ifa_next;
        }
        // SAFETY: `addrs` was allocated by getifaddrs.
        unsafe { libc::freeifaddrs(addrs) };
        out
    }

    /// The local addresses, and a hash of the network state.
    fn collect_initial_state() -> (HashSet<IpAddr>, Option<u64>) {
        #[cfg(any(target_os = "linux", target_os = "android"))]
        {
            if let Some((ips, fp)) = linux_watch::snapshot_kernel_state() {
                return (ips, Some(hash(&fp)));
            }
            return (collect_ifaddrs_ips(), None);
        }
        #[cfg(all(unix, not(any(target_os = "linux", target_os = "android"))))]
        {
            return (collect_ifaddrs_ips(), None);
        }
        #[cfg(windows)]
        {
            if let Some((ips, fp)) = windows_watch::snapshot_windows_state() {
                return (ips, Some(hash(&fp)));
            }
            return (base_loopback_ips(), None);
        }
        #[cfg(not(any(unix, windows)))]
        {
            (base_loopback_ips(), None)
        }
    }

    fn hash(value: &impl Hash) -> u64 {
        let mut hasher = DefaultHasher::new();
        value.hash(&mut hasher);
        hasher.finish()
    }

    fn spawn_platform_watcher() {
        #[cfg(any(target_os = "linux", target_os = "android"))]
        linux_watch::spawn();
        #[cfg(windows)]
        windows_watch::spawn();
    }

    #[cfg(windows)]
    mod windows_watch {
        use super::{NetMonitor, base_loopback_ips};
        use std::{
            collections::{BTreeMap, BTreeSet, HashSet},
            ffi::c_void,
            net::{IpAddr, Ipv4Addr, Ipv6Addr},
            sync::{Condvar, Mutex},
            time::{Duration, Instant},
        };
        use windows_sys::Win32::{
            Foundation::{ERROR_BUFFER_OVERFLOW, HANDLE, NO_ERROR},
            NetworkManagement::{
                IpHelper::{
                    FreeMibTable, GAA_FLAG_SKIP_ANYCAST, GAA_FLAG_SKIP_DNS_SERVER,
                    GAA_FLAG_SKIP_MULTICAST, GetAdaptersAddresses, GetIpForwardTable2,
                    IF_TYPE_SOFTWARE_LOOPBACK, IP_ADAPTER_ADDRESSES_LH, MIB_IPFORWARD_ROW2,
                    MIB_IPFORWARD_TABLE2, MIB_IPINTERFACE_ROW, MIB_NOTIFICATION_TYPE,
                    MIB_UNICASTIPADDRESS_ROW, NotifyIpInterfaceChange, NotifyRouteChange2,
                    NotifyUnicastIpAddressChange,
                },
                Ndis::IF_OPER_STATUS,
            },
            Networking::WinSock::{
                AF_INET, AF_INET6, AF_UNSPEC, IpDadStatePreferred, SOCKADDR_IN, SOCKADDR_IN6,
                SOCKADDR_INET,
            },
            System::{
                SystemInformation::GetTickCount64, WindowsProgramming::QueryUnbiasedInterruptTime,
            },
        };

        const DEBOUNCE: Duration = Duration::from_millis(150);
        const IDLE_POLL: Duration = Duration::from_millis(2000);
        const SUSPEND_JUMP_MS: i64 = 5000;

        #[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
        pub(super) struct PhysicalFingerprint {
            links: BTreeMap<u32, i32>,
            addrs: BTreeSet<(u32, IpAddr, u8)>,
            routes: BTreeSet<(u16, u32, u8, Option<IpAddr>, Option<IpAddr>, u32)>,
        }

        struct MibTableGuard(*mut MIB_IPFORWARD_TABLE2);
        impl Drop for MibTableGuard {
            fn drop(&mut self) {
                if !self.0.is_null() {
                    // SAFETY: pointer was returned by GetIpForwardTable2.
                    unsafe { FreeMibTable(self.0.cast()) };
                }
            }
        }

        fn wide_ptr_to_string(ptr: *const u16) -> String {
            if ptr.is_null() {
                return String::new();
            }
            let mut len = 0usize;
            // SAFETY: Windows guarantees NUL-terminated UTF-16 strings in IP_ADAPTER_ADDRESSES_LH.
            while unsafe { *ptr.add(len) } != 0 {
                len += 1;
            }
            let slice = unsafe { std::slice::from_raw_parts(ptr, len) };
            String::from_utf16_lossy(slice)
        }

        fn is_virtual_adapter(friendly_name: &str, description: &str) -> bool {
            let desc_lower = description.to_ascii_lowercase();
            if desc_lower.contains("wintun") {
                return true;
            }
            let name_lower = friendly_name.to_ascii_lowercase();
            name_lower.starts_with("calibox")
                || name_lower.starts_with("wintun")
                || name_lower.starts_with("utun")
                || name_lower.starts_with("tun")
        }

        fn sockaddr_to_ip(
            sa: *const windows_sys::Win32::Networking::WinSock::SOCKADDR,
        ) -> Option<IpAddr> {
            if sa.is_null() {
                return None;
            }
            // SAFETY: `sa` points to a live SOCKADDR whose `sa_family` determines layout.
            let family = unsafe { (*sa).sa_family };
            match family {
                AF_INET => {
                    // SAFETY: AF_INET guarantees SOCKADDR_IN layout.
                    let sin = unsafe { &*(sa.cast::<SOCKADDR_IN>()) };
                    let addr = unsafe { sin.sin_addr.S_un.S_addr };
                    Some(IpAddr::V4(Ipv4Addr::from(u32::from_be(addr))))
                }
                AF_INET6 => {
                    // SAFETY: AF_INET6 guarantees SOCKADDR_IN6 layout.
                    let sin6 = unsafe { &*(sa.cast::<SOCKADDR_IN6>()) };
                    let bytes = unsafe { sin6.sin6_addr.u.Byte };
                    Some(IpAddr::V6(Ipv6Addr::from(bytes)).to_canonical())
                }
                _ => None,
            }
        }

        fn sockaddr_inet_to_ip(si: &SOCKADDR_INET) -> Option<(u16, IpAddr)> {
            // SAFETY: `si_family` identifies the active union variant.
            let family = unsafe { si.si_family };
            match family {
                AF_INET => {
                    let addr = unsafe { si.Ipv4.sin_addr.S_un.S_addr };
                    Some((AF_INET, IpAddr::V4(Ipv4Addr::from(u32::from_be(addr)))))
                }
                AF_INET6 => {
                    let bytes = unsafe { si.Ipv6.sin6_addr.u.Byte };
                    Some((AF_INET6, IpAddr::V6(Ipv6Addr::from(bytes)).to_canonical()))
                }
                _ => None,
            }
        }

        pub(super) fn snapshot_windows_state() -> Option<(HashSet<IpAddr>, PhysicalFingerprint)> {
            let flags = GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_SKIP_DNS_SERVER;
            let mut size: u32 = 16 * 1024;
            for _ in 0..4 {
                // Use u64 backing to satisfy pointer alignment for IP_ADAPTER_ADDRESSES_LH.
                let mut aligned: Vec<u64> = vec![0u64; (size as usize).div_ceil(8)];
                let ptr = aligned.as_mut_ptr().cast::<IP_ADAPTER_ADDRESSES_LH>();
                // SAFETY: `aligned` is 8-byte aligned and holds at least `size` writable bytes.
                let status = unsafe {
                    GetAdaptersAddresses(AF_UNSPEC as u32, flags, std::ptr::null(), ptr, &mut size)
                };
                if status == NO_ERROR {
                    let mut ips = base_loopback_ips();
                    let mut fp = PhysicalFingerprint::default();

                    let mut cur = ptr as *const IP_ADAPTER_ADDRESSES_LH;
                    while !cur.is_null() {
                        // SAFETY: `cur` points into `aligned`, valid until end of this block.
                        let adapter = unsafe { &*cur };
                        let if_index = unsafe { adapter.Anonymous1.Anonymous.IfIndex };
                        let friendly = wide_ptr_to_string(adapter.FriendlyName);
                        let desc = wide_ptr_to_string(adapter.Description);
                        let is_physical = adapter.IfType != IF_TYPE_SOFTWARE_LOOPBACK
                            && !is_virtual_adapter(&friendly, &desc)
                            && if_index != 0;
                        if is_physical {
                            let status_val: IF_OPER_STATUS = adapter.OperStatus;
                            fp.links.insert(if_index, status_val);
                        }

                        let mut ua: *const windows_sys::Win32::NetworkManagement::IpHelper::IP_ADAPTER_UNICAST_ADDRESS_LH =
                            adapter.FirstUnicastAddress;
                        while !ua.is_null() {
                            // SAFETY: valid node in FirstUnicastAddress list.
                            let node = unsafe { &*ua };
                            if let Some(ip) = sockaddr_to_ip(node.Address.lpSockaddr) {
                                ips.insert(ip);
                                if is_physical && node.DadState == IpDadStatePreferred {
                                    fp.addrs.insert((if_index, ip, node.OnLinkPrefixLength));
                                }
                            }
                            ua = node.Next;
                        }
                        cur = adapter.Next as *const _;
                    }

                    // Query routing table for default/gateway routes on physical adapters.
                    let mut table: *mut MIB_IPFORWARD_TABLE2 = std::ptr::null_mut();
                    // SAFETY: writes newly allocated table pointer on NO_ERROR.
                    if unsafe { GetIpForwardTable2(AF_UNSPEC, &mut table) } == NO_ERROR
                        && !table.is_null()
                    {
                        let _guard = MibTableGuard(table);
                        // SAFETY: `table` contains `NumEntries` initialized MIB_IPFORWARD_ROW2 entries.
                        let count = unsafe { (*table).NumEntries } as usize;
                        let rows =
                            unsafe { std::slice::from_raw_parts((*table).Table.as_ptr(), count) };
                        for row in rows {
                            if !fp.links.contains_key(&row.InterfaceIndex) {
                                continue;
                            }
                            let prefix_len = row.DestinationPrefix.PrefixLength;
                            let dst = sockaddr_inet_to_ip(&row.DestinationPrefix.Prefix);
                            let gw = sockaddr_inet_to_ip(&row.NextHop)
                                .map(|(_, ip)| ip)
                                .filter(|ip| !ip.is_unspecified());
                            if prefix_len == 0 || gw.is_some() {
                                let (family, dst_ip) = match dst {
                                    Some((f, ip)) => (f, Some(ip)),
                                    None => (AF_UNSPEC, None),
                                };
                                fp.routes.insert((
                                    family,
                                    row.InterfaceIndex,
                                    prefix_len,
                                    dst_ip,
                                    gw,
                                    row.Metric,
                                ));
                            }
                        }
                    }

                    return Some((ips, fp));
                }
                if status != ERROR_BUFFER_OVERFLOW {
                    return None;
                }
            }
            None
        }

        struct NotifySignal {
            state: Mutex<(bool, bool)>,
            cv: Condvar,
        }

        impl NotifySignal {
            fn trigger(&self, addr_touched: bool, topo_candidate: bool) {
                let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
                guard.0 |= addr_touched;
                guard.1 |= topo_candidate;
                self.cv.notify_one();
            }
        }

        unsafe extern "system" fn on_iface_change(
            ctx: *const c_void,
            _row: *const MIB_IPINTERFACE_ROW,
            _kind: MIB_NOTIFICATION_TYPE,
        ) {
            if !ctx.is_null() {
                // SAFETY: `ctx` points to leaked static NotifySignal.
                unsafe { &*(ctx.cast::<NotifySignal>()) }.trigger(true, true);
            }
        }

        unsafe extern "system" fn on_addr_change(
            ctx: *const c_void,
            _row: *const MIB_UNICASTIPADDRESS_ROW,
            _kind: MIB_NOTIFICATION_TYPE,
        ) {
            if !ctx.is_null() {
                // SAFETY: `ctx` points to leaked static NotifySignal.
                unsafe { &*(ctx.cast::<NotifySignal>()) }.trigger(true, true);
            }
        }

        unsafe extern "system" fn on_route_change(
            ctx: *const c_void,
            _row: *const MIB_IPFORWARD_ROW2,
            _kind: MIB_NOTIFICATION_TYPE,
        ) {
            if !ctx.is_null() {
                // SAFETY: `ctx` points to leaked static NotifySignal.
                unsafe { &*(ctx.cast::<NotifySignal>()) }.trigger(false, true);
            }
        }

        fn suspend_offset_ms() -> i64 {
            // SAFETY: GetTickCount64 is infallible.
            let tick_ms = unsafe { GetTickCount64() } as i64;
            let mut unbiased_100ns: u64 = 0;
            // SAFETY: valid writable u64 pointer.
            if unsafe { QueryUnbiasedInterruptTime(&mut unbiased_100ns) } != 0 {
                let unbiased_ms = (unbiased_100ns / 10_000) as i64;
                tick_ms.saturating_sub(unbiased_ms)
            } else {
                0
            }
        }

        pub(super) fn spawn() {
            let signal: &'static NotifySignal = Box::leak(Box::new(NotifySignal {
                state: Mutex::new((false, false)),
                cv: Condvar::new(),
            }));
            let ctx = std::ptr::from_ref(signal).cast::<c_void>();
            let mut h_iface: HANDLE = std::ptr::null_mut();
            let mut h_addr: HANDLE = std::ptr::null_mut();
            let mut h_route: HANDLE = std::ptr::null_mut();
            // SAFETY: callbacks and `ctx` live for the process lifetime; initialnotification=false.
            let rc_iface = unsafe {
                NotifyIpInterfaceChange(AF_UNSPEC, Some(on_iface_change), ctx, false, &mut h_iface)
            };
            let rc_addr = unsafe {
                NotifyUnicastIpAddressChange(
                    AF_UNSPEC,
                    Some(on_addr_change),
                    ctx,
                    false,
                    &mut h_addr,
                )
            };
            let rc_route = unsafe {
                NotifyRouteChange2(AF_UNSPEC, Some(on_route_change), ctx, false, &mut h_route)
            };
            if rc_iface != NO_ERROR || rc_addr != NO_ERROR || rc_route != NO_ERROR {
                tracing::debug!(
                    rc_iface,
                    rc_addr,
                    rc_route,
                    "one or more iphlpapi network change notifications failed to register"
                );
            }
            let _ = std::thread::Builder::new()
                .name("calibox-net-watch".into())
                .spawn(move || run_loop(signal));
        }

        fn run_loop(signal: &'static NotifySignal) {
            let mut last_fp = snapshot_windows_state()
                .map(|(ips, fp)| {
                    NetMonitor::get().replace_local_ips(ips);
                    fp
                })
                .unwrap_or_default();
            let mut last_suspend_ms = suspend_offset_ms();
            let mut debounce_until: Option<Instant> = None;

            loop {
                let wait_dur = match debounce_until {
                    Some(deadline) => deadline
                        .saturating_duration_since(Instant::now())
                        .clamp(Duration::from_millis(1), IDLE_POLL),
                    None => IDLE_POLL,
                };
                let (addr_touched, topo_candidate) = {
                    let guard = signal.state.lock().unwrap_or_else(|e| e.into_inner());
                    let (mut guard, _) = signal
                        .cv
                        .wait_timeout_while(guard, wait_dur, |st| !st.0 && !st.1)
                        .unwrap_or_else(|e| e.into_inner());
                    let taken = *guard;
                    *guard = (false, false);
                    taken
                };

                if addr_touched && let Some((ips, _)) = snapshot_windows_state() {
                    NetMonitor::get().replace_local_ips(ips);
                }

                if topo_candidate && debounce_until.is_none() {
                    debounce_until = Some(Instant::now() + DEBOUNCE);
                }

                let now_suspend = suspend_offset_ms();
                let slept = now_suspend.saturating_sub(last_suspend_ms) >= SUSPEND_JUMP_MS;
                if slept {
                    last_suspend_ms = now_suspend;
                }

                let debounce_ready = debounce_until.is_some_and(|d| Instant::now() >= d);
                if slept || debounce_ready {
                    debounce_until = None;
                    if let Some((ips, next_fp)) = snapshot_windows_state() {
                        NetMonitor::get().replace_local_ips(ips);
                        if slept {
                            last_fp = next_fp;
                            NetMonitor::get().notify_changed("sleep-wake");
                        } else if next_fp != last_fp {
                            last_fp = next_fp;
                            NetMonitor::get().notify_changed("topology-change");
                        }
                    } else if slept {
                        NetMonitor::get().notify_changed("sleep-wake");
                    }
                }
            }
        }
    }

    #[cfg(any(target_os = "linux", target_os = "android"))]
    mod linux_watch {
        use super::{NetMonitor, base_loopback_ips, collect_ifaddrs_ips};
        use std::{
            collections::{BTreeMap, BTreeSet, HashSet},
            io,
            net::{IpAddr, Ipv4Addr, Ipv6Addr},
            os::fd::{AsRawFd, FromRawFd, OwnedFd},
            path::Path,
            sync::atomic::{AtomicU32, Ordering},
            time::{Duration, Instant},
        };

        const NLMSG_NOOP: u16 = 0x1;
        const NLMSG_ERROR: u16 = 0x2;
        const NLMSG_DONE: u16 = 0x3;
        const NLM_F_REQUEST: u16 = 0x001;
        const NLM_F_ROOT: u16 = 0x100;
        const NLM_F_MATCH: u16 = 0x200;
        const NLM_F_DUMP: u16 = NLM_F_ROOT | NLM_F_MATCH;

        const RTM_NEWLINK: u16 = 16;
        const RTM_DELLINK: u16 = 17;
        const RTM_GETLINK: u16 = 18;
        const RTM_NEWADDR: u16 = 20;
        const RTM_DELADDR: u16 = 21;
        const RTM_GETADDR: u16 = 22;
        const RTM_NEWROUTE: u16 = 24;
        const RTM_DELROUTE: u16 = 25;
        const RTM_GETROUTE: u16 = 26;

        const RTMGRP_LINK: u32 = 0x1;
        const RTMGRP_IPV4_IFADDR: u32 = 0x10;
        const RTMGRP_IPV4_ROUTE: u32 = 0x40;
        const RTMGRP_IPV6_IFADDR: u32 = 0x100;
        const RTMGRP_IPV6_ROUTE: u32 = 0x400;

        const IFLA_IFNAME: u16 = 3;
        const IFA_ADDRESS: u16 = 1;
        const IFA_LOCAL: u16 = 2;
        const IFA_FLAGS: u16 = 8;
        const IFA_F_DEPRECATED: u32 = 0x20;
        const IFA_F_TENTATIVE: u32 = 0x40;

        const RTA_DST: u16 = 1;
        const RTA_OIF: u16 = 4;
        const RTA_GATEWAY: u16 = 5;
        const RTA_PRIORITY: u16 = 6;
        const RTA_TABLE: u16 = 15;

        const RTN_UNICAST: u8 = 1;
        const RT_TABLE_DEFAULT: u32 = 253;
        const RT_TABLE_MAIN: u32 = 254;
        const RT_TABLE_LOCAL: u32 = 255;
        const CALIBOX_TUN_TABLE: u32 = 2026;

        const ARPHRD_LOOPBACK: u16 = 772;
        const ARPHRD_NONE: u16 = 65534;
        const ARPHRD_VOID: u16 = 0xffff;
        const IFF_LOWER_UP: u32 = 0x10000;

        const SOL_NETLINK: libc::c_int = 270;
        const NETLINK_NO_ENOBUFS: libc::c_int = 5;

        const DEBOUNCE: Duration = Duration::from_millis(150);
        const IDLE_POLL_MS: libc::c_int = 2000;
        const SUSPEND_JUMP_MS: i64 = 5000;

        #[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
        pub(super) struct PhysicalFingerprint {
            links: BTreeMap<u32, u32>,
            addrs: BTreeSet<(u32, IpAddr, u8)>,
            routes: BTreeSet<(
                u8,
                u32,
                u8,
                Option<IpAddr>,
                Option<u32>,
                Option<IpAddr>,
                u32,
            )>,
        }

        static SEQ: AtomicU32 = AtomicU32::new(1);

        #[inline]
        const fn nlmsg_align(len: usize) -> usize {
            (len + 3) & !3
        }

        struct AttrIter<'a> {
            rem: &'a [u8],
        }

        impl<'a> Iterator for AttrIter<'a> {
            type Item = (u16, &'a [u8]);
            fn next(&mut self) -> Option<Self::Item> {
                if self.rem.len() < 4 {
                    return None;
                }
                let rta_len = u16::from_ne_bytes([self.rem[0], self.rem[1]]) as usize;
                let rta_type = u16::from_ne_bytes([self.rem[2], self.rem[3]]) & 0x3fff;
                if rta_len < 4 || rta_len > self.rem.len() {
                    self.rem = &[];
                    return None;
                }
                let payload = &self.rem[4..rta_len];
                let step = nlmsg_align(rta_len).min(self.rem.len());
                self.rem = &self.rem[step..];
                Some((rta_type, payload))
            }
        }

        fn open_query_socket() -> io::Result<OwnedFd> {
            // SAFETY: standard AF_NETLINK socket creation.
            let raw = unsafe {
                libc::socket(
                    libc::AF_NETLINK,
                    libc::SOCK_RAW | libc::SOCK_CLOEXEC,
                    libc::NETLINK_ROUTE,
                )
            };
            if raw < 0 {
                return Err(io::Error::last_os_error());
            }
            // SAFETY: freshly created descriptor.
            let fd = unsafe { OwnedFd::from_raw_fd(raw) };
            let tv = libc::timeval {
                tv_sec: 1,
                tv_usec: 0,
            };
            // SAFETY: valid timeval on live socket.
            unsafe {
                libc::setsockopt(
                    fd.as_raw_fd(),
                    libc::SOL_SOCKET,
                    libc::SO_RCVTIMEO,
                    (&tv as *const libc::timeval).cast(),
                    size_of::<libc::timeval>() as libc::socklen_t,
                );
            }
            // SAFETY: plain C struct zero-init.
            let mut local: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
            local.nl_family = libc::AF_NETLINK as libc::sa_family_t;
            // SAFETY: binding kernel-assigned nl_pid.
            if unsafe {
                libc::bind(
                    fd.as_raw_fd(),
                    (&local as *const libc::sockaddr_nl).cast(),
                    size_of::<libc::sockaddr_nl>() as libc::socklen_t,
                )
            } < 0
            {
                return Err(io::Error::last_os_error());
            }
            Ok(fd)
        }

        fn netlink_dump(
            fd: &OwnedFd,
            nl_type: u16,
            family: u8,
            hdr_len: usize,
        ) -> io::Result<Vec<(u16, Vec<u8>)>> {
            let seq = SEQ.fetch_add(1, Ordering::Relaxed);
            let mut req = vec![0u8; 16 + hdr_len];
            req[4..6].copy_from_slice(&nl_type.to_ne_bytes());
            let flags = NLM_F_REQUEST | NLM_F_DUMP;
            req[6..8].copy_from_slice(&flags.to_ne_bytes());
            req[16] = family;
            let total = req.len() as u32;
            req[0..4].copy_from_slice(&total.to_ne_bytes());
            req[8..12].copy_from_slice(&seq.to_ne_bytes());

            // SAFETY: sockaddr_nl targeting kernel.
            let mut kernel: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
            kernel.nl_family = libc::AF_NETLINK as libc::sa_family_t;
            // SAFETY: fd is live and req/kernel are valid.
            let sent = unsafe {
                libc::sendto(
                    fd.as_raw_fd(),
                    req.as_ptr().cast(),
                    req.len(),
                    0,
                    (&kernel as *const libc::sockaddr_nl).cast(),
                    size_of::<libc::sockaddr_nl>() as libc::socklen_t,
                )
            };
            if sent < 0 {
                return Err(io::Error::last_os_error());
            }

            let mut out = Vec::new();
            let mut rx = vec![0u8; 32768];
            loop {
                // SAFETY: fd is live and rx is valid writable memory.
                let n = unsafe { libc::recv(fd.as_raw_fd(), rx.as_mut_ptr().cast(), rx.len(), 0) };
                if n < 0 {
                    let err = io::Error::last_os_error();
                    if err.kind() == io::ErrorKind::Interrupted {
                        continue;
                    }
                    return Err(err);
                }
                let n = n as usize;
                if n == 0 {
                    break;
                }
                let mut off = 0usize;
                while off + 16 <= n {
                    let len = u32::from_ne_bytes(rx[off..off + 4].try_into().unwrap()) as usize;
                    if len < 16 || off + len > n {
                        break;
                    }
                    let msg_type = u16::from_ne_bytes(rx[off + 4..off + 6].try_into().unwrap());
                    let msg_seq = u32::from_ne_bytes(rx[off + 8..off + 12].try_into().unwrap());
                    if msg_seq == seq {
                        if msg_type == NLMSG_DONE {
                            return Ok(out);
                        }
                        if msg_type == NLMSG_ERROR {
                            if len < 20 {
                                return Err(io::Error::other("truncated NLMSG_ERROR"));
                            }
                            let code =
                                i32::from_ne_bytes(rx[off + 16..off + 20].try_into().unwrap());
                            if code == 0 {
                                return Ok(out);
                            }
                            return Err(io::Error::from_raw_os_error(-code));
                        }
                        if msg_type != NLMSG_NOOP {
                            out.push((msg_type, rx[off + 16..off + len].to_vec()));
                        }
                    }
                    off += nlmsg_align(len);
                }
            }
            Ok(out)
        }

        fn is_virtual_tun_name(name: &str) -> bool {
            name.starts_with("utun")
                || name.starts_with("tun")
                || name.starts_with("calibox")
                || Path::new(&format!("/sys/class/net/{name}/tun_flags")).exists()
        }

        pub(super) fn snapshot_kernel_state() -> Option<(HashSet<IpAddr>, PhysicalFingerprint)> {
            let fd = open_query_socket().ok()?;
            let mut fp = PhysicalFingerprint::default();
            let mut ips = base_loopback_ips();

            // 1. Links: identify physical (non-loopback, non-TUN) interfaces.
            let links = netlink_dump(&fd, RTM_GETLINK, libc::AF_UNSPEC as u8, 16).ok()?;
            for (msg_type, payload) in links {
                if msg_type != RTM_NEWLINK || payload.len() < 16 {
                    continue;
                }
                let ifi_type = u16::from_ne_bytes([payload[2], payload[3]]);
                let ifi_index = i32::from_ne_bytes(payload[4..8].try_into().unwrap());
                let ifi_flags = u32::from_ne_bytes(payload[8..12].try_into().unwrap());
                if ifi_index <= 0 {
                    continue;
                }
                if (ifi_flags & (libc::IFF_LOOPBACK as u32)) != 0
                    || matches!(ifi_type, ARPHRD_LOOPBACK | ARPHRD_NONE | ARPHRD_VOID)
                {
                    continue;
                }
                let mut ifname = None;
                for (attr, val) in (AttrIter {
                    rem: &payload[16..],
                }) {
                    if attr == IFLA_IFNAME {
                        let nul = val.iter().position(|&b| b == 0).unwrap_or(val.len());
                        ifname = std::str::from_utf8(&val[..nul]).ok();
                        break;
                    }
                }
                if ifname.is_some_and(is_virtual_tun_name) {
                    continue;
                }
                let carrier_mask =
                    (libc::IFF_UP as u32) | (libc::IFF_RUNNING as u32) | IFF_LOWER_UP;
                fp.links.insert(ifi_index as u32, ifi_flags & carrier_mask);
            }

            // 2. Interface addresses: populate ALL local IPs + physical non-tentative addresses.
            let addrs = netlink_dump(&fd, RTM_GETADDR, libc::AF_UNSPEC as u8, 8).ok()?;
            for (msg_type, payload) in addrs {
                if msg_type != RTM_NEWADDR || payload.len() < 8 {
                    continue;
                }
                let family = payload[0] as libc::c_int;
                let prefix_len = payload[1];
                let mut ext_flags = u32::from(payload[2]);
                let ifindex = u32::from_ne_bytes(payload[4..8].try_into().unwrap());
                let mut ifa_addr: Option<IpAddr> = None;
                let mut ifa_local: Option<IpAddr> = None;
                for (attr, val) in (AttrIter { rem: &payload[8..] }) {
                    match attr {
                        IFA_ADDRESS => {
                            if family == libc::AF_INET && val.len() == 4 {
                                let octets: [u8; 4] = val.try_into().unwrap();
                                ifa_addr = Some(IpAddr::V4(Ipv4Addr::from(octets)));
                            } else if family == libc::AF_INET6 && val.len() == 16 {
                                let octets: [u8; 16] = val.try_into().unwrap();
                                ifa_addr = Some(IpAddr::V6(Ipv6Addr::from(octets)).to_canonical());
                            }
                        }
                        IFA_LOCAL => {
                            if family == libc::AF_INET && val.len() == 4 {
                                let octets: [u8; 4] = val.try_into().unwrap();
                                ifa_local = Some(IpAddr::V4(Ipv4Addr::from(octets)));
                            } else if family == libc::AF_INET6 && val.len() == 16 {
                                let octets: [u8; 16] = val.try_into().unwrap();
                                ifa_local = Some(IpAddr::V6(Ipv6Addr::from(octets)).to_canonical());
                            }
                        }
                        IFA_FLAGS if val.len() == 4 => {
                            ext_flags = u32::from_ne_bytes(val.try_into().unwrap());
                        }
                        _ => {}
                    }
                }
                let Some(ip) = ifa_local.or(ifa_addr) else {
                    continue;
                };
                ips.insert(ip);
                if fp.links.contains_key(&ifindex)
                    && (ext_flags & (IFA_F_DEPRECATED | IFA_F_TENTATIVE)) == 0
                {
                    fp.addrs.insert((ifindex, ip, prefix_len));
                }
            }

            // 3. Physical default/gateway routes (excluding Calibox table 2026 & local table).
            for family in [libc::AF_INET as u8, libc::AF_INET6 as u8] {
                let Ok(routes) = netlink_dump(&fd, RTM_GETROUTE, family, 12) else {
                    continue;
                };
                for (msg_type, payload) in routes {
                    if msg_type != RTM_NEWROUTE || payload.len() < 12 || payload[0] != family {
                        continue;
                    }
                    let dst_len = payload[1];
                    let rtm_type = payload[7];
                    if rtm_type != RTN_UNICAST {
                        continue;
                    }
                    let mut eff_table = payload[4] as u32;
                    let mut dst_ip: Option<IpAddr> = None;
                    let mut gw_ip: Option<IpAddr> = None;
                    let mut oif: Option<u32> = None;
                    let mut prio: u32 = 0;
                    for (attr, val) in (AttrIter {
                        rem: &payload[12..],
                    }) {
                        match attr {
                            RTA_TABLE if val.len() == 4 => {
                                eff_table = u32::from_ne_bytes(val.try_into().unwrap());
                            }
                            RTA_DST => {
                                if family == libc::AF_INET as u8 && val.len() == 4 {
                                    let octets: [u8; 4] = val.try_into().unwrap();
                                    dst_ip = Some(IpAddr::V4(Ipv4Addr::from(octets)));
                                } else if family == libc::AF_INET6 as u8 && val.len() == 16 {
                                    let octets: [u8; 16] = val.try_into().unwrap();
                                    dst_ip = Some(IpAddr::V6(Ipv6Addr::from(octets)));
                                }
                            }
                            RTA_GATEWAY => {
                                if family == libc::AF_INET as u8 && val.len() == 4 {
                                    let octets: [u8; 4] = val.try_into().unwrap();
                                    gw_ip = Some(IpAddr::V4(Ipv4Addr::from(octets)));
                                } else if family == libc::AF_INET6 as u8 && val.len() == 16 {
                                    let octets: [u8; 16] = val.try_into().unwrap();
                                    gw_ip = Some(IpAddr::V6(Ipv6Addr::from(octets)));
                                }
                            }
                            RTA_OIF if val.len() == 4 => {
                                oif = Some(u32::from_ne_bytes(val.try_into().unwrap()));
                            }
                            RTA_PRIORITY if val.len() == 4 => {
                                prio = u32::from_ne_bytes(val.try_into().unwrap());
                            }
                            _ => {}
                        }
                    }
                    if eff_table == CALIBOX_TUN_TABLE || eff_table == RT_TABLE_LOCAL {
                        continue;
                    }
                    if !matches!(eff_table, RT_TABLE_MAIN | RT_TABLE_DEFAULT)
                        && !(cfg!(target_os = "android") && dst_len == 0)
                    {
                        continue;
                    }
                    if oif.is_some_and(|idx| !fp.links.contains_key(&idx)) {
                        continue;
                    }
                    if dst_len == 0 || gw_ip.is_some() {
                        fp.routes
                            .insert((family, eff_table, dst_len, dst_ip, oif, gw_ip, prio));
                    }
                }
            }

            Some((ips, fp))
        }

        fn open_multicast_socket() -> io::Result<OwnedFd> {
            // SAFETY: standard non-blocking netlink route socket.
            let raw = unsafe {
                libc::socket(
                    libc::AF_NETLINK,
                    libc::SOCK_RAW | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC,
                    libc::NETLINK_ROUTE,
                )
            };
            if raw < 0 {
                return Err(io::Error::last_os_error());
            }
            // SAFETY: freshly created descriptor.
            let fd = unsafe { OwnedFd::from_raw_fd(raw) };
            let one: libc::c_int = 1;
            // SAFETY: best-effort NETLINK_NO_ENOBUFS so burst route updates do not stall recv.
            unsafe {
                let _ = libc::setsockopt(
                    fd.as_raw_fd(),
                    SOL_NETLINK,
                    NETLINK_NO_ENOBUFS,
                    (&one as *const libc::c_int).cast(),
                    size_of::<libc::c_int>() as libc::socklen_t,
                );
            }
            // SAFETY: plain C struct zero-init.
            let mut local: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
            local.nl_family = libc::AF_NETLINK as libc::sa_family_t;
            local.nl_groups = RTMGRP_LINK
                | RTMGRP_IPV4_IFADDR
                | RTMGRP_IPV4_ROUTE
                | RTMGRP_IPV6_IFADDR
                | RTMGRP_IPV6_ROUTE;
            // SAFETY: bind multicast groups on live socket.
            if unsafe {
                libc::bind(
                    fd.as_raw_fd(),
                    (&local as *const libc::sockaddr_nl).cast(),
                    size_of::<libc::sockaddr_nl>() as libc::socklen_t,
                )
            } < 0
            {
                return Err(io::Error::last_os_error());
            }
            Ok(fd)
        }

        fn clock_ms(clock_id: libc::clockid_t) -> Option<i64> {
            let mut ts = libc::timespec {
                tv_sec: 0,
                tv_nsec: 0,
            };
            // SAFETY: valid timespec pointer.
            if unsafe { libc::clock_gettime(clock_id, &mut ts) } == 0 {
                Some((ts.tv_sec as i64) * 1000 + (ts.tv_nsec as i64) / 1_000_000)
            } else {
                None
            }
        }

        fn suspend_offset_ms() -> i64 {
            match (
                clock_ms(libc::CLOCK_BOOTTIME),
                clock_ms(libc::CLOCK_MONOTONIC),
            ) {
                (Some(boot), Some(mono)) => boot.saturating_sub(mono),
                _ => 0,
            }
        }

        fn route_msg_is_ignored(payload: &[u8]) -> bool {
            if payload.len() < 12 {
                return true;
            }
            let mut eff_table = payload[4] as u32;
            for (attr, val) in (AttrIter {
                rem: &payload[12..],
            }) {
                if attr == RTA_TABLE && val.len() == 4 {
                    eff_table = u32::from_ne_bytes(val.try_into().unwrap());
                    break;
                }
            }
            eff_table == CALIBOX_TUN_TABLE || eff_table == RT_TABLE_LOCAL
        }

        pub(super) fn spawn() {
            let Ok(mcast) = open_multicast_socket() else {
                return;
            };
            let _ = std::thread::Builder::new()
                .name("calibox-net-watch".into())
                .spawn(move || run_loop(mcast));
        }

        fn run_loop(mcast: OwnedFd) {
            let mut last_fp = snapshot_kernel_state()
                .map(|(ips, fp)| {
                    NetMonitor::get().replace_local_ips(ips);
                    fp
                })
                .unwrap_or_default();
            let mut last_suspend_ms = suspend_offset_ms();
            let mut debounce_until: Option<Instant> = None;
            let mut buf = vec![0u8; 16384];

            loop {
                let timeout_ms: libc::c_int = match debounce_until {
                    Some(deadline) => {
                        let rem = deadline.saturating_duration_since(Instant::now());
                        (rem.as_millis() as libc::c_int).clamp(1, IDLE_POLL_MS)
                    }
                    None => IDLE_POLL_MS,
                };
                let mut pfd = libc::pollfd {
                    fd: mcast.as_raw_fd(),
                    events: libc::POLLIN,
                    revents: 0,
                };
                // SAFETY: polling single owned descriptor.
                let rc = unsafe { libc::poll(&mut pfd, 1, timeout_ms) };
                let mut addr_touched = false;
                let mut topo_candidate = false;

                if rc > 0 && (pfd.revents & (libc::POLLIN | libc::POLLERR)) != 0 {
                    loop {
                        // SAFETY: non-blocking recv into valid buffer.
                        let n = unsafe {
                            libc::recv(
                                mcast.as_raw_fd(),
                                buf.as_mut_ptr().cast(),
                                buf.len(),
                                libc::MSG_DONTWAIT,
                            )
                        };
                        if n < 0 {
                            let err = io::Error::last_os_error();
                            if err.raw_os_error() == Some(libc::ENOBUFS) {
                                addr_touched = true;
                                topo_candidate = true;
                                continue;
                            }
                            break;
                        }
                        if n == 0 {
                            break;
                        }
                        let n = n as usize;
                        let mut off = 0usize;
                        while off + 16 <= n {
                            let len =
                                u32::from_ne_bytes(buf[off..off + 4].try_into().unwrap()) as usize;
                            if len < 16 || off + len > n {
                                break;
                            }
                            let msg_type =
                                u16::from_ne_bytes(buf[off + 4..off + 6].try_into().unwrap());
                            let payload = &buf[off + 16..off + len];
                            match msg_type {
                                RTM_NEWADDR | RTM_DELADDR => {
                                    addr_touched = true;
                                    topo_candidate = true;
                                }
                                RTM_NEWLINK | RTM_DELLINK => {
                                    addr_touched = true;
                                    topo_candidate = true;
                                }
                                RTM_NEWROUTE | RTM_DELROUTE => {
                                    if !route_msg_is_ignored(payload) {
                                        topo_candidate = true;
                                    }
                                }
                                _ => {}
                            }
                            off += nlmsg_align(len);
                        }
                    }
                }

                // Refresh O(1) local IP snapshot immediately on any address/link event.
                if addr_touched {
                    let ips = snapshot_kernel_state()
                        .map(|(ips, _)| ips)
                        .unwrap_or_else(collect_ifaddrs_ips);
                    NetMonitor::get().replace_local_ips(ips);
                }

                if topo_candidate && debounce_until.is_none() {
                    debounce_until = Some(Instant::now() + DEBOUNCE);
                }

                let now_suspend = suspend_offset_ms();
                let slept = now_suspend.saturating_sub(last_suspend_ms) >= SUSPEND_JUMP_MS;
                if slept {
                    last_suspend_ms = now_suspend;
                }

                let debounce_ready = debounce_until.is_some_and(|d| Instant::now() >= d);
                if slept || debounce_ready {
                    debounce_until = None;
                    if let Some((ips, next_fp)) = snapshot_kernel_state() {
                        NetMonitor::get().replace_local_ips(ips);
                        if slept {
                            last_fp = next_fp;
                            NetMonitor::get().notify_changed("sleep-wake");
                        } else if next_fp != last_fp {
                            last_fp = next_fp;
                            NetMonitor::get().notify_changed("topology-change");
                        }
                    } else if slept {
                        NetMonitor::get().notify_changed("sleep-wake");
                    }
                }
            }
        }
    }
}

/// Zero-syscall `O(1)` lookup against the live kernel-synchronized local interface IP snapshot.
pub fn is_local_ip(ip: IpAddr) -> bool {
    monitor::NetMonitor::get().is_local_ip(ip)
}

/// Subscribe to debounced physical network topology and sleep-wake generation increments.
pub fn subscribe_network_changes() -> tokio::sync::watch::Receiver<u64> {
    monitor::NetMonitor::get().subscribe()
}

/// Current monotonic physical network generation counter.
pub fn network_generation() -> u64 {
    monitor::NetMonitor::get().generation()
}

/// Monotonic counter incremented on every interface/unicast-address or network change.
#[cfg(windows)]
pub(crate) fn address_generation() -> u64 {
    monitor::NetMonitor::get().addr_generation()
}

/// Identifies the current network, also across restarts: the same after a restart on an unchanged
/// network, another one after every change.
#[cfg_attr(not(any(target_os = "linux", target_os = "android")), allow(dead_code))]
pub(super) fn network_key() -> u64 {
    monitor::NetMonitor::get().network_key()
}

/// Explicitly broadcast a physical network change (e.g. from Android `ConnectivityManager`).
pub fn notify_network_changed() -> u64 {
    monitor::NetMonitor::get().notify_changed("external-signal")
}
