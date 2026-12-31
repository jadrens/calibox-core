use std::net::IpAddr;

#[allow(clippy::module_inception)]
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

        #[cfg(any(
            target_os = "linux",
            target_os = "android",
            target_os = "macos",
            windows
        ))]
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
            #[cfg(target_os = "macos")]
            {
                let refreshed = macos_watch::snapshot_macos_state()
                    .map(|(ips, _)| ips)
                    .unwrap_or_else(collect_ifaddrs_ips);
                if !refreshed.is_empty() {
                    self.replace_local_ips(refreshed);
                }
            }
            #[cfg(all(
                unix,
                not(any(target_os = "linux", target_os = "android", target_os = "macos"))
            ))]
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
                (ips, Some(hash(&fp)))
            } else {
                (collect_ifaddrs_ips(), None)
            }
        }
        #[cfg(target_os = "macos")]
        {
            if let Some((ips, fp)) = macos_watch::snapshot_macos_state() {
                (ips, Some(hash(&fp)))
            } else {
                (collect_ifaddrs_ips(), None)
            }
        }
        #[cfg(all(
            unix,
            not(any(target_os = "linux", target_os = "android", target_os = "macos"))
        ))]
        {
            (collect_ifaddrs_ips(), None)
        }
        #[cfg(windows)]
        {
            if let Some((ips, fp)) = windows_watch::snapshot_windows_state() {
                (ips, Some(hash(&fp)))
            } else {
                (base_loopback_ips(), None)
            }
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
        #[cfg(target_os = "macos")]
        macos_watch::spawn();
        #[cfg(windows)]
        windows_watch::spawn();
    }

    #[cfg(target_os = "macos")]
    mod macos_watch {
        use super::{NetMonitor, base_loopback_ips, collect_ifaddrs_ips};
        use std::{
            collections::{BTreeMap, BTreeSet, HashMap, HashSet},
            ffi::CStr,
            mem::size_of,
            net::{IpAddr, Ipv4Addr, Ipv6Addr},
            os::fd::{AsRawFd, FromRawFd, OwnedFd},
            time::{Duration, Instant},
        };

        const DEBOUNCE: Duration = Duration::from_millis(150);
        const IDLE_POLL_MS: libc::c_int = 2000;
        const SUSPEND_JUMP_MS: i64 = 5000;

        #[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
        pub(super) struct PhysicalFingerprint {
            links: BTreeMap<u32, i32>,
            addrs: BTreeSet<(u32, IpAddr, u8)>,
            routes: BTreeSet<(i32, u32, u8, Option<IpAddr>, Option<IpAddr>)>,
        }

        pub(super) fn is_virtual_tun_name(name: &str) -> bool {
            let lower = name.to_ascii_lowercase();
            lower.starts_with("utun")
                || lower.starts_with("tun")
                || lower.starts_with("tap")
                || lower.starts_with("ppp")
                || lower.starts_with("ipsec")
                || lower.starts_with("gif")
                || lower.starts_with("stf")
                || lower.starts_with("calibox")
        }

        pub(super) fn darwin_sa_roundup(sa_len: u8) -> usize {
            if sa_len == 0 {
                4
            } else {
                ((sa_len as usize) + 3) & !3
            }
        }

        pub(super) fn parse_bsd_netmask(sa: &[u8], family: i32) -> u8 {
            if sa.is_empty() || sa[0] == 0 {
                return 0;
            }
            let len = (sa[0] as usize).min(sa.len());
            let offset = match family {
                libc::AF_INET => 4,
                libc::AF_INET6 => 8,
                _ => return 0,
            };
            let max_bytes = match family {
                libc::AF_INET => 4,
                libc::AF_INET6 => 16,
                _ => 0,
            };
            if len <= offset {
                return 0;
            }
            let end = len.min(offset + max_bytes);
            let mut prefix: u8 = 0;
            for &b in &sa[offset..end] {
                let ones = b.leading_ones() as u8;
                prefix = prefix.saturating_add(ones);
                if b != 0xff {
                    break;
                }
            }
            prefix
        }

        fn mask_prefix_from_sockaddr(sa: *const libc::sockaddr, family: i32) -> u8 {
            if sa.is_null() {
                return 0;
            }
            // SAFETY: `sa` points to a live sockaddr from getifaddrs.
            let sa_len = unsafe { (*sa).sa_len } as usize;
            if sa_len == 0 {
                return 0;
            }
            // SAFETY: `sa` is readable for at least `sa_len` bytes.
            let bytes = unsafe { std::slice::from_raw_parts(sa.cast::<u8>(), sa_len) };
            parse_bsd_netmask(bytes, family)
        }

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
                    let octets: [u8; 16] = sa[8..24].try_into().ok()?;
                    let mut v6 = Ipv6Addr::from(octets);
                    // Clear Darwin's embedded scope ID in fe80:<ifindex>:: bytes 2..4.
                    if v6.octets()[0] == 0xfe && (v6.octets()[1] & 0xc0) == 0x80 {
                        let mut o = v6.octets();
                        o[2] = 0;
                        o[3] = 0;
                        v6 = Ipv6Addr::from(o);
                    }
                    Some((family, IpAddr::V6(v6).to_canonical()))
                }
                _ => None,
            }
        }

        fn dump_routes(
            links: &BTreeMap<u32, i32>,
        ) -> BTreeSet<(i32, u32, u8, Option<IpAddr>, Option<IpAddr>)> {
            let mut out = BTreeSet::new();
            let mut mib = [libc::CTL_NET, libc::PF_ROUTE, 0, 0, libc::NET_RT_DUMP2, 0];
            let mut len: usize = 0;
            // SAFETY: null output buffer queries the required sysctl buffer size.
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
                return out;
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
                return out;
            }
            let data = &buf[..actual.min(buf.len())];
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
                let ifindex = u32::from(hdr.rtm_index);
                let flags = hdr.rtm_flags;
                let skip_flags = libc::RTF_WASCLONED | libc::RTF_LLINFO | libc::RTF_MULTICAST;
                if (flags & libc::RTF_UP) != 0
                    && (flags & skip_flags) == 0
                    && links.contains_key(&ifindex)
                {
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
                            libc::RTAX_GATEWAY => gw = parse_route_ip(sa).map(|(_, ip)| ip),
                            libc::RTAX_NETMASK => mask_sa = Some(sa),
                            _ => {}
                        }
                        off = off.saturating_add(step);
                    }

                    if let Some((family, dst_ip)) = dst {
                        let prefix_len = if let Some(m) = mask_sa {
                            parse_bsd_netmask(m, family)
                        } else if (flags & libc::RTF_HOST) != 0 {
                            if family == libc::AF_INET6 { 128 } else { 32 }
                        } else {
                            0
                        };
                        if prefix_len == 0 || (flags & libc::RTF_GATEWAY) != 0 {
                            out.insert((family, ifindex, prefix_len, Some(dst_ip), gw));
                        }
                    }
                }
                pos += msg_len;
            }
            out
        }

        pub(super) fn snapshot_macos_state() -> Option<(HashSet<IpAddr>, PhysicalFingerprint)> {
            let mut addrs: *mut libc::ifaddrs = std::ptr::null_mut();
            // SAFETY: getifaddrs allocates a linked list of interface addresses into `addrs`.
            if unsafe { libc::getifaddrs(&mut addrs) } != 0 {
                return None;
            }
            let mut ips = base_loopback_ips();
            let mut fp = PhysicalFingerprint::default();
            let mut if_indices: HashMap<String, u32> = HashMap::new();
            let mut pending_addrs: Vec<(String, IpAddr, u8)> = Vec::new();

            let mut cur = addrs;
            while !cur.is_null() {
                // SAFETY: `cur` is a valid node returned by getifaddrs.
                let ifa = unsafe { &*cur };
                if !ifa.ifa_name.is_null() && !ifa.ifa_addr.is_null() {
                    // SAFETY: `ifa_name` is a NUL-terminated C string.
                    let name = unsafe { CStr::from_ptr(ifa.ifa_name) }
                        .to_string_lossy()
                        .into_owned();
                    let flags = ifa.ifa_flags as i32;
                    let is_physical = (flags & libc::IFF_LOOPBACK) == 0
                        && name != "lo0"
                        && !is_virtual_tun_name(&name);
                    // SAFETY: `ifa_addr` is non-null.
                    let family = unsafe { (*ifa.ifa_addr).sa_family } as libc::c_int;
                    match family {
                        libc::AF_LINK if is_physical => {
                            // SAFETY: AF_LINK guarantees sockaddr_dl layout.
                            let sdl = unsafe { &*(ifa.ifa_addr.cast::<libc::sockaddr_dl>()) };
                            let idx = u32::from(sdl.sdl_index);
                            if idx != 0 {
                                if_indices.insert(name, idx);
                                fp.links
                                    .insert(idx, flags & (libc::IFF_UP | libc::IFF_RUNNING));
                            }
                        }
                        libc::AF_INET => {
                            // SAFETY: AF_INET guarantees sockaddr_in layout.
                            let sin = unsafe { &*(ifa.ifa_addr.cast::<libc::sockaddr_in>()) };
                            let ip = IpAddr::V4(Ipv4Addr::from(u32::from_be(sin.sin_addr.s_addr)));
                            ips.insert(ip);
                            if is_physical {
                                let prefix = mask_prefix_from_sockaddr(ifa.ifa_netmask, family);
                                pending_addrs.push((name, ip, prefix));
                            }
                        }
                        libc::AF_INET6 => {
                            // SAFETY: AF_INET6 guarantees sockaddr_in6 layout.
                            let sin6 = unsafe { &*(ifa.ifa_addr.cast::<libc::sockaddr_in6>()) };
                            let ip =
                                IpAddr::V6(Ipv6Addr::from(sin6.sin6_addr.s6_addr)).to_canonical();
                            ips.insert(ip);
                            if is_physical {
                                let prefix = mask_prefix_from_sockaddr(ifa.ifa_netmask, family);
                                pending_addrs.push((name, ip, prefix));
                            }
                        }
                        _ => {}
                    }
                }
                cur = ifa.ifa_next;
            }
            // SAFETY: `addrs` was allocated by getifaddrs.
            unsafe { libc::freeifaddrs(addrs) };

            for (name, ip, prefix) in pending_addrs {
                let idx = if let Some(&existing) = if_indices.get(&name) {
                    existing
                } else if let Ok(c_name) = std::ffi::CString::new(name.as_str()) {
                    // SAFETY: `c_name` is a valid NUL-terminated C string.
                    let resolved = unsafe { libc::if_nametoindex(c_name.as_ptr()) };
                    if resolved != 0 {
                        if_indices.insert(name, resolved);
                        resolved
                    } else {
                        continue;
                    }
                } else {
                    continue;
                };
                fp.addrs.insert((idx, ip, prefix));
            }
            fp.routes = dump_routes(&fp.links);
            Some((ips, fp))
        }

        fn clock_ms(clock_id: libc::clockid_t) -> i64 {
            let mut ts = libc::timespec {
                tv_sec: 0,
                tv_nsec: 0,
            };
            // SAFETY: valid writable timespec pointer.
            if unsafe { libc::clock_gettime(clock_id, &mut ts) } == 0 {
                (ts.tv_sec as i64)
                    .saturating_mul(1000)
                    .saturating_add((ts.tv_nsec as i64) / 1_000_000)
            } else {
                0
            }
        }

        fn suspend_offset_ms() -> i64 {
            clock_ms(libc::CLOCK_MONOTONIC).saturating_sub(clock_ms(libc::CLOCK_UPTIME_RAW))
        }

        fn open_route_socket() -> Option<OwnedFd> {
            // SAFETY: PF_ROUTE raw socket works unprivileged on macOS.
            let fd = unsafe { libc::socket(libc::PF_ROUTE, libc::SOCK_RAW, libc::AF_UNSPEC) };
            if fd < 0 {
                return None;
            }
            // SAFETY: newly created valid descriptor owned by `owned`.
            let owned = unsafe { OwnedFd::from_raw_fd(fd) };
            // SAFETY: standard fcntl calls with no pointers.
            unsafe {
                let flags = libc::fcntl(owned.as_raw_fd(), libc::F_GETFD);
                if flags >= 0 {
                    libc::fcntl(owned.as_raw_fd(), libc::F_SETFD, flags | libc::FD_CLOEXEC);
                }
                let fl = libc::fcntl(owned.as_raw_fd(), libc::F_GETFL);
                if fl >= 0 {
                    libc::fcntl(owned.as_raw_fd(), libc::F_SETFL, fl | libc::O_NONBLOCK);
                }
            }
            Some(owned)
        }

        pub(super) fn spawn() {
            let Some(sock) = open_route_socket() else {
                tracing::debug!("failed to open PF_ROUTE socket for macOS network watch");
                return;
            };
            let _ = std::thread::Builder::new()
                .name("calibox-net-watch".into())
                .spawn(move || run_loop(sock));
        }

        fn run_loop(sock: OwnedFd) {
            let mut last_fp = snapshot_macos_state()
                .map(|(ips, fp)| {
                    NetMonitor::get().replace_local_ips(ips);
                    fp
                })
                .unwrap_or_default();
            let mut last_suspend_ms = suspend_offset_ms();
            let mut debounce_until: Option<Instant> = None;
            let mut buf = [0u8; 4096];

            loop {
                let timeout_ms = match debounce_until {
                    Some(deadline) => deadline
                        .saturating_duration_since(Instant::now())
                        .as_millis()
                        .clamp(1, IDLE_POLL_MS as u128)
                        as libc::c_int,
                    None => IDLE_POLL_MS,
                };
                let mut pfd = libc::pollfd {
                    fd: sock.as_raw_fd(),
                    events: libc::POLLIN,
                    revents: 0,
                };
                // SAFETY: `pfd` points to a valid single pollfd struct.
                let ready = unsafe { libc::poll(&mut pfd, 1, timeout_ms) };
                let mut addr_touched = false;
                let mut topo_candidate = false;

                if ready > 0 && (pfd.revents & libc::POLLIN) != 0 {
                    loop {
                        // SAFETY: `buf` is writable for `buf.len()` bytes.
                        let n = unsafe {
                            libc::recv(sock.as_raw_fd(), buf.as_mut_ptr().cast(), buf.len(), 0)
                        };
                        if n <= 0 {
                            break;
                        }
                        if n >= 4 {
                            let rtm_type = buf[3] as libc::c_int;
                            match rtm_type {
                                libc::RTM_NEWADDR | libc::RTM_DELADDR => {
                                    addr_touched = true;
                                    topo_candidate = true;
                                }
                                libc::RTM_IFINFO
                                | libc::RTM_IFINFO2
                                | libc::RTM_ADD
                                | libc::RTM_DELETE
                                | libc::RTM_CHANGE
                                | libc::RTM_REDIRECT => {
                                    topo_candidate = true;
                                }
                                _ => {}
                            }
                        }
                    }
                }

                if addr_touched {
                    let ips = snapshot_macos_state()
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
                    if let Some((ips, next_fp)) = snapshot_macos_state() {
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

        #[cfg(test)]
        mod tests {
            use super::*;

            #[test]
            fn parses_darwin_rounding_and_truncated_netmasks() {
                assert_eq!(darwin_sa_roundup(0), 4);
                assert_eq!(darwin_sa_roundup(1), 4);
                assert_eq!(darwin_sa_roundup(4), 4);
                assert_eq!(darwin_sa_roundup(5), 8);
                assert_eq!(darwin_sa_roundup(16), 16);
                assert_eq!(darwin_sa_roundup(28), 28);

                assert!(is_virtual_tun_name("utun7"));
                assert!(!is_virtual_tun_name("en0"));

                // IPv4 /0, /1, /24, /32
                assert_eq!(parse_bsd_netmask(&[], libc::AF_INET), 0);
                assert_eq!(parse_bsd_netmask(&[0], libc::AF_INET), 0);
                assert_eq!(
                    parse_bsd_netmask(&[5, libc::AF_INET as u8, 0, 0, 0x80], libc::AF_INET),
                    1
                );
                assert_eq!(
                    parse_bsd_netmask(
                        &[7, libc::AF_INET as u8, 0, 0, 0xff, 0xff, 0xff],
                        libc::AF_INET
                    ),
                    24
                );
                assert_eq!(
                    parse_bsd_netmask(
                        &[8, libc::AF_INET as u8, 0, 0, 0xff, 0xff, 0xff, 0xff],
                        libc::AF_INET
                    ),
                    32
                );

                // IPv6 /64, /128
                let mut m64 = vec![16u8, libc::AF_INET6 as u8, 0, 0, 0, 0, 0, 0];
                m64.extend_from_slice(&[0xff; 8]);
                assert_eq!(parse_bsd_netmask(&m64, libc::AF_INET6), 64);

                let mut m128 = vec![24u8, libc::AF_INET6 as u8, 0, 0, 0, 0, 0, 0];
                m128.extend_from_slice(&[0xff; 16]);
                assert_eq!(parse_bsd_netmask(&m128, libc::AF_INET6), 128);
            }

            #[test]
            fn live_macos_snapshot_succeeds() {
                let (ips, _fp) = snapshot_macos_state().expect("snapshot_macos_state");
                assert!(ips.contains(&IpAddr::V4(Ipv4Addr::LOCALHOST)));
            }
        }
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

        use crate::netlink::{AttrIter, dump as netlink_dump_raw, nlmsg_align, open_socket};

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

        fn open_query_socket() -> io::Result<OwnedFd> {
            open_socket(
                libc::NETLINK_ROUTE,
                libc::timeval {
                    tv_sec: 1,
                    tv_usec: 0,
                },
            )
        }

        fn netlink_dump(
            fd: &OwnedFd,
            nl_type: u16,
            family: u8,
            hdr_len: usize,
        ) -> io::Result<Vec<(u16, Vec<u8>)>> {
            let seq = SEQ.fetch_add(1, Ordering::Relaxed);
            netlink_dump_raw(
                fd,
                seq,
                nl_type,
                family,
                hdr_len,
                32768,
                "truncated NLMSG_ERROR",
            )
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
                for (attr, val) in AttrIter::new(&payload[16..]) {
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
                for (attr, val) in AttrIter::new(&payload[8..]) {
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
                    for (attr, val) in AttrIter::new(&payload[12..]) {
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
            for (attr, val) in AttrIter::new(&payload[12..]) {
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
