//! The binary sets its egress mark once, before constructing any node.
use std::{
    future::Future,
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    pin::Pin,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU32, AtomicUsize, Ordering},
    },
    time::Duration,
};
use tokio::{
    net::{TcpSocket, TcpStream, ToSocketAddrs, lookup_host},
    task::JoinSet,
};

/// Which implementation of a TCP congestion control to try first. The other
/// one is the fallback, then the socket keeps the system default.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum CcImpl {
    /// calibox BPF struct_ops from `tools/tcp-cc` (`cb_bbr*`, `cb_brutal`).
    #[default]
    Ebpf,
    /// Kernel modules: `bbr`, or `brutal` from apernet/tcp-brutal.
    Kernel,
}

/// Profile IDs match CBCC_PROFILE_* in tools/tcp-cc/cbcc.h.
#[repr(u32)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum BbrProfile {
    #[default]
    Standard = 0,
    Conservative = 1,
    Aggressive = 2,
    Insane = 3,
}

/// Sparse cbcc_profile words in ABI order. A set mask bit overrides even with
/// a zero value. Leave warm_default (14) and reserved words (21..24) clear.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct BbrOverrides {
    pub mask: u32,
    pub values: [u32; 24],
}

/// Per-socket TCP congestion control for one leg.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TcpCongestion {
    Bbr {
        profile: BbrProfile,
        overrides: BbrOverrides,
        /// Reuse and learn per-path bandwidth history (eBPF only).
        warm_start: bool,
        prefer: CcImpl,
    },
    Brutal {
        /// Send rate in bytes per second.
        rate: u64,
        /// cwnd gain in tenths, 10 = 1.0.
        cwnd_gain: u32,
        prefer: CcImpl,
    },
}

/// Bounds shared with tcp-brutal and `tools/tcp-cc/cbcc.h`.
pub const BRUTAL_RATE_RANGE: std::ops::RangeInclusive<u64> = 62_500..=125_000_000_000;
pub const BRUTAL_GAIN_RANGE: std::ops::RangeInclusive<u32> = 5..=80;

/// Apply `cc` to this TCP leg only and return the algorithm now in effect, or
/// `None` when every candidate failed and the system default remains.
/// `scope` separates this node's path history from other nodes.
pub fn apply_tcp_congestion(
    socket: &TcpStream,
    cc: &TcpCongestion,
    scope: u64,
) -> Option<&'static str> {
    #[cfg(target_os = "linux")]
    let active = tcp_cc::apply(socket, cc, scope);
    #[cfg(not(target_os = "linux"))]
    let active: Option<&'static str> = {
        let _ = (socket, scope);
        None
    };
    if let TcpCongestion::Bbr { overrides, .. } = cc
        && overrides.mask != 0
        && !active.is_some_and(|name| name.starts_with("cb_bbr"))
    {
        static WARN: std::sync::Once = std::sync::Once::new();
        WARN.call_once(|| {
            tracing::warn!(
                ?active,
                "bbr-overrides ignored because eBPF BBR is inactive"
            )
        });
    }
    active
}

#[cfg(target_os = "linux")]
mod tcp_cc {
    use super::{BbrOverrides, BbrProfile, CcImpl, TcpCongestion, network_generation};
    use std::os::fd::AsRawFd;
    use tokio::net::TcpStream;

    // ABI of tools/tcp-cc/cbcc.h and tcp-brutal.
    const CBCC_OPT: libc::c_int = 0x4342;
    const TCP_BRUTAL_PARAMS: libc::c_int = 23301;
    const CBCC_F_WARM: u32 = 1;

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct CbccOpt {
        scope: u64,
        generation: u64,
        brutal_rate: u64,
        brutal_gain: u32,
        flags: u32,
    }

    #[repr(C)]
    struct CbccExtended {
        base: CbccOpt,
        profile: u32,
        overrides: BbrOverrides,
    }

    const _: () = {
        assert!(size_of::<CbccOpt>() == 32);
        assert!(size_of::<CbccExtended>() == 136);
        assert!(std::mem::offset_of!(CbccExtended, overrides) == 36);
    };

    fn apply_options(
        base: CbccOpt,
        cc: &TcpCongestion,
        extended: impl FnOnce(&CbccExtended) -> std::io::Result<()>,
        legacy: impl FnOnce(&CbccOpt) -> std::io::Result<()>,
    ) -> std::io::Result<()> {
        if let TcpCongestion::Bbr {
            profile, overrides, ..
        } = cc
            && overrides.mask != 0
        {
            match extended(&CbccExtended {
                base,
                profile: *profile as u32,
                overrides: *overrides,
            }) {
                Ok(()) => return Ok(()),
                Err(error) => {
                    static WARN: std::sync::Once = std::sync::Once::new();
                    WARN.call_once(|| {
                        tracing::warn!(
                            %error,
                            "eBPF hook rejected bbr-overrides, retrying with base profile"
                        )
                    });
                }
            }
        }
        legacy(&base)
    }

    /// tcp-brutal v1 parameters, accepted by every module version and by cb_brutal.
    #[repr(C, packed)]
    struct BrutalParams {
        rate: u64,
        cwnd_gain: u32,
    }

    fn setopt<T>(socket: &TcpStream, name: libc::c_int, value: &T) -> std::io::Result<()> {
        // SAFETY: `value` is a live, initialized plain-data struct and the
        // kernel copies exactly size_of::<T>() bytes from it.
        let r = unsafe {
            libc::setsockopt(
                socket.as_raw_fd(),
                libc::IPPROTO_TCP,
                name,
                (value as *const T).cast(),
                std::mem::size_of::<T>() as libc::socklen_t,
            )
        };
        if r == 0 {
            Ok(())
        } else {
            Err(std::io::Error::last_os_error())
        }
    }

    /// Log each distinct outcome once per process.
    fn note(key: &'static str, detail: impl std::fmt::Display) {
        use std::collections::HashSet;
        use std::sync::{Mutex, OnceLock};
        static SEEN: OnceLock<Mutex<HashSet<&'static str>>> = OnceLock::new();
        if SEEN
            .get_or_init(Default::default)
            .lock()
            .is_ok_and(|mut s| s.insert(key))
        {
            tracing::debug!(%detail, "TCP congestion control: {key}");
        }
    }

    pub(super) fn apply(
        socket: &TcpStream,
        cc: &TcpCongestion,
        scope: u64,
    ) -> Option<&'static str> {
        let sock = socket2::SockRef::from(socket);
        let original = sock.tcp_congestion().ok();
        let restore = || {
            if let Some(name) = &original {
                let end = name.iter().position(|b| *b == 0).unwrap_or(name.len());
                let _ = sock.set_tcp_congestion(&name[..end]);
            }
        };
        let (prefer, brutal) = match cc {
            TcpCongestion::Bbr { prefer, .. } => (*prefer, None),
            TcpCongestion::Brutal {
                rate,
                cwnd_gain,
                prefer,
            } => (*prefer, Some((*rate, *cwnd_gain))),
        };
        let order = match prefer {
            CcImpl::Ebpf => [CcImpl::Ebpf, CcImpl::Kernel],
            CcImpl::Kernel => [CcImpl::Kernel, CcImpl::Ebpf],
        };
        for imp in order {
            match imp {
                CcImpl::Ebpf => {
                    let (name, warm) = match cc {
                        TcpCongestion::Bbr {
                            profile,
                            warm_start,
                            ..
                        } => (
                            match profile {
                                BbrProfile::Standard => "cb_bbr",
                                BbrProfile::Conservative => "cb_bbr_cons",
                                BbrProfile::Aggressive => "cb_bbr_aggr",
                                BbrProfile::Insane => "cb_bbr_insane",
                            },
                            *warm_start,
                        ),
                        TcpCongestion::Brutal { .. } => ("cb_brutal", false),
                    };
                    let (rate, gain) = brutal.unwrap_or_default();
                    let opt = CbccOpt {
                        scope,
                        generation: network_generation(),
                        brutal_rate: rate,
                        brutal_gain: gain,
                        flags: if warm { CBCC_F_WARM } else { 0 },
                    };
                    // Before TCP_CONGESTION, so the module's init sees it.
                    let hook = apply_options(
                        opt,
                        cc,
                        |value| setopt(socket, CBCC_OPT, value),
                        |value| setopt(socket, CBCC_OPT, value),
                    );
                    if let Err(error) = &hook {
                        if brutal.is_some() {
                            // Without the hook cb_brutal would run at its 1 Mbps default.
                            note("cb_brutal skipped, tools/tcp-cc hook not attached", error);
                            continue;
                        }
                        note(
                            "cb_bbr without hook, history scope and warm-start flag not passed",
                            error,
                        );
                    }
                    match sock.set_tcp_congestion(name.as_bytes()) {
                        Ok(()) => {
                            note(name, "active");
                            return Some(name);
                        }
                        Err(error) => note("eBPF module not loaded (tools/tcp-cc/load.sh)", error),
                    }
                }
                CcImpl::Kernel => {
                    let name = if brutal.is_some() { "brutal" } else { "bbr" };
                    if let Err(error) = sock.set_tcp_congestion(name.as_bytes()) {
                        note(
                            if brutal.is_some() {
                                "kernel brutal unavailable"
                            } else {
                                "kernel bbr unavailable"
                            },
                            error,
                        );
                        continue;
                    }
                    if let Some((rate, cwnd_gain)) = brutal
                        && let Err(error) =
                            setopt(socket, TCP_BRUTAL_PARAMS, &BrutalParams { rate, cwnd_gain })
                    {
                        note("kernel brutal rejected TCP_BRUTAL_PARAMS", error);
                        restore();
                        continue;
                    }
                    note(name, "active");
                    return Some(name);
                }
            }
        }
        restore();
        note(
            "no requested algorithm available, keeping system default",
            "",
        );
        None
    }

    #[test]
    fn sparse_options_retry_legacy_only_when_needed() {
        let base = CbccOpt {
            scope: 7,
            generation: 8,
            brutal_rate: 0,
            brutal_gain: 0,
            flags: CBCC_F_WARM,
        };
        let bbr = |mask| TcpCongestion::Bbr {
            profile: BbrProfile::Insane,
            overrides: BbrOverrides {
                mask,
                ..Default::default()
            },
            warm_start: true,
            prefer: CcImpl::Ebpf,
        };
        let legacy = |opt: &CbccOpt| {
            assert_eq!((opt.scope, opt.generation, opt.flags), (7, 8, CBCC_F_WARM));
            Ok(())
        };
        apply_options(base, &bbr(0), |_| panic!(), legacy).unwrap();
        let cc = bbr(1 << 15); // Explicitly uncap the TX warm window.
        apply_options(
            base,
            &cc,
            |opt| {
                assert_eq!(opt.profile, 3);
                assert_eq!(opt.overrides.mask, 1 << 15);
                assert_eq!(opt.overrides.values, [0; 24]);
                legacy(&opt.base)
            },
            |_| panic!(),
        )
        .unwrap();
        apply_options(
            base,
            &cc,
            |_| Err(std::io::ErrorKind::PermissionDenied.into()),
            legacy,
        )
        .unwrap();
    }
}

/// Optional network interface, source IP, and routing mark binding for an outbound (or interface for an inbound).
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct BindOptions {
    pub interface: Option<Arc<str>>,
    pub ipv4: Option<Ipv4Addr>,
    pub ipv6: Option<Ipv6Addr>,
    pub routing_mark: Option<u32>,
}

impl BindOptions {
    pub fn is_empty(&self) -> bool {
        self.interface.is_none()
            && self.ipv4.is_none()
            && self.ipv6.is_none()
            && self.routing_mark.is_none()
    }

    pub fn with_interface(mut self, interface: Option<&str>) -> Self {
        self.interface = interface.filter(|s| !s.is_empty()).map(Arc::from);
        self
    }

    pub fn with_ips(mut self, ipv4: Option<Ipv4Addr>, ipv6: Option<Ipv6Addr>) -> Self {
        self.ipv4 = ipv4;
        self.ipv6 = ipv6;
        self
    }

    pub fn with_routing_mark(mut self, mark: Option<u32>) -> Self {
        self.routing_mark = mark;
        self
    }

    /// True if IPv4 destinations are permitted under the configured `bind-address`.
    pub fn allows_ipv4(&self) -> bool {
        self.ipv4.is_some() || self.ipv6.is_none()
    }

    /// True if IPv6 destinations are permitted under the configured `bind-address`.
    pub fn allows_ipv6(&self) -> bool {
        self.ipv6.is_some() || self.ipv4.is_none()
    }

    /// Filter resolved target addresses to families compatible with `bind-address`.
    pub fn filter_addresses(&self, addresses: &[SocketAddr]) -> io::Result<Vec<SocketAddr>> {
        if self.ipv4.is_none() && self.ipv6.is_none() {
            return Ok(addresses.to_vec());
        }
        let filtered: Vec<SocketAddr> = addresses
            .iter()
            .copied()
            .filter(|addr| {
                if addr.is_ipv4() {
                    self.allows_ipv4()
                } else {
                    self.allows_ipv6()
                }
            })
            .collect();
        if filtered.is_empty() && !addresses.is_empty() {
            let need = if self.ipv4.is_some() { "IPv4" } else { "IPv6" };
            return Err(io::Error::new(
                io::ErrorKind::AddrNotAvailable,
                format!("no {need} target address matches configured {need} bind-address"),
            ));
        }
        Ok(filtered)
    }

    /// Local `(ip, 0)` bind socket address for an outbound UDP socket targeting the given family.
    pub fn local_udp_addr(&self, is_ipv4: bool) -> io::Result<SocketAddr> {
        if is_ipv4 {
            if !self.allows_ipv4() {
                return Err(io::Error::new(
                    io::ErrorKind::AddrNotAvailable,
                    "cannot open IPv4 UDP socket with IPv6-only bind-address",
                ));
            }
            Ok(SocketAddr::from((
                self.ipv4.unwrap_or(Ipv4Addr::UNSPECIFIED),
                0,
            )))
        } else {
            if !self.allows_ipv6() {
                return Err(io::Error::new(
                    io::ErrorKind::AddrNotAvailable,
                    "cannot open IPv6 UDP socket with IPv4-only bind-address",
                ));
            }
            Ok(SocketAddr::from((
                self.ipv6.unwrap_or(Ipv6Addr::UNSPECIFIED),
                0,
            )))
        }
    }
}

pub fn validate_interface_name(name: &str) -> io::Result<()> {
    if name.is_empty() || name.trim() != name || name.contains('\0') || name.contains('/') {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("invalid network interface name '{name}'"),
        ));
    }
    #[cfg(unix)]
    if name.len() >= libc::IFNAMSIZ {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "network interface name '{name}' exceeds {} bytes",
                libc::IFNAMSIZ - 1
            ),
        ));
    }
    #[cfg(not(unix))]
    if name.len() > 255 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("network interface name '{name}' is too long"),
        ));
    }
    Ok(())
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HappyEyeballs {
    pub try_delay: Duration,
    pub prioritize_ipv6: Option<bool>,
    pub interleave: usize,
    pub max_concurrent_try: usize,
}

impl Default for HappyEyeballs {
    fn default() -> Self {
        Self {
            try_delay: Duration::from_millis(250),
            prioritize_ipv6: None,
            interleave: 1,
            max_concurrent_try: 4,
        }
    }
}

/// RFC 8305 Section 4 address sorting / interleaving across IPv4 and IPv6 families.
/// When `prioritize_ipv6` is `None`, the family of the first address goes first.
pub fn interleave_addresses(
    addresses: &[SocketAddr],
    prioritize_ipv6: Option<bool>,
    interleave: usize,
) -> Vec<SocketAddr> {
    if addresses.is_empty() {
        return Vec::new();
    }
    let step = interleave.max(1);
    let mut v4 = Vec::new();
    let mut v6 = Vec::new();
    for &addr in addresses {
        if addr.is_ipv6() {
            if !v6.contains(&addr) {
                v6.push(addr);
            }
        } else if !v4.contains(&addr) {
            v4.push(addr);
        }
    }
    let v6_first = prioritize_ipv6.unwrap_or_else(|| addresses[0].is_ipv6());
    let (mut primary, mut secondary) = if v6_first {
        (v6.into_iter(), v4.into_iter())
    } else {
        (v4.into_iter(), v6.into_iter())
    };
    let mut ordered = Vec::with_capacity(addresses.len());
    loop {
        let before = ordered.len();
        ordered.extend(primary.by_ref().take(step));
        if let Some(alt) = secondary.next() {
            ordered.push(alt);
        }
        if ordered.len() == before {
            break;
        }
    }
    ordered
}

pub type LookupFuture = Pin<Box<dyn Future<Output = io::Result<Vec<SocketAddr>>> + Send>>;
pub type HostResolver = dyn Fn(String, u16) -> LookupFuture + Send + Sync;

/// Use the outbound's resolver when present. IP literals bypass DNS.
pub async fn resolve_host(
    host: &str,
    port: u16,
    resolver: Option<&HostResolver>,
) -> io::Result<Vec<SocketAddr>> {
    if let Ok(ip) = host.parse::<IpAddr>() {
        return Ok(vec![SocketAddr::new(ip, port)]);
    }
    if let Some(resolver) = resolver {
        let addresses = resolver(host.to_owned(), port).await?;
        if addresses.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                format!("no address resolved for {host}:{port}"),
            ));
        }
        return Ok(addresses);
    }
    Ok(lookup_host((host, port)).await?.collect())
}

static MARK: AtomicU32 = AtomicU32::new(0);
static OUTBOUND_IFINDEX_V4: AtomicU32 = AtomicU32::new(0);
static OUTBOUND_IFINDEX_V6: AtomicU32 = AtomicU32::new(0);

static TCP_NODELAY: AtomicBool = AtomicBool::new(true);
static TCP_LISTEN_BACKLOG: AtomicU32 = AtomicU32::new(1024);
static TCP_KEEPALIVE_SECS: AtomicU32 = AtomicU32::new(0);
static TCP_RECV_BUFFER_BYTES: AtomicUsize = AtomicUsize::new(0);
static TCP_SEND_BUFFER_BYTES: AtomicUsize = AtomicUsize::new(0);
static UDP_RECV_BUFFER_BYTES: AtomicUsize = AtomicUsize::new(0);
static UDP_SEND_BUFFER_BYTES: AtomicUsize = AtomicUsize::new(0);

/// Process-wide kernel socket tuning parameters derived from top-level `perf`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SocketTuning {
    pub tcp_nodelay: bool,
    pub tcp_listen_backlog: u32,
    pub tcp_keepalive_secs: u32,
    pub tcp_recv_buffer_bytes: usize,
    pub tcp_send_buffer_bytes: usize,
    pub udp_recv_buffer_bytes: usize,
    pub udp_send_buffer_bytes: usize,
}

impl Default for SocketTuning {
    fn default() -> Self {
        Self {
            tcp_nodelay: true,
            tcp_listen_backlog: 1024,
            tcp_keepalive_secs: 0,
            tcp_recv_buffer_bytes: 0,
            tcp_send_buffer_bytes: 0,
            udp_recv_buffer_bytes: 0,
            udp_send_buffer_bytes: 0,
        }
    }
}

/// Atomically install process-wide kernel socket tuning parameters.
pub fn configure_socket_tuning(tuning: SocketTuning) {
    TCP_NODELAY.store(tuning.tcp_nodelay, Ordering::Relaxed);
    TCP_LISTEN_BACKLOG.store(tuning.tcp_listen_backlog.clamp(16, 65535), Ordering::Relaxed);
    TCP_KEEPALIVE_SECS.store(tuning.tcp_keepalive_secs.min(7200), Ordering::Relaxed);
    TCP_RECV_BUFFER_BYTES.store(tuning.tcp_recv_buffer_bytes, Ordering::Relaxed);
    TCP_SEND_BUFFER_BYTES.store(tuning.tcp_send_buffer_bytes, Ordering::Relaxed);
    UDP_RECV_BUFFER_BYTES.store(tuning.udp_recv_buffer_bytes, Ordering::Relaxed);
    UDP_SEND_BUFFER_BYTES.store(tuning.udp_send_buffer_bytes, Ordering::Relaxed);
}

/// Snapshot currently configured kernel socket tuning parameters.
pub fn socket_tuning() -> SocketTuning {
    SocketTuning {
        tcp_nodelay: TCP_NODELAY.load(Ordering::Relaxed),
        tcp_listen_backlog: TCP_LISTEN_BACKLOG.load(Ordering::Relaxed),
        tcp_keepalive_secs: TCP_KEEPALIVE_SECS.load(Ordering::Relaxed),
        tcp_recv_buffer_bytes: TCP_RECV_BUFFER_BYTES.load(Ordering::Relaxed),
        tcp_send_buffer_bytes: TCP_SEND_BUFFER_BYTES.load(Ordering::Relaxed),
        udp_recv_buffer_bytes: UDP_RECV_BUFFER_BYTES.load(Ordering::Relaxed),
        udp_send_buffer_bytes: UDP_SEND_BUFFER_BYTES.load(Ordering::Relaxed),
    }
}

fn apply_tcp_socket_buffers(socket: &TcpSocket) {
    let rcv = TCP_RECV_BUFFER_BYTES.load(Ordering::Relaxed);
    if rcv > 0 {
        let _ = socket.set_recv_buffer_size(rcv.min(u32::MAX as usize) as u32);
    }
    let snd = TCP_SEND_BUFFER_BYTES.load(Ordering::Relaxed);
    if snd > 0 {
        let _ = socket.set_send_buffer_size(snd.min(u32::MAX as usize) as u32);
    }
}

fn apply_tcp_stream_options(stream: &TcpStream) {
    let _ = stream.set_nodelay(TCP_NODELAY.load(Ordering::Relaxed));
    let keepalive_secs = TCP_KEEPALIVE_SECS.load(Ordering::Relaxed);
    if keepalive_secs > 0 {
        let ka = socket2::TcpKeepalive::new()
            .with_time(Duration::from_secs(u64::from(keepalive_secs)));
        #[cfg(any(
            target_os = "linux",
            target_os = "android",
            target_os = "macos",
            windows
        ))]
        let ka = ka.with_interval(Duration::from_secs(u64::from(
            (keepalive_secs / 3).clamp(5, 60),
        )));
        let _ = socket2::SockRef::from(stream).set_tcp_keepalive(&ka);
    }
}

/// Reserved bits left untouched by Android `netd` and OEM/MIUI iptables `mangle OUTPUT` rules:
/// - `0x001f_ffff` (bits 0..20): AOSP `netd` (`netId`, flags, permission, uidBillingDone)
/// - `0x0ce0_0000` (bits 21..23, 26..27): OEM policy routing (`0x4000000/0xce00000`, `0x8000000/0xce00000`)
/// - `0x6000_0000` (bits 29..30): MIUI/HyperOS `tc_wmm` (`MARK --set-xmark 0x0/0x60000000`)
/// - `0x8000_0000` (bit 31): AOSP `wakeupctrl` / signed-i32 sign bit
pub const ANDROID_FWMARK_MASK: u32 = 0x1300_0000;

/// Map a configured routing mark into Android's unused bits (`0x1300_0000`: bits 24, 25, 28),
/// avoiding AOSP `netd`, OEM policy routing, MIUI/HyperOS `tc_wmm`, and `wakeupctrl` bits so
/// `mangle OUTPUT` never clears the mark and re-routes outbound sockets back into the TUN.
pub fn android_fwmark(mark: u32) -> (u32, u32) {
    let val = if (mark & ANDROID_FWMARK_MASK) != 0 {
        mark & ANDROID_FWMARK_MASK
    } else {
        let slot = ((mark ^ (mark >> 3) ^ (mark >> 6)) % 7) + 1;
        ((slot & 0x3) << 24) | (((slot >> 2) & 0x1) << 28)
    };
    (val, ANDROID_FWMARK_MASK)
}

/// Bind outbound sockets on macOS (`IP_BOUND_IF` / `IPV6_BOUND_IF`) and Windows
/// (`IP_UNICAST_IF` / `IPV6_UNICAST_IF`) to the active physical interface index.
/// Passing `None` clears the binding for that address family.
pub fn set_outbound_interface(ifindex_v4: Option<u32>, ifindex_v6: Option<u32>) {
    OUTBOUND_IFINDEX_V4.store(ifindex_v4.unwrap_or(0), Ordering::Release);
    OUTBOUND_IFINDEX_V6.store(ifindex_v6.unwrap_or(0), Ordering::Release);
}

pub fn set_routing_mark(mark: u32) -> io::Result<()> {
    MARK.store(mark, Ordering::Release);
    Ok(())
}

pub fn routing_mark() -> u32 {
    MARK.load(Ordering::Acquire)
}

#[cfg(unix)]
mod vpn {
    use std::{
        io,
        os::fd::RawFd,
        sync::{Arc, RwLock},
    };
    type Protect = dyn Fn(RawFd) -> io::Result<()> + Send + Sync;
    static PROTECT: RwLock<Option<Arc<Protect>>> = RwLock::new(None);

    pub struct Protection {
        _private: (),
    }
    impl Drop for Protection {
        fn drop(&mut self) {
            let old = PROTECT.write().unwrap().take();
            drop(old);
        }
    }
    pub fn install_protection(callback: Arc<Protect>) -> io::Result<Protection> {
        let mut current = PROTECT.write().unwrap();
        if current.is_some() {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                "VPN already running",
            ));
        }
        *current = Some(callback);
        Ok(Protection { _private: () })
    }
    pub(super) fn protect(fd: RawFd) -> io::Result<()> {
        let callback = PROTECT.read().unwrap().clone();
        if let Some(callback) = callback {
            callback(fd)?;
        }
        Ok(())
    }
}
#[cfg(unix)]
pub use vpn::install_protection;

#[cfg(unix)]
pub fn mark(socket: &impl std::os::fd::AsFd) -> io::Result<()> {
    mark_with_bind(socket, &BindOptions::default())
}

#[cfg(unix)]
pub fn mark_with_bind(socket: &impl std::os::fd::AsFd, bind: &BindOptions) -> io::Result<()> {
    use std::os::fd::AsRawFd;
    vpn::protect(socket.as_fd().as_raw_fd())?;
    let effective = bind.routing_mark.unwrap_or_else(routing_mark);
    #[cfg(target_os = "linux")]
    if effective != 0 {
        socket2::SockRef::from(socket).set_mark(effective)?;
    }
    #[cfg(target_os = "android")]
    if effective != 0 {
        let (val, _) = android_fwmark(effective);
        socket2::SockRef::from(socket).set_mark(val)?;
    }
    #[cfg(target_os = "macos")]
    {
        let sock = socket2::SockRef::from(socket);
        if let Ok(is_ipv4) = socket_is_ipv4(&sock) {
            if is_ipv4 {
                let idx = OUTBOUND_IFINDEX_V4.load(Ordering::Acquire);
                if idx != 0 {
                    let rc = unsafe {
                        libc::setsockopt(
                            socket.as_fd().as_raw_fd(),
                            libc::IPPROTO_IP,
                            libc::IP_BOUND_IF,
                            std::ptr::from_ref(&idx).cast(),
                            size_of::<u32>() as libc::socklen_t,
                        )
                    };
                    if rc < 0 {
                        return Err(io::Error::last_os_error());
                    }
                }
            } else if sock.local_addr().is_ok_and(|addr| addr.is_ipv6()) {
                let idx = OUTBOUND_IFINDEX_V6.load(Ordering::Acquire);
                if idx != 0 {
                    let rc = unsafe {
                        libc::setsockopt(
                            socket.as_fd().as_raw_fd(),
                            libc::IPPROTO_IPV6,
                            libc::IPV6_BOUND_IF,
                            std::ptr::from_ref(&idx).cast(),
                            size_of::<u32>() as libc::socklen_t,
                        )
                    };
                    if rc < 0 {
                        return Err(io::Error::last_os_error());
                    }
                }
            }
        }
    }
    Ok(())
}

#[cfg(windows)]
pub fn mark(socket: &impl std::os::windows::io::AsRawSocket) -> io::Result<()> {
    const IPPROTO_IP: i32 = 0;
    const IP_UNICAST_IF: i32 = 31;
    const IPPROTO_IPV6: i32 = 41;
    const IPV6_UNICAST_IF: i32 = 31;
    const WSAEINVAL: i32 = 10022;
    const WSAENOPROTOOPT: i32 = 10042;
    const WSAEAFNOSUPPORT: i32 = 10047;

    #[link(name = "ws2_32")]
    unsafe extern "system" {
        fn setsockopt(
            s: usize,
            level: i32,
            optname: i32,
            optval: *const u8,
            optlen: i32,
        ) -> i32;
        fn WSAGetLastError() -> i32;
    }

    let raw = socket.as_raw_socket() as usize;
    let idx_v4 = OUTBOUND_IFINDEX_V4.load(Ordering::Acquire);
    if idx_v4 != 0 {
        let val = idx_v4.to_be();
        // SAFETY: raw is a live Winsock handle and val is a 4-byte integer.
        let rc = unsafe {
            setsockopt(
                raw,
                IPPROTO_IP,
                IP_UNICAST_IF,
                std::ptr::from_ref(&val).cast(),
                size_of::<u32>() as i32,
            )
        };
        if rc != 0 {
            let err = unsafe { WSAGetLastError() };
            if !matches!(err, WSAEINVAL | WSAENOPROTOOPT | WSAEAFNOSUPPORT) {
                return Err(io::Error::from_raw_os_error(err));
            }
        }
    }
    let idx_v6 = OUTBOUND_IFINDEX_V6.load(Ordering::Acquire);
    if idx_v6 != 0 {
        let val = idx_v6;
        // SAFETY: raw is a live Winsock handle and val is a 4-byte integer.
        let rc = unsafe {
            setsockopt(
                raw,
                IPPROTO_IPV6,
                IPV6_UNICAST_IF,
                std::ptr::from_ref(&val).cast(),
                size_of::<u32>() as i32,
            )
        };
        if rc != 0 {
            let err = unsafe { WSAGetLastError() };
            if !matches!(err, WSAEINVAL | WSAENOPROTOOPT | WSAEAFNOSUPPORT) {
                return Err(io::Error::from_raw_os_error(err));
            }
        }
    }
    Ok(())
}

#[cfg(windows)]
pub fn mark_with_bind(
    socket: &impl std::os::windows::io::AsRawSocket,
    _bind: &BindOptions,
) -> io::Result<()> {
    mark(socket)
}

#[cfg(not(any(unix, windows)))]
pub fn mark<T>(_: &T) -> io::Result<()> {
    Ok(())
}

#[cfg(not(any(unix, windows)))]
pub fn mark_with_bind<T>(_: &T, _bind: &BindOptions) -> io::Result<()> {
    Ok(())
}

#[cfg(unix)]
pub fn bind_interface(socket: &impl std::os::fd::AsFd, interface: &str) -> io::Result<()> {
    use std::os::fd::AsRawFd;
    validate_interface_name(interface)?;
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        let mut buf = [0u8; libc::IFNAMSIZ];
        buf[..interface.len()].copy_from_slice(interface.as_bytes());
        // SAFETY: socket is a live FD and buf is a NUL-terminated IFNAMSIZ buffer.
        let rc = unsafe {
            libc::setsockopt(
                socket.as_fd().as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_BINDTODEVICE,
                buf.as_ptr().cast(),
                (interface.len() + 1) as libc::socklen_t,
            )
        };
        if rc < 0 {
            let err = io::Error::last_os_error();
            return Err(io::Error::new(
                err.kind(),
                format!("bind socket to interface '{interface}': {err}"),
            ));
        }
    }
    #[cfg(target_os = "macos")]
    {
        let c_name = std::ffi::CString::new(interface).map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("invalid interface name '{interface}'"),
            )
        })?;
        // SAFETY: c_name is a valid NUL-terminated C string.
        let idx = unsafe { libc::if_nametoindex(c_name.as_ptr()) };
        if idx == 0 {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                format!("unknown network interface '{interface}'"),
            ));
        }
        let sock = socket2::SockRef::from(socket);
        let (level, opt) = if socket_is_ipv4(&sock)? {
            (libc::IPPROTO_IP, libc::IP_BOUND_IF)
        } else {
            (libc::IPPROTO_IPV6, libc::IPV6_BOUND_IF)
        };
        let rc = unsafe {
            libc::setsockopt(
                socket.as_fd().as_raw_fd(),
                level,
                opt,
                std::ptr::from_ref(&idx).cast(),
                size_of::<u32>() as libc::socklen_t,
            )
        };
        if rc < 0 {
            let err = io::Error::last_os_error();
            return Err(io::Error::new(
                err.kind(),
                format!("bind socket to interface '{interface}': {err}"),
            ));
        }
    }
    #[cfg(not(any(target_os = "linux", target_os = "android", target_os = "macos")))]
    {
        let _ = socket;
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            format!("interface-name '{interface}' is unsupported on this platform"),
        ));
    }
    Ok(())
}

#[cfg(windows)]
pub fn bind_interface(
    socket: &impl std::os::windows::io::AsRawSocket,
    interface: &str,
) -> io::Result<()> {
    const IPPROTO_IP: i32 = 0;
    const IP_UNICAST_IF: i32 = 31;
    const IPPROTO_IPV6: i32 = 41;
    const IPV6_UNICAST_IF: i32 = 31;
    const WSAEINVAL: i32 = 10022;
    const WSAENOPROTOOPT: i32 = 10042;
    const WSAEAFNOSUPPORT: i32 = 10047;

    #[link(name = "iphlpapi")]
    unsafe extern "system" {
        fn if_nametoindex(name: *const u8) -> u32;
    }
    #[link(name = "ws2_32")]
    unsafe extern "system" {
        fn setsockopt(s: usize, level: i32, optname: i32, optval: *const u8, optlen: i32) -> i32;
        fn WSAGetLastError() -> i32;
    }

    validate_interface_name(interface)?;
    let c_name = std::ffi::CString::new(interface).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("invalid interface name '{interface}'"),
        )
    })?;
    // SAFETY: c_name is a valid NUL-terminated C string.
    let idx = unsafe { if_nametoindex(c_name.as_ptr().cast()) };
    if idx == 0 {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            format!("unknown network interface '{interface}'"),
        ));
    }
    let raw = socket.as_raw_socket() as usize;
    let v4_val = idx.to_be();
    let mut applied = false;
    let rc4 = unsafe {
        setsockopt(
            raw,
            IPPROTO_IP,
            IP_UNICAST_IF,
            std::ptr::from_ref(&v4_val).cast(),
            size_of::<u32>() as i32,
        )
    };
    if rc4 == 0 {
        applied = true;
    } else {
        let err = unsafe { WSAGetLastError() };
        if !matches!(err, WSAEINVAL | WSAENOPROTOOPT | WSAEAFNOSUPPORT) {
            return Err(io::Error::from_raw_os_error(err));
        }
    }
    let rc6 = unsafe {
        setsockopt(
            raw,
            IPPROTO_IPV6,
            IPV6_UNICAST_IF,
            std::ptr::from_ref(&idx).cast(),
            size_of::<u32>() as i32,
        )
    };
    if rc6 == 0 {
        applied = true;
    } else {
        let err = unsafe { WSAGetLastError() };
        if !applied || !matches!(err, WSAEINVAL | WSAENOPROTOOPT | WSAEAFNOSUPPORT) {
            return Err(io::Error::from_raw_os_error(err));
        }
    }
    Ok(())
}

#[cfg(not(any(unix, windows)))]
pub fn bind_interface<T>(_: &T, interface: &str) -> io::Result<()> {
    validate_interface_name(interface)?;
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "interface binding is unsupported on this platform",
    ))
}

#[cfg(any(target_os = "linux", target_os = "android"))]
fn set_bind_address_no_port(socket: &TcpSocket) {
    use std::os::fd::AsRawFd;
    const IP_BIND_ADDRESS_NO_PORT: libc::c_int = 24;
    let val: libc::c_int = 1;
    // SAFETY: socket is a live FD and val is a valid c_int; best-effort optimization.
    unsafe {
        let _ = libc::setsockopt(
            socket.as_raw_fd(),
            libc::SOL_IP,
            IP_BIND_ADDRESS_NO_PORT,
            std::ptr::from_ref(&val).cast(),
            size_of::<libc::c_int>() as libc::socklen_t,
        );
    }
}

#[cfg(not(any(target_os = "linux", target_os = "android")))]
fn set_bind_address_no_port(_: &TcpSocket) {}

// Keep the retry deadline outside the future. A busy UDP branch may repeatedly
// cancel a concurrent TCP accept in select!, even while the process is out of FDs.
#[cfg(unix)]
mod pressure {
    use std::{
        io,
        sync::{
            OnceLock,
            atomic::{AtomicU64, Ordering},
        },
        time::{Duration, Instant},
    };

    static RETRY_MS: AtomicU64 = AtomicU64::new(0);
    const BACKOFF_MS: u64 = 250;

    fn now_ms() -> u64 {
        static START: OnceLock<Instant> = OnceLock::new();
        START.get_or_init(Instant::now).elapsed().as_millis() as u64
    }

    pub fn remaining() -> Option<Duration> {
        let deadline = RETRY_MS.load(Ordering::Relaxed);
        if deadline == 0 {
            return None;
        }
        let delay = deadline.saturating_sub(now_ms());
        if delay == 0 {
            let _ = RETRY_MS.compare_exchange(deadline, 0, Ordering::Relaxed, Ordering::Relaxed);
            return None;
        }
        Some(Duration::from_millis(delay))
    }

    pub fn record(error: &io::Error) -> bool {
        if !matches!(
            error.raw_os_error(),
            Some(libc::EMFILE | libc::ENFILE | libc::ENOBUFS | libc::ENOMEM)
        ) {
            return false;
        }
        if RETRY_MS.fetch_max(now_ms() + BACKOFF_MS, Ordering::Relaxed) == 0 {
            tracing::warn!(%error, "socket resources exhausted, pausing accepts and dials");
        }
        true
    }
}

pub async fn accept(
    listener: &tokio::net::TcpListener,
) -> io::Result<(TcpStream, std::net::SocketAddr)> {
    loop {
        #[cfg(unix)]
        if let Some(delay) = pressure::remaining() {
            tokio::time::sleep(delay).await;
            continue;
        }
        match listener.accept().await {
            #[cfg(unix)]
            Err(ref e) if pressure::record(e) => continue,
            Ok((stream, addr)) => {
                apply_tcp_stream_options(&stream);
                return Ok((stream, addr));
            }
            Err(e) if accept_error_is_fatal(&e) => return Err(e),
            // accept(2) also reports errors of the connection being accepted
            // (ECONNABORTED, EPROTO, ENETDOWN, EHOSTUNREACH, ETIMEDOUT, ...);
            // the listener itself is still usable.
            Err(e) => {
                tracing::debug!(error = %e, "accept failed, retrying");
                tokio::time::sleep(std::time::Duration::from_millis(5)).await;
            }
        }
    }
}

/// Errors that mean the listening socket itself is unusable.
fn accept_error_is_fatal(error: &io::Error) -> bool {
    #[cfg(unix)]
    if let Some(code) = error.raw_os_error() {
        return matches!(
            code,
            libc::EBADF | libc::EINVAL | libc::ENOTSOCK | libc::EOPNOTSUPP | libc::EFAULT
        );
    }
    matches!(
        error.kind(),
        io::ErrorKind::InvalidInput | io::ErrorKind::InvalidData | io::ErrorKind::Unsupported
    )
}

pub fn check_capacity() -> io::Result<()> {
    #[cfg(unix)]
    if pressure::remaining().is_some() {
        return Err(io::Error::new(
            io::ErrorKind::WouldBlock,
            "socket resources exhausted",
        ));
    }
    Ok(())
}

pub async fn connect(target: impl ToSocketAddrs) -> io::Result<TcpStream> {
    connect_with_tfo(target, false).await
}

pub async fn connect_with_tfo(target: impl ToSocketAddrs, tfo: bool) -> io::Result<TcpStream> {
    connect_with_tfo_and_bind(target, tfo, &BindOptions::default()).await
}

pub async fn connect_with_tfo_and_bind(
    target: impl ToSocketAddrs,
    tfo: bool,
    bind: &BindOptions,
) -> io::Result<TcpStream> {
    check_capacity()?;
    record_result(dial(target, tfo, bind).await)
}

/// Fast open defers the SYN until the first write when a cookie is cached.
/// Use it only on client-first protocols.
#[cfg(any(target_os = "linux", target_os = "android"))]
fn fast_open(socket: &TcpSocket, listener: bool, backlog: u32) -> io::Result<()> {
    use std::os::fd::AsRawFd;
    let (option, value): (_, libc::c_int) = if listener {
        (libc::TCP_FASTOPEN, backlog.clamp(16, 65535) as libc::c_int)
    } else {
        (libc::TCP_FASTOPEN_CONNECT, 1)
    };
    // SAFETY: the socket and integer option remain live for the syscall.
    let rc = unsafe {
        libc::setsockopt(
            socket.as_raw_fd(),
            libc::IPPROTO_TCP,
            option,
            std::ptr::from_ref(&value).cast(),
            size_of::<libc::c_int>() as libc::socklen_t,
        )
    };
    if rc < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

#[cfg(not(any(target_os = "linux", target_os = "android")))]
fn fast_open(_: &TcpSocket, _: bool, _: u32) -> io::Result<()> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "TCP Fast Open requires Linux or Android",
    ))
}

pub fn listen_tfo(addr: std::net::SocketAddr) -> io::Result<tokio::net::TcpListener> {
    listen_tcp_with_interface(addr, true, None)
}

pub fn listen_tcp_with_interface(
    addr: std::net::SocketAddr,
    tfo: bool,
    interface: Option<&str>,
) -> io::Result<tokio::net::TcpListener> {
    let socket = if addr.is_ipv4() {
        TcpSocket::new_v4()?
    } else {
        TcpSocket::new_v6()?
    };
    socket.set_reuseaddr(true)?;
    apply_tcp_socket_buffers(&socket);
    if let Some(iface) = interface {
        bind_interface(&socket, iface)?;
    }
    socket.bind(addr)?;
    let backlog = TCP_LISTEN_BACKLOG.load(Ordering::Relaxed).clamp(16, 65535);
    if tfo {
        fast_open(&socket, true, backlog)?;
    }
    socket.listen(backlog)
}

fn record_result<T>(result: io::Result<T>) -> io::Result<T> {
    #[cfg(unix)]
    if let Err(ref e) = result {
        pressure::record(e);
    }
    result
}

pub async fn connect_addresses(
    addresses: &[SocketAddr],
    tfo: bool,
    happy_eyeballs: Option<&HappyEyeballs>,
) -> io::Result<TcpStream> {
    connect_addresses_with_bind(addresses, tfo, happy_eyeballs, &BindOptions::default()).await
}

pub async fn connect_addresses_with_bind(
    addresses: &[SocketAddr],
    tfo: bool,
    happy_eyeballs: Option<&HappyEyeballs>,
    bind: &BindOptions,
) -> io::Result<TcpStream> {
    check_capacity()?;
    let filtered = bind.filter_addresses(addresses)?;
    let result = match happy_eyeballs {
        Some(he) if filtered.len() > 1 => dial_happy_eyeballs(&filtered, tfo, he, bind).await,
        _ => dial_sequential(&filtered, tfo, bind).await,
    };
    record_result(result)
}

async fn dial_one(address: SocketAddr, tfo: bool, bind: &BindOptions) -> io::Result<TcpStream> {
    let socket = if address.is_ipv4() {
        TcpSocket::new_v4()?
    } else {
        TcpSocket::new_v6()?
    };
    apply_tcp_socket_buffers(&socket);
    mark_with_bind(&socket, bind)?;
    if let Some(iface) = bind.interface.as_deref() {
        bind_interface(&socket, iface)?;
    }
    let local_ip = if address.is_ipv4() {
        bind.ipv4.map(IpAddr::V4)
    } else {
        bind.ipv6.map(IpAddr::V6)
    };
    if let Some(ip) = local_ip {
        if ip.is_ipv4() {
            set_bind_address_no_port(&socket);
        }
        socket.bind(SocketAddr::new(ip, 0))?;
    }
    if tfo && let Err(err) = fast_open(&socket, false, 0) {
        #[cfg(unix)]
        let unsupported = matches!(
            err.raw_os_error(),
            Some(libc::ENOPROTOOPT | libc::EOPNOTSUPP | libc::EPERM)
        ) || err.kind() == io::ErrorKind::Unsupported;
        #[cfg(not(unix))]
        let unsupported = err.kind() == io::ErrorKind::Unsupported;
        if unsupported {
            tracing::debug!(%err, %address, "TCP_FASTOPEN_CONNECT unavailable, falling back to normal connect");
        } else {
            return Err(err);
        }
    }
    let stream = socket.connect(address).await?;
    apply_tcp_stream_options(&stream);
    Ok(stream)
}

async fn dial_sequential(
    addresses: &[SocketAddr],
    tfo: bool,
    bind: &BindOptions,
) -> io::Result<TcpStream> {
    // Linux TCP_FASTOPEN_CONNECT defers the SYN until the first write and makes
    // connect() return immediate success, breaking multi-address fallback.
    let use_tfo = tfo && addresses.len() == 1;
    let mut last = io::Error::new(io::ErrorKind::InvalidInput, "no destination addresses");
    for &address in addresses {
        match dial_one(address, use_tfo, bind).await {
            Ok(stream) => return Ok(stream),
            Err(error) => last = error,
        }
    }
    Err(last)
}

async fn dial_happy_eyeballs(
    addresses: &[SocketAddr],
    tfo: bool,
    he: &HappyEyeballs,
    bind: &BindOptions,
) -> io::Result<TcpStream> {
    let ordered = interleave_addresses(addresses, he.prioritize_ipv6, he.interleave);
    if ordered.len() <= 1 {
        return dial_sequential(&ordered, tfo, bind).await;
    }
    // Disable TCP_FASTOPEN_CONNECT while racing multiple addresses so connect()
    // genuinely verifies reachability before winning Happy Eyeballs.
    let max_concurrent = he.max_concurrent_try.max(1);
    let try_delay = if he.try_delay.is_zero() {
        Duration::from_millis(1)
    } else {
        he.try_delay
    };

    let mut queue = ordered.into_iter();
    let mut in_flight: JoinSet<io::Result<TcpStream>> = JoinSet::new();
    let mut last = io::Error::new(io::ErrorKind::InvalidInput, "no destination addresses");

    if let Some(first) = queue.next() {
        let bind = bind.clone();
        in_flight.spawn(async move { dial_one(first, false, &bind).await });
    }
    let mut next_timer = (!in_flight.is_empty() && queue.len() > 0 && in_flight.len() < max_concurrent)
        .then(|| Box::pin(tokio::time::sleep(try_delay)));

    while !in_flight.is_empty() {
        tokio::select! {
            res = in_flight.join_next() => {
                match res {
                    Some(Ok(Ok(stream))) => return Ok(stream),
                    Some(Ok(Err(err))) => {
                        last = err;
                        if in_flight.len() < max_concurrent && let Some(next) = queue.next() {
                            let bind = bind.clone();
                            in_flight.spawn(async move { dial_one(next, false, &bind).await });
                            next_timer = (queue.len() > 0 && in_flight.len() < max_concurrent)
                                .then(|| Box::pin(tokio::time::sleep(try_delay)));
                        }
                    }
                    Some(Err(join_err)) => {
                        last = io::Error::other(join_err);
                    }
                    None => break,
                }
            }
            _ = async { next_timer.as_mut().unwrap().as_mut().await }, if next_timer.is_some() => {
                if in_flight.len() < max_concurrent && let Some(next) = queue.next() {
                    let bind = bind.clone();
                    in_flight.spawn(async move { dial_one(next, false, &bind).await });
                }
                next_timer = (queue.len() > 0 && in_flight.len() < max_concurrent)
                    .then(|| Box::pin(tokio::time::sleep(try_delay)));
            }
        }
    }
    Err(last)
}

async fn dial(target: impl ToSocketAddrs, tfo: bool, bind: &BindOptions) -> io::Result<TcpStream> {
    let addresses: Vec<SocketAddr> = lookup_host(target).await?.collect();
    let filtered = bind.filter_addresses(&addresses)?;
    dial_sequential(&filtered, tfo, bind).await
}

/// socket2 has no `SockRef::domain` on macOS. getsockname reports the family even for an
/// unbound socket.
#[cfg(target_os = "macos")]
fn socket_is_ipv4(sock: &socket2::SockRef<'_>) -> io::Result<bool> {
    Ok(sock.local_addr()?.is_ipv4())
}

/// Best-effort SO_RCVBUF / SO_SNDBUF tuning for high-throughput UDP endpoints (e.g. QUIC/HY2).
#[cfg(not(unix))]
pub fn tune_udp_socket<S>(_socket: &S, _preferred: usize) {}

#[cfg(unix)]
fn tune_udp_buffer_pair(socket: &impl std::os::fd::AsFd, recv_bytes: usize, send_bytes: usize) {
    let sock = socket2::SockRef::from(socket);
    if recv_bytes > 0 {
        for &size in &[
            recv_bytes,
            4 * 1024 * 1024,
            2 * 1024 * 1024,
            1024 * 1024,
            512 * 1024,
            256 * 1024,
        ] {
            if size > recv_bytes {
                continue;
            }
            if sock.set_recv_buffer_size(size).is_ok() {
                break;
            }
        }
    }
    if send_bytes > 0 {
        for &size in &[
            send_bytes,
            4 * 1024 * 1024,
            2 * 1024 * 1024,
            1024 * 1024,
            512 * 1024,
            256 * 1024,
        ] {
            if size > send_bytes {
                continue;
            }
            if sock.set_send_buffer_size(size).is_ok() {
                break;
            }
        }
    }
}

#[cfg(unix)]
fn apply_default_udp_buffers(socket: &impl std::os::fd::AsFd) {
    let rcv = UDP_RECV_BUFFER_BYTES.load(Ordering::Relaxed);
    let snd = UDP_SEND_BUFFER_BYTES.load(Ordering::Relaxed);
    if rcv > 0 || snd > 0 {
        tune_udp_buffer_pair(socket, rcv, snd);
    }
}

#[cfg(not(unix))]
fn apply_default_udp_buffers<S>(_socket: &S) {}

/// Best-effort SO_RCVBUF / SO_SNDBUF tuning for high-throughput UDP endpoints (e.g. QUIC/HY2).
#[cfg(unix)]
pub fn tune_udp_socket(socket: &impl std::os::fd::AsFd, preferred: usize) {
    let rcv = preferred.max(UDP_RECV_BUFFER_BYTES.load(Ordering::Relaxed));
    let snd = preferred.max(UDP_SEND_BUFFER_BYTES.load(Ordering::Relaxed));
    tune_udp_buffer_pair(socket, rcv, snd);
}

/// Create and protect an egress socket before connect or the first send.
pub fn udp_socket(bind: impl std::net::ToSocketAddrs) -> io::Result<std::net::UdpSocket> {
    check_capacity()?;
    let socket = record_result(std::net::UdpSocket::bind(bind))?;
    mark(&socket)?;
    apply_default_udp_buffers(&socket);
    socket.set_nonblocking(true)?;
    Ok(socket)
}

/// Create and protect an egress UDP socket applying interface and source IP `BindOptions`.
pub fn udp_socket_with_bind(is_ipv4: bool, bind: &BindOptions) -> io::Result<std::net::UdpSocket> {
    check_capacity()?;
    let local_addr = bind.local_udp_addr(is_ipv4)?;
    #[cfg(unix)]
    {
        let domain = if is_ipv4 {
            socket2::Domain::IPV4
        } else {
            socket2::Domain::IPV6
        };
        let socket = record_result(socket2::Socket::new(
            domain,
            socket2::Type::DGRAM,
            Some(socket2::Protocol::UDP),
        ))?;
        mark_with_bind(&socket, bind)?;
        apply_default_udp_buffers(&socket);
        if let Some(iface) = bind.interface.as_deref() {
            record_result(bind_interface(&socket, iface))?;
        }
        record_result(socket.bind(&local_addr.into()))?;
        socket.set_nonblocking(true)?;
        Ok(socket.into())
    }
    #[cfg(not(unix))]
    {
        let socket = record_result(std::net::UdpSocket::bind(local_addr))?;
        mark_with_bind(&socket, bind)?;
        apply_default_udp_buffers(&socket);
        if let Some(iface) = bind.interface.as_deref() {
            record_result(bind_interface(&socket, iface))?;
        }
        socket.set_nonblocking(true)?;
        Ok(socket)
    }
}

/// Create an inbound UDP listener socket, optionally bound to a specific network interface.
pub fn std_udp_listener_with_interface(
    address: SocketAddr,
    reuse_addr: bool,
    interface: Option<&str>,
) -> io::Result<std::net::UdpSocket> {
    check_capacity()?;
    #[cfg(unix)]
    {
        let domain = socket2::Domain::for_address(address);
        let socket = record_result(socket2::Socket::new(
            domain,
            socket2::Type::DGRAM,
            Some(socket2::Protocol::UDP),
        ))?;
        if reuse_addr || interface.is_some() {
            socket.set_reuse_address(true)?;
        }
        apply_default_udp_buffers(&socket);
        if let Some(iface) = interface {
            record_result(bind_interface(&socket, iface))?;
        }
        record_result(socket.bind(&address.into()))?;
        socket.set_nonblocking(true)?;
        Ok(socket.into())
    }
    #[cfg(not(unix))]
    {
        let _ = reuse_addr;
        let socket = record_result(std::net::UdpSocket::bind(address))?;
        apply_default_udp_buffers(&socket);
        if let Some(iface) = interface {
            record_result(bind_interface(&socket, iface))?;
        }
        socket.set_nonblocking(true)?;
        Ok(socket)
    }
}

pub async fn bind_udp(address: impl ToSocketAddrs) -> io::Result<tokio::net::UdpSocket> {
    check_capacity()?;
    let sock = record_result(tokio::net::UdpSocket::bind(address).await)?;
    apply_default_udp_buffers(&sock);
    Ok(sock)
}

pub fn bind_udp_with_interface(
    address: SocketAddr,
    interface: Option<&str>,
) -> io::Result<tokio::net::UdpSocket> {
    let std_sock = std_udp_listener_with_interface(address, false, interface)?;
    tokio::net::UdpSocket::from_std(std_sock)
}

mod monitor {
    use std::{
        collections::HashSet,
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
        tx: watch::Sender<u64>,
    }

    static MONITOR: OnceLock<NetMonitor> = OnceLock::new();

    impl NetMonitor {
        pub(super) fn get() -> &'static Self {
            MONITOR.get_or_init(|| {
                let initial_ips = collect_initial_local_ips();
                let (tx, _rx) = watch::channel(0u64);
                let monitor = Self {
                    local_ips: RwLock::new(initial_ips),
                    generation: AtomicU64::new(0),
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

        #[cfg(any(target_os = "linux", target_os = "android"))]
        pub(super) fn replace_local_ips(&self, ips: HashSet<IpAddr>) {
            *self.local_ips.write().unwrap_or_else(|e| e.into_inner()) = ips;
        }

        pub(super) fn subscribe(&self) -> watch::Receiver<u64> {
            self.tx.subscribe()
        }

        pub(super) fn generation(&self) -> u64 {
            self.generation.load(Ordering::Acquire)
        }

        pub(super) fn notify_changed(&self, reason: &'static str) -> u64 {
            #[cfg(all(unix, not(any(target_os = "linux", target_os = "android"))))]
            {
                let refreshed = collect_ifaddrs_ips();
                if !refreshed.is_empty() {
                    *self.local_ips.write().unwrap_or_else(|e| e.into_inner()) = refreshed;
                }
            }
            let next = self.generation.fetch_add(1, Ordering::AcqRel) + 1;
            self.tx.send_replace(next);
            tracing::info!(generation = next, reason, "physical network change detected");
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

    fn collect_initial_local_ips() -> HashSet<IpAddr> {
        #[cfg(any(target_os = "linux", target_os = "android"))]
        {
            if let Some((ips, _)) = linux_watch::snapshot_kernel_state() {
                return ips;
            }
            return collect_ifaddrs_ips();
        }
        #[cfg(all(unix, not(any(target_os = "linux", target_os = "android"))))]
        {
            return collect_ifaddrs_ips();
        }
        #[cfg(not(unix))]
        {
            base_loopback_ips()
        }
    }

    fn spawn_platform_watcher() {
        #[cfg(any(target_os = "linux", target_os = "android"))]
        linux_watch::spawn();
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

        #[derive(Clone, Debug, Default, PartialEq, Eq)]
        pub(super) struct PhysicalFingerprint {
            links: BTreeMap<u32, u32>,
            addrs: BTreeSet<(u32, IpAddr, u8)>,
            routes: BTreeSet<(u8, u32, u8, Option<IpAddr>, Option<u32>, Option<IpAddr>, u32)>,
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
                let n =
                    unsafe { libc::recv(fd.as_raw_fd(), rx.as_mut_ptr().cast(), rx.len(), 0) };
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
                for (attr, val) in (AttrIter { rem: &payload[16..] }) {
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
                fp.links
                    .insert(ifi_index as u32, ifi_flags & carrier_mask);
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
                                ifa_addr =
                                    Some(IpAddr::V6(Ipv6Addr::from(octets)).to_canonical());
                            }
                        }
                        IFA_LOCAL => {
                            if family == libc::AF_INET && val.len() == 4 {
                                let octets: [u8; 4] = val.try_into().unwrap();
                                ifa_local = Some(IpAddr::V4(Ipv4Addr::from(octets)));
                            } else if family == libc::AF_INET6 && val.len() == 16 {
                                let octets: [u8; 16] = val.try_into().unwrap();
                                ifa_local =
                                    Some(IpAddr::V6(Ipv6Addr::from(octets)).to_canonical());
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
                    for (attr, val) in (AttrIter { rem: &payload[12..] }) {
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
            for (attr, val) in (AttrIter { rem: &payload[12..] }) {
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

/// Explicitly broadcast a physical network change (e.g. from Android `ConnectivityManager`).
pub fn notify_network_changed() -> u64 {
    monitor::NetMonitor::get().notify_changed("external-signal")
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    #[cfg(unix)]
    #[test]
    fn accept_retries_errors_of_the_pending_connection() {
        for code in [
            libc::ECONNABORTED,
            libc::ECONNRESET,
            libc::EPROTO,
            libc::ENETDOWN,
            libc::ENETUNREACH,
            libc::EHOSTUNREACH,
            libc::ETIMEDOUT,
            libc::EINTR,
        ] {
            assert!(!accept_error_is_fatal(&io::Error::from_raw_os_error(code)), "{code}");
        }
        for code in [libc::EBADF, libc::EINVAL, libc::ENOTSOCK] {
            assert!(accept_error_is_fatal(&io::Error::from_raw_os_error(code)), "{code}");
        }
    }
    static PRESSURE_LOCK: std::sync::LazyLock<tokio::sync::Mutex<()>> =
        std::sync::LazyLock::new(|| tokio::sync::Mutex::new(()));

    #[test]
    fn backoff_recovers_and_preserves_other_errors() {
        let _guard = PRESSURE_LOCK.blocking_lock();
        let normal = io::Error::from_raw_os_error(libc::ECONNREFUSED);
        assert!(!pressure::record(&normal));
        assert_eq!(
            record_result::<()>(Err(normal)).unwrap_err().raw_os_error(),
            Some(libc::ECONNREFUSED)
        );
        for code in [libc::EMFILE, libc::ENFILE, libc::ENOBUFS, libc::ENOMEM] {
            assert!(pressure::record(&io::Error::from_raw_os_error(code)));
            assert_eq!(
                check_capacity().unwrap_err().kind(),
                io::ErrorKind::WouldBlock
            );
        }
        std::thread::sleep(std::time::Duration::from_millis(270));
        check_capacity().unwrap();
    }

    #[tokio::test]
    async fn resolve_host_uses_outbound_resolver_and_falls_back() {
        // IP literals bypass the custom resolver.
        let resolver: &HostResolver = &|host, port| {
            Box::pin(async move {
                if host == "custom.invalid" {
                    Ok(vec![SocketAddr::from(([127, 0, 0, 1], port))])
                } else {
                    Ok(Vec::new())
                }
            })
        };
        assert_eq!(
            resolve_host("192.0.2.1", 443, Some(resolver))
                .await
                .unwrap(),
            vec![SocketAddr::from(([192, 0, 2, 1], 443))]
        );
        assert_eq!(
            resolve_host("custom.invalid", 8443, Some(resolver))
                .await
                .unwrap(),
            vec![SocketAddr::from(([127, 0, 0, 1], 8443))]
        );
        assert_eq!(
            resolve_host("empty.invalid", 443, Some(resolver))
                .await
                .unwrap_err()
                .kind(),
            io::ErrorKind::NotFound
        );
        let loopback = resolve_host("localhost", 80, None).await.unwrap();
        assert!(loopback.iter().any(|addr| addr.ip().is_loopback()));
    }

    #[test]
    fn happy_eyeballs_interleaves_address_families() {
        let v4a: SocketAddr = "192.0.2.1:443".parse().unwrap();
        let v4b: SocketAddr = "192.0.2.2:443".parse().unwrap();
        let v6a: SocketAddr = "[2001:db8::1]:443".parse().unwrap();
        let v6b: SocketAddr = "[2001:db8::2]:443".parse().unwrap();
        let list = [v4a, v4b, v6a, v6b, v4a];

        // Default inherits first family (IPv4) with interleave=1
        assert_eq!(
            interleave_addresses(&list, None, 1),
            vec![v4a, v6a, v4b, v6b]
        );
        // Prefer IPv6 first
        assert_eq!(
            interleave_addresses(&list, Some(true), 1),
            vec![v6a, v4a, v6b, v4b]
        );
        // interleave = 2
        assert_eq!(
            interleave_addresses(&[v4a, v4b, v6a, v6b], Some(true), 2),
            vec![v6a, v6b, v4a, v4b]
        );
    }

    #[tokio::test]
    async fn happy_eyeballs_falls_back_immediately_and_supports_tfo() {
        let _guard = PRESSURE_LOCK.lock().await;
        let live = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let live_addr = live.local_addr().unwrap();
        // Reserve an unused port to reliably trigger immediate ECONNREFUSED.
        let dead_probe = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let dead_addr = dead_probe.local_addr().unwrap();
        drop(dead_probe);

        let he = HappyEyeballs {
            try_delay: Duration::from_secs(5),
            ..Default::default()
        };
        let started = std::time::Instant::now();
        let stream = connect_addresses(&[dead_addr, live_addr], true, Some(&he))
            .await
            .unwrap();
        assert_eq!(stream.peer_addr().unwrap(), live_addr);
        // ECONNREFUSED launches next attempt immediately without waiting 5s try_delay.
        assert!(started.elapsed() < Duration::from_secs(1));
    }

    #[test]
    fn bind_options_filters_address_families_and_validates_interface_names() {
        let v4: SocketAddr = "192.0.2.10:443".parse().unwrap();
        let v6: SocketAddr = "[2001:db8::10]:443".parse().unwrap();

        let only_v4 = BindOptions::default().with_ips(Some(Ipv4Addr::new(127, 0, 0, 2)), None);
        assert_eq!(only_v4.filter_addresses(&[v6, v4]).unwrap(), vec![v4]);
        assert_eq!(
            only_v4.filter_addresses(&[v6]).unwrap_err().kind(),
            io::ErrorKind::AddrNotAvailable
        );
        assert!(only_v4.local_udp_addr(true).is_ok());
        assert!(only_v4.local_udp_addr(false).is_err());

        let only_v6 = BindOptions::default().with_ips(None, Some(Ipv6Addr::LOCALHOST));
        assert_eq!(only_v6.filter_addresses(&[v4, v6]).unwrap(), vec![v6]);
        assert_eq!(
            only_v6.filter_addresses(&[v4]).unwrap_err().kind(),
            io::ErrorKind::AddrNotAvailable
        );
        assert!(only_v6.local_udp_addr(false).is_ok());
        assert!(only_v6.local_udp_addr(true).is_err());

        let dual = BindOptions::default()
            .with_ips(Some(Ipv4Addr::LOCALHOST), Some(Ipv6Addr::LOCALHOST));
        assert_eq!(dual.filter_addresses(&[v4, v6]).unwrap(), vec![v4, v6]);

        assert!(validate_interface_name("eth0").is_ok());
        assert!(validate_interface_name("wg-wan0").is_ok());
        assert!(validate_interface_name("").is_err());
        assert!(validate_interface_name(" eth0").is_err());
        assert!(validate_interface_name("eth/0").is_err());
        assert!(validate_interface_name("0123456789abcdef").is_err());

        let empty = BindOptions::default();
        assert!(empty.is_empty());
        let marked = BindOptions::default().with_routing_mark(Some(17217));
        assert!(!marked.is_empty());
        assert_ne!(marked, empty);
        assert_eq!(marked, BindOptions::default().with_routing_mark(Some(17217)));
        let mut set = std::collections::HashSet::new();
        set.insert(empty);
        assert!(!set.contains(&marked));
        set.insert(marked);
        assert_eq!(set.len(), 2);
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn tcp_and_udp_outbound_bind_specific_loopback_source_ip() {
        let _guard = PRESSURE_LOCK.lock().await;
        let bind_v4 = BindOptions::default().with_ips(Some(Ipv4Addr::new(127, 0, 0, 2)), None);

        // TCP outbound bound to 127.0.0.2 connects to listener on 127.0.0.1
        let tcp_srv = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let srv_addr = tcp_srv.local_addr().unwrap();
        let v6_unreachable: SocketAddr = "[2001:db8::1]:443".parse().unwrap();
        let candidates = [v6_unreachable, srv_addr];
        let (client, accepted) = tokio::join!(
            connect_addresses_with_bind(&candidates, false, None, &bind_v4),
            tcp_srv.accept()
        );
        let client = client.unwrap();
        let (_srv_stream, peer_addr) = accepted.unwrap();
        assert_eq!(client.local_addr().unwrap().ip(), IpAddr::V4(Ipv4Addr::new(127, 0, 0, 2)));
        assert_eq!(peer_addr.ip(), IpAddr::V4(Ipv4Addr::new(127, 0, 0, 2)));

        // UDP outbound bound to 127.0.0.2 sends datagram to server on 127.0.0.1
        let udp_srv = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let std_udp = udp_socket_with_bind(true, &bind_v4).unwrap();
        let udp_cli = tokio::net::UdpSocket::from_std(std_udp).unwrap();
        udp_cli.send_to(b"ping", udp_srv.local_addr().unwrap()).await.unwrap();
        let mut buf = [0u8; 8];
        let (n, udp_peer) = udp_srv.recv_from(&mut buf).await.unwrap();
        assert_eq!(&buf[..n], b"ping");
        assert_eq!(udp_peer.ip(), IpAddr::V4(Ipv4Addr::new(127, 0, 0, 2)));
    }

    #[test]
    fn android_fwmark_stays_in_unclaimed_bits() {
        for mark in [0, 1, 2026, 6666, 0x1000_0000, u32::MAX] {
            let (val, mask) = android_fwmark(mark);
            assert_eq!(mask, 0x1300_0000);
            assert_ne!(val, 0, "mark={mark:#x} mapped to zero");
            assert_eq!(val & !mask, 0, "mark={mark:#x} val={val:#x} outside mask");
            assert_eq!(val & 0x001f_ffff, 0, "overlaps AOSP netd bits");
            assert_eq!(val & 0x0ce0_0000, 0, "overlaps OEM policy routing bits");
            assert_eq!(val & 0x6000_0000, 0, "overlaps MIUI tc_wmm bits");
            assert_eq!(val & 0x8000_0000, 0, "overlaps AOSP wakeupctrl bit");
        }
    }

    #[tokio::test]
    async fn socket_tuning_applies_nodelay_keepalive_and_buffers() {
        let _guard = PRESSURE_LOCK.lock().await;
        struct ResetGuard;
        impl Drop for ResetGuard {
            fn drop(&mut self) {
                configure_socket_tuning(SocketTuning::default());
            }
        }
        let _reset = ResetGuard;

        let custom = SocketTuning {
            tcp_nodelay: false,
            tcp_listen_backlog: 256,
            tcp_keepalive_secs: 45,
            tcp_recv_buffer_bytes: 128 * 1024,
            tcp_send_buffer_bytes: 128 * 1024,
            udp_recv_buffer_bytes: 256 * 1024,
            udp_send_buffer_bytes: 256 * 1024,
        };
        configure_socket_tuning(custom);
        assert_eq!(socket_tuning(), custom);

        let listener = listen_tcp_with_interface("127.0.0.1:0".parse().unwrap(), false, None)
            .expect("listen_tcp_with_interface");
        let addr = listener.local_addr().unwrap();
        let (dialed, accepted) = tokio::join!(connect(addr), accept(&listener));
        let client = dialed.expect("dial");
        let (server_stream, _) = accepted.expect("accept");
        assert!(!client.nodelay().unwrap());
        assert!(!server_stream.nodelay().unwrap());
        #[cfg(unix)]
        {
            assert!(socket2::SockRef::from(&client).keepalive().unwrap());
            assert!(socket2::SockRef::from(&server_stream).keepalive().unwrap());
            let udp = udp_socket_with_bind(true, &BindOptions::default()).unwrap();
            assert!(socket2::SockRef::from(&udp).recv_buffer_size().unwrap() >= 64 * 1024);
        }
    }
}

#[cfg(all(test, target_os = "linux"))]
#[tokio::test]
async fn tcp_congestion_falls_back_and_stays_socket_local() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let available = std::fs::read_to_string("/proc/sys/net/ipv4/tcp_available_congestion_control")
        .unwrap_or_default();
    let has = |n: &str| available.split_whitespace().any(|a| a == n);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mut client = TcpStream::connect(listener.local_addr().unwrap())
        .await
        .unwrap();
    let (mut server, _) = listener.accept().await.unwrap();
    let name = |s: &TcpStream| {
        let n = socket2::SockRef::from(s).tcp_congestion().unwrap();
        String::from_utf8_lossy(n.split(|b| *b == 0).next().unwrap()).into_owned()
    };
    let peer = name(&server);
    let _ = socket2::SockRef::from(&client).set_tcp_congestion(b"reno");
    let before = name(&client);

    for (profile, ebpf_name) in [
        (BbrProfile::Standard, "cb_bbr"),
        (BbrProfile::Conservative, "cb_bbr_cons"),
        (BbrProfile::Aggressive, "cb_bbr_aggr"),
        (BbrProfile::Insane, "cb_bbr_insane"),
    ] {
        for prefer in [CcImpl::Ebpf, CcImpl::Kernel] {
            let bbr = TcpCongestion::Bbr {
                profile,
                overrides: BbrOverrides::default(),
                warm_start: true,
                prefer,
            };
            let got = apply_tcp_congestion(&client, &bbr, 7);
            let expect = match prefer {
                CcImpl::Ebpf if has(ebpf_name) => Some(ebpf_name),
                _ if has("bbr") => Some("bbr"),
                CcImpl::Kernel if has(ebpf_name) => Some(ebpf_name),
                _ => None,
            };
            assert_eq!(got, expect, "{profile:?} prefer {prefer:?}");
            assert_eq!(name(&client), got.unwrap_or(&before));
            let _ = socket2::SockRef::from(&client).set_tcp_congestion(b"reno");
        }
    }

    // Brutal needs either the tcp-brutal module or cb_brutal with its hook.
    // CALIBOX_TCPCC_HOOK=1 (set in the tools/tcp-cc VM run) asserts the hook is attached.
    let hook = std::env::var_os("CALIBOX_TCPCC_HOOK").is_some();
    for prefer in [CcImpl::Ebpf, CcImpl::Kernel] {
        let brutal = TcpCongestion::Brutal {
            rate: 1_250_000,
            cwnd_gain: 20,
            prefer,
        };
        let got = apply_tcp_congestion(&client, &brutal, 7);
        let ebpf = (has("cb_brutal") && hook).then_some("cb_brutal");
        let kernel = has("brutal").then_some("brutal");
        let expect = match prefer {
            CcImpl::Ebpf => ebpf.or(kernel),
            CcImpl::Kernel => kernel.or(ebpf),
        };
        if hook || (!has("brutal") && !has("cb_brutal")) {
            assert_eq!(got, expect, "brutal prefer {prefer:?}");
        }
        assert_eq!(name(&client), got.unwrap_or(&before));
        let _ = socket2::SockRef::from(&client).set_tcp_congestion(b"reno");
    }
    assert_eq!(name(&server), peer);
    client.write_all(b"ok").await.unwrap();
    let mut received = [0; 2];
    server.read_exact(&mut received).await.unwrap();
    assert_eq!(&received, b"ok");
}
