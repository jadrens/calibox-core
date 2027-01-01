//! Runtime Linux capability probing and structured privilege-degradation warnings.

use serde::Serialize;

pub const CAP_NET_BIND_SERVICE: u32 = 10;
pub const CAP_NET_ADMIN: u32 = 12;
pub const CAP_NET_RAW: u32 = 13;
pub const CAP_SYS_ADMIN: u32 = 21;
pub const CAP_BPF: u32 = 39;

/// Effective kernel/platform capabilities relevant to Calibox features.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub struct Capabilities {
    pub net_bind_service: bool,
    pub net_admin: bool,
    pub net_raw: bool,
    pub bpf: bool,
    pub tun_device: bool,
    pub linux_kernel_ebpf: bool,
    /// Per-socket `TCP_CONGESTION` exists. Missing algorithms fall back per connection.
    pub linux_tcp_cc: bool,
    pub linux_ftcp_tun: bool,
    /// This is Windows, where `driver` is the only `ftcp-mode`.
    pub windows_ftcp: bool,
    /// Windows can load a driver for it, as far as is known.
    pub windows_ftcp_driver: bool,
    /// Windows can load the driver for `tcp-congestion`, as far as is known.
    pub windows_tcp_cc_driver: bool,
    /// Windows can load WinDivert, as far as is known.
    pub windows_windivert: bool,
    pub linux_tproxy: bool,
    pub linux_so_mark: bool,
    pub can_bind_interface: bool,
    pub icmp_dgram: bool,
    pub inherited_tun_fd: bool,
}

impl Capabilities {
    /// Build a full-privilege capability set (useful for tests).
    pub const fn all() -> Self {
        Self {
            net_bind_service: true,
            net_admin: true,
            net_raw: true,
            bpf: true,
            tun_device: true,
            linux_kernel_ebpf: true,
            linux_tcp_cc: true,
            linux_ftcp_tun: true,
            windows_ftcp: false,
            windows_ftcp_driver: false,
            windows_tcp_cc_driver: false,
            windows_windivert: false,
            linux_tproxy: true,
            linux_so_mark: true,
            can_bind_interface: true,
            icmp_dgram: true,
            inherited_tun_fd: false,
        }
    }

    /// Build a fully unprivileged capability set (useful for tests).
    pub const fn unprivileged(inherited_tun_fd: bool) -> Self {
        Self {
            net_bind_service: false,
            net_admin: false,
            net_raw: false,
            bpf: false,
            tun_device: inherited_tun_fd,
            linux_kernel_ebpf: cfg!(target_os = "linux"),
            linux_tcp_cc: cfg!(any(target_os = "linux", target_os = "android")),
            linux_ftcp_tun: cfg!(target_os = "linux"),
            windows_ftcp: false,
            windows_ftcp_driver: false,
            windows_tcp_cc_driver: false,
            windows_windivert: false,
            linux_tproxy: cfg!(any(target_os = "linux", target_os = "android")),
            linux_so_mark: cfg!(any(target_os = "linux", target_os = "android")),
            can_bind_interface: false,
            icmp_dgram: false,
            inherited_tun_fd,
        }
    }

    /// Construct capabilities from a Linux `CapEff` bitmask.
    pub const fn from_cap_mask(
        mask: u64,
        tun_device: bool,
        icmp_dgram: bool,
        inherited_tun_fd: bool,
    ) -> Self {
        Self {
            net_bind_service: (mask & (1u64 << CAP_NET_BIND_SERVICE)) != 0,
            net_admin: (mask & (1u64 << CAP_NET_ADMIN)) != 0,
            net_raw: (mask & (1u64 << CAP_NET_RAW)) != 0,
            bpf: (mask & (1u64 << CAP_BPF)) != 0 || (mask & (1u64 << CAP_SYS_ADMIN)) != 0,
            tun_device: tun_device || inherited_tun_fd,
            linux_kernel_ebpf: cfg!(target_os = "linux"),
            linux_tcp_cc: cfg!(any(target_os = "linux", target_os = "android")),
            linux_ftcp_tun: cfg!(target_os = "linux"),
            windows_ftcp: false,
            windows_ftcp_driver: false,
            windows_tcp_cc_driver: false,
            windows_windivert: false,
            linux_tproxy: cfg!(any(target_os = "linux", target_os = "android")),
            linux_so_mark: cfg!(any(target_os = "linux", target_os = "android")),
            can_bind_interface: (mask & (1u64 << CAP_NET_RAW)) != 0,
            icmp_dgram,
            inherited_tun_fd,
        }
    }

    /// Construct capabilities from a non-Linux/Android Unix effective UID and ICMP dgram probe.
    pub const fn from_unix_euid(euid: u32, icmp_dgram: bool, inherited_tun_fd: bool) -> Self {
        let is_root = euid == 0;
        Self {
            net_bind_service: is_root,
            net_admin: is_root,
            net_raw: is_root,
            bpf: false,
            tun_device: is_root || inherited_tun_fd,
            linux_kernel_ebpf: false,
            linux_tcp_cc: false,
            linux_ftcp_tun: false,
            windows_ftcp: false,
            windows_ftcp_driver: false,
            windows_tcp_cc_driver: false,
            windows_windivert: false,
            linux_tproxy: false,
            linux_so_mark: false,
            can_bind_interface: is_root,
            icmp_dgram,
            inherited_tun_fd,
        }
    }

    /// Construct capabilities from Windows process token elevation status.
    /// Windows does not restrict TCP/UDP ports `< 1024` to administrators, while
    /// TUN/Wintun, routing, and raw sockets require an elevated token.
    pub const fn from_windows_elevation(is_elevated: bool, inherited_tun_fd: bool) -> Self {
        Self {
            net_bind_service: true,
            net_admin: is_elevated,
            net_raw: is_elevated,
            bpf: false,
            tun_device: is_elevated || inherited_tun_fd,
            linux_kernel_ebpf: false,
            linux_tcp_cc: false,
            linux_ftcp_tun: false,
            windows_ftcp: true,
            windows_ftcp_driver: true,
            windows_tcp_cc_driver: is_elevated,
            windows_windivert: true,
            linux_tproxy: false,
            linux_so_mark: false,
            // Winsock `IP_UNICAST_IF` / `IPV6_UNICAST_IF` does not require Administrator.
            can_bind_interface: true,
            // `IcmpSendEcho2Ex` / `Icmp6SendEcho2` works without Administrator on Windows.
            icmp_dgram: true,
            inherited_tun_fd,
        }
    }

    /// Conservative capability set for unsupported/unknown platforms.
    pub const fn conservative(inherited_tun_fd: bool) -> Self {
        Self {
            net_bind_service: false,
            net_admin: false,
            net_raw: false,
            bpf: false,
            tun_device: inherited_tun_fd,
            linux_kernel_ebpf: false,
            linux_tcp_cc: false,
            linux_ftcp_tun: false,
            windows_ftcp: false,
            windows_ftcp_driver: false,
            windows_tcp_cc_driver: false,
            windows_windivert: false,
            linux_tproxy: false,
            linux_so_mark: false,
            can_bind_interface: false,
            icmp_dgram: false,
            inherited_tun_fd,
        }
    }

    /// Probe effective privileges of the current process.
    pub fn detect(inherited_tun_fd: bool) -> Self {
        #[cfg(any(target_os = "linux", target_os = "android"))]
        {
            let mask = std::fs::read_to_string("/proc/self/status")
                .ok()
                .and_then(|text| parse_cap_eff(&text))
                .unwrap_or_else(|| {
                    // SAFETY: geteuid is thread-safe and infallible.
                    if unsafe { libc::geteuid() } == 0 {
                        u64::MAX
                    } else {
                        0
                    }
                });
            let tun_device = if inherited_tun_fd {
                true
            } else {
                // SAFETY: static NUL-terminated path literal.
                unsafe { libc::access(c"/dev/net/tun".as_ptr(), libc::R_OK | libc::W_OK) == 0 }
            };
            let icmp_dgram = socket2::Socket::new(
                socket2::Domain::IPV4,
                socket2::Type::DGRAM.nonblocking().cloexec(),
                Some(socket2::Protocol::ICMPV4),
            )
            .is_ok();
            Self::from_cap_mask(mask, tun_device, icmp_dgram, inherited_tun_fd)
        }
        #[cfg(all(unix, not(any(target_os = "linux", target_os = "android"))))]
        {
            // SAFETY: geteuid is thread-safe and infallible.
            #[allow(clippy::unnecessary_cast)]
            let euid = unsafe { libc::geteuid() } as u32;
            let icmp_dgram = probe_unix_icmp_dgram();
            let mut caps = Self::from_unix_euid(euid, icmp_dgram, inherited_tun_fd);
            #[cfg(target_os = "macos")]
            {
                // IP_BOUND_IF / IPV6_BOUND_IF work without root on macOS.
                caps.can_bind_interface = true;
            }
            caps
        }
        #[cfg(windows)]
        {
            Self::from_windows_elevation(windows_is_elevated(), inherited_tun_fd)
        }
        #[cfg(not(any(unix, windows)))]
        {
            Self::conservative(inherited_tun_fd)
        }
    }

    pub const fn can_adtp_ftcp_driver(&self) -> bool {
        self.net_admin && ((self.linux_kernel_ebpf && self.bpf) || self.windows_ftcp_driver)
    }

    pub const fn can_syn_bait(&self) -> bool {
        self.net_admin && ((self.linux_kernel_ebpf && self.bpf) || self.windows_windivert)
    }

    pub const fn can_adtp_ftcp_tun(&self) -> bool {
        self.linux_ftcp_tun && self.net_admin && self.tun_device
    }

    /// Raw sockets carry the segments, nf_tables suppresses the kernel's RSTs. Linux only, like
    /// the TUN carrier.
    pub const fn can_adtp_ftcp_raw(&self) -> bool {
        self.linux_ftcp_tun && self.net_raw && self.net_admin
    }

    /// Tsubasa FakeTCP client: Linux raw TCP socket (`CAP_NET_RAW`) or Windows WinDivert.
    pub const fn can_tsubasa_faketcp_client(&self) -> bool {
        (self.linux_ftcp_tun && self.net_raw)
            || (self.windows_ftcp && self.net_admin && self.windows_windivert)
    }

    /// Tsubasa FakeTCP server: Linux raw TCP socket (`CAP_NET_RAW`) + `TCP_REPAIR` (`CAP_NET_ADMIN`).
    pub const fn can_tsubasa_faketcp_server(&self) -> bool {
        self.linux_ftcp_tun && self.net_raw && self.net_admin
    }

    pub const fn can_open_tun(&self) -> bool {
        self.inherited_tun_fd || (self.net_admin && self.tun_device)
    }

    pub const fn can_tproxy(&self) -> bool {
        self.linux_tproxy && self.net_admin
    }

    pub const fn can_routing_mark(&self) -> bool {
        self.linux_so_mark && self.net_admin
    }

    pub const fn can_icmp_direct(&self) -> bool {
        self.icmp_dgram || self.net_raw
    }
}

#[cfg(all(unix, not(any(target_os = "linux", target_os = "android"))))]
fn probe_unix_icmp_dgram() -> bool {
    // SAFETY: standard POSIX socket/close probe with no pointers.
    let fd = unsafe { libc::socket(libc::AF_INET, libc::SOCK_DGRAM, libc::IPPROTO_ICMP) };
    if fd >= 0 {
        // SAFETY: fd was just returned by socket().
        unsafe {
            libc::close(fd);
        }
        true
    } else {
        false
    }
}

#[cfg(windows)]
fn windows_is_elevated() -> bool {
    use std::ffi::c_void;

    const TOKEN_QUERY: u32 = 0x0008;
    const TOKEN_ELEVATION_CLASS: u32 = 20;

    #[repr(C)]
    struct TokenElevation {
        token_is_elevated: u32,
    }

    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn GetCurrentProcess() -> *mut c_void;
        fn CloseHandle(handle: *mut c_void) -> i32;
    }
    #[link(name = "advapi32")]
    unsafe extern "system" {
        fn OpenProcessToken(
            process_handle: *mut c_void,
            desired_access: u32,
            token_handle: *mut *mut c_void,
        ) -> i32;
        fn GetTokenInformation(
            token_handle: *mut c_void,
            token_information_class: u32,
            token_information: *mut c_void,
            token_information_length: u32,
            return_length: *mut u32,
        ) -> i32;
    }

    let mut token: *mut c_void = std::ptr::null_mut();
    // SAFETY: GetCurrentProcess returns a valid pseudo-handle; OpenProcessToken writes `token`.
    if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) } == 0
        || token.is_null()
    {
        return false;
    }
    let mut elevation = TokenElevation {
        token_is_elevated: 0,
    };
    let mut ret_len: u32 = 0;
    // SAFETY: `token` is an open handle with TOKEN_QUERY and `elevation` is properly sized.
    let ok = unsafe {
        GetTokenInformation(
            token,
            TOKEN_ELEVATION_CLASS,
            std::ptr::from_mut(&mut elevation).cast(),
            std::mem::size_of::<TokenElevation>() as u32,
            &mut ret_len,
        )
    };
    // SAFETY: `token` was opened by OpenProcessToken.
    unsafe {
        CloseHandle(token);
    }
    ok != 0 && elevation.token_is_elevated != 0
}

/// Parse the hexadecimal `CapEff:` field from Linux `/proc/self/status`.
pub fn parse_cap_eff(status: &str) -> Option<u64> {
    for line in status.lines() {
        let Some(rest) = line.strip_prefix("CapEff:") else {
            continue;
        };
        let hex = rest.trim();
        if hex.is_empty() {
            return None;
        }
        return u64::from_str_radix(hex, 16).ok();
    }
    None
}

/// Structured warning emitted when a privileged feature is degraded under `config.on-unprivileged`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub struct RuntimeWarning {
    pub code: String,
    pub severity: &'static str,
    pub feature: String,
    pub target: String,
    pub required_caps: Vec<String>,
    pub action: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub from: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub to: Option<String>,
    pub message: String,
}

impl RuntimeWarning {
    #[allow(clippy::too_many_arguments)]
    pub fn privilege(
        code: impl Into<String>,
        feature: impl Into<String>,
        target: impl Into<String>,
        required_caps: impl IntoIterator<Item = &'static str>,
        action: impl Into<String>,
        from: Option<String>,
        to: Option<String>,
        message: impl Into<String>,
    ) -> Self {
        Self {
            code: code.into(),
            severity: "warning",
            feature: feature.into(),
            target: target.into(),
            required_caps: required_caps.into_iter().map(str::to_owned).collect(),
            action: action.into(),
            from,
            to,
            message: message.into(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_cap_eff_handles_zero_full_partial_and_malformed() {
        assert_eq!(
            parse_cap_eff("Name:\tcalibox\nCapEff:\t0000000000000000\n"),
            Some(0)
        );
        assert_eq!(
            parse_cap_eff("CapEff:\t000001ffffffffff\n"),
            Some(0x0000_01ff_ffff_ffff)
        );
        let net_admin_and_bpf = (1u64 << CAP_NET_ADMIN) | (1u64 << CAP_BPF);
        let text = format!("State:\tS (sleeping)\nCapEff:\t{net_admin_and_bpf:016x}\n");
        assert_eq!(parse_cap_eff(&text), Some(net_admin_and_bpf));
        let caps = Capabilities::from_cap_mask(net_admin_and_bpf, false, false, false);
        assert!(caps.net_admin);
        assert!(caps.bpf);
        assert!(!caps.net_raw);
        assert!(!caps.net_bind_service);
        assert!(!caps.can_adtp_ftcp_tun());
        assert!(!caps.can_adtp_ftcp_raw(), "CAP_NET_RAW is missing");

        assert_eq!(parse_cap_eff("CapEff:\t   \n"), None);
        assert_eq!(parse_cap_eff("CapEff:\tnot-hex\n"), None);
        assert_eq!(parse_cap_eff("Name:\tcalibox\n"), None);
    }

    #[test]
    fn capability_helpers_distinguish_modes() {
        let mut caps = Capabilities::unprivileged(false);
        assert!(!caps.can_adtp_ftcp_driver());
        assert!(!caps.can_syn_bait());
        assert!(!caps.can_adtp_ftcp_tun());
        assert!(!caps.can_open_tun());
        assert!(!caps.can_icmp_direct());

        caps.icmp_dgram = true;
        assert!(caps.can_icmp_direct());

        caps.inherited_tun_fd = true;
        assert!(caps.can_open_tun());

        let all = Capabilities::all();
        assert!(all.can_adtp_ftcp_driver());
        assert!(all.can_syn_bait());
        assert!(all.can_adtp_ftcp_tun());
        assert!(all.can_adtp_ftcp_raw());
        assert!(all.can_open_tun());
        assert!(all.can_icmp_direct());
    }

    #[test]
    fn unix_euid_helper_reflects_root_and_icmp_probe() {
        let non_root = Capabilities::from_unix_euid(1000, false, false);
        assert!(!non_root.net_bind_service);
        assert!(!non_root.net_admin);
        assert!(!non_root.net_raw);
        assert!(!non_root.bpf);
        assert!(!non_root.tun_device);
        assert!(!non_root.linux_kernel_ebpf);
        assert!(!non_root.linux_ftcp_tun);
        assert!(!non_root.icmp_dgram);
        assert!(!non_root.can_open_tun());
        assert!(!non_root.can_icmp_direct());

        let non_root_with_icmp_and_fd = Capabilities::from_unix_euid(1000, true, true);
        assert!(!non_root_with_icmp_and_fd.net_admin);
        assert!(non_root_with_icmp_and_fd.tun_device);
        assert!(non_root_with_icmp_and_fd.can_open_tun());
        assert!(non_root_with_icmp_and_fd.can_icmp_direct());

        let root = Capabilities::from_unix_euid(0, false, false);
        assert!(root.net_bind_service);
        assert!(root.net_admin);
        assert!(root.net_raw);
        assert!(root.tun_device);
        assert!(!root.bpf);
        assert!(!root.linux_kernel_ebpf);
        assert!(!root.linux_ftcp_tun);
        assert!(root.can_open_tun());
        assert!(root.can_icmp_direct());
        assert!(!root.can_adtp_ftcp_driver());
        assert!(!root.can_adtp_ftcp_tun());
        assert!(!root.can_adtp_ftcp_raw());
    }

    #[test]
    fn windows_elevation_and_conservative_helpers() {
        let standard = Capabilities::from_windows_elevation(false, false);
        assert!(standard.net_bind_service);
        assert!(!standard.net_admin);
        assert!(!standard.net_raw);
        assert!(!standard.bpf);
        assert!(!standard.tun_device);
        assert!(!standard.linux_kernel_ebpf);
        assert!(!standard.linux_ftcp_tun);
        assert!(!standard.linux_tproxy);
        assert!(!standard.linux_so_mark);
        assert!(standard.can_bind_interface);
        assert!(!standard.can_adtp_ftcp_driver());
        assert!(!standard.can_syn_bait());
        assert!(!standard.windows_tcp_cc_driver);
        assert!(!standard.can_tproxy());
        assert!(!standard.can_routing_mark());
        assert!(standard.icmp_dgram);
        assert!(!standard.can_open_tun());
        assert!(standard.can_icmp_direct());

        let elevated = Capabilities::from_windows_elevation(true, false);
        assert!(elevated.net_bind_service);
        assert!(elevated.net_admin);
        assert!(elevated.net_raw);
        assert!(elevated.tun_device);
        assert!(!elevated.bpf);
        assert!(!elevated.linux_kernel_ebpf);
        assert!(!elevated.linux_ftcp_tun);
        assert!(!elevated.linux_tproxy);
        assert!(!elevated.linux_so_mark);
        assert!(elevated.can_bind_interface);
        assert!(elevated.can_adtp_ftcp_driver());
        assert!(elevated.can_syn_bait());
        assert!(elevated.windows_tcp_cc_driver);
        assert!(!elevated.can_adtp_ftcp_raw());
        assert!(!elevated.can_adtp_ftcp_tun());
        assert!(!elevated.can_tproxy());
        assert!(!elevated.can_routing_mark());
        assert!(elevated.can_open_tun());
        assert!(elevated.can_icmp_direct());

        let other_no_fd = Capabilities::conservative(false);
        assert!(!other_no_fd.net_bind_service);
        assert!(!other_no_fd.net_admin);
        assert!(!other_no_fd.net_raw);
        assert!(!other_no_fd.tun_device);
        assert!(!other_no_fd.can_open_tun());
        assert!(!other_no_fd.can_icmp_direct());

        let other_with_fd = Capabilities::conservative(true);
        assert!(other_with_fd.tun_device);
        assert!(other_with_fd.inherited_tun_fd);
        assert!(other_with_fd.can_open_tun());
    }
}
