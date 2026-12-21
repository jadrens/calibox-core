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
    pub linux_ftcp_tun: bool,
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
            linux_ftcp_tun: true,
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
            linux_ftcp_tun: cfg!(target_os = "linux"),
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
            linux_ftcp_tun: cfg!(target_os = "linux"),
            icmp_dgram,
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
        #[cfg(not(any(target_os = "linux", target_os = "android")))]
        {
            Self {
                net_bind_service: true,
                net_admin: true,
                net_raw: true,
                bpf: false,
                tun_device: true,
                linux_kernel_ebpf: false,
                linux_ftcp_tun: false,
                icmp_dgram: true,
                inherited_tun_fd,
            }
        }
    }

    pub const fn can_adtp_ftcp_mimic(&self) -> bool {
        self.linux_kernel_ebpf && self.bpf && self.net_admin
    }

    pub const fn can_adtp_ftcp_tun(&self) -> bool {
        self.linux_ftcp_tun && self.net_admin && self.tun_device
    }

    pub const fn can_open_tun(&self) -> bool {
        self.inherited_tun_fd || (self.net_admin && self.tun_device)
    }

    pub const fn can_icmp_direct(&self) -> bool {
        self.icmp_dgram || self.net_raw
    }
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
        assert_eq!(parse_cap_eff("Name:\tcalibox\nCapEff:\t0000000000000000\n"), Some(0));
        assert_eq!(parse_cap_eff("CapEff:\t000001ffffffffff\n"), Some(0x0000_01ff_ffff_ffff));
        let net_admin_and_bpf = (1u64 << CAP_NET_ADMIN) | (1u64 << CAP_BPF);
        let text = format!("State:\tS (sleeping)\nCapEff:\t{net_admin_and_bpf:016x}\n");
        assert_eq!(parse_cap_eff(&text), Some(net_admin_and_bpf));
        let caps = Capabilities::from_cap_mask(net_admin_and_bpf, false, false, false);
        assert!(caps.net_admin);
        assert!(caps.bpf);
        assert!(!caps.net_raw);
        assert!(!caps.net_bind_service);
        assert!(!caps.can_adtp_ftcp_tun());

        assert_eq!(parse_cap_eff("CapEff:\t   \n"), None);
        assert_eq!(parse_cap_eff("CapEff:\tnot-hex\n"), None);
        assert_eq!(parse_cap_eff("Name:\tcalibox\n"), None);
    }

    #[test]
    fn capability_helpers_distinguish_modes() {
        let mut caps = Capabilities::unprivileged(false);
        assert!(!caps.can_adtp_ftcp_mimic());
        assert!(!caps.can_adtp_ftcp_tun());
        assert!(!caps.can_open_tun());
        assert!(!caps.can_icmp_direct());

        caps.icmp_dgram = true;
        assert!(caps.can_icmp_direct());

        caps.inherited_tun_fd = true;
        assert!(caps.can_open_tun());

        let all = Capabilities::all();
        assert!(all.can_adtp_ftcp_mimic());
        assert!(all.can_adtp_ftcp_tun());
        assert!(all.can_open_tun());
        assert!(all.can_icmp_direct());
    }
}
