use tokio::net::TcpStream;

/// Which implementation of a TCP congestion control to try first. The other
/// one is the fallback, then the socket keeps the system default.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum CcImpl {
    /// calibox BPF struct_ops from `tools/kernel/ebpf/tcp-cc` (`cb_bbr*`, `cb_brutal`).
    #[default]
    Ebpf,
    /// Kernel modules: `bbr`, or `brutal` from apernet/tcp-brutal.
    Kernel,
}

/// Profile IDs match CBCC_PROFILE_* in tools/kernel/ebpf/tcp-cc/cbcc.h.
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
/// a zero value. Leave warm_default (14) clear. Hooks built before
/// the ECN words (21..24) existed reject their bits.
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

/// Bounds shared with tcp-brutal and `tools/kernel/ebpf/tcp-cc/cbcc.h`.
pub const BRUTAL_RATE_RANGE: std::ops::RangeInclusive<u64> = 62_500..=125_000_000_000;
pub const BRUTAL_GAIN_RANGE: std::ops::RangeInclusive<u32> = 5..=80;

pub(super) fn should_warn_overrides_ignored(
    cc: &TcpCongestion,
    active: Option<&str>,
    overrides_applied: bool,
) -> bool {
    matches!(cc, TcpCongestion::Bbr { overrides, .. } if overrides.mask != 0)
        && (!active.is_some_and(|name| name.starts_with("cb_bbr")) || !overrides_applied)
}

/// The key that separates the path history of one node from the others. It is the same in every
/// run, because the history outlives the process.
pub fn congestion_scope(kind: &str, name: &str) -> u64 {
    use std::hash::{DefaultHasher, Hash, Hasher};
    let mut hasher = DefaultHasher::new();
    (kind, name).hash(&mut hasher);
    hasher.finish()
}

/// Apply `cc` to this TCP leg only and return the algorithm now in effect, or
/// `None` when every candidate failed and the system default remains.
/// `scope` separates this node's path history from other nodes.
pub fn apply_tcp_congestion(
    socket: &TcpStream,
    cc: &TcpCongestion,
    scope: u64,
) -> Option<&'static str> {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    let (active, overrides_applied) = tcp_cc::apply(socket, cc, scope);
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    let (active, overrides_applied): (Option<&'static str>, bool) = {
        let _ = (socket, scope);
        (None, false)
    };
    if should_warn_overrides_ignored(cc, active, overrides_applied) {
        static WARN: std::sync::Once = std::sync::Once::new();
        WARN.call_once(|| {
            tracing::warn!(
                ?active,
                overrides_applied,
                "bbr-overrides ignored because eBPF BBR or extended hook option is inactive"
            )
        });
    }
    active
}

#[cfg(any(target_os = "linux", target_os = "android"))]
mod tcp_cc {
    use super::{BbrOverrides, BbrProfile, CcImpl, TcpCongestion};
    use crate::net::monitor::network_key;
    use std::os::fd::AsRawFd;
    use tokio::net::TcpStream;

    // ABI of tools/kernel/ebpf/tcp-cc/cbcc.h and tcp-brutal.
    const CBCC_OPT: libc::c_int = 0x4342;
    const TCP_BRUTAL_PARAMS: libc::c_int = 23301;
    const CBCC_F_WARM: u32 = 1;

    #[repr(C)]
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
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

    const fn zero_cbcc_opt() -> CbccOpt {
        CbccOpt {
            scope: 0,
            generation: 0,
            brutal_rate: 0,
            brutal_gain: 0,
            flags: 0,
        }
    }

    fn should_reinit_cc(current: Option<&[u8]>, target: &str) -> bool {
        let Some(bytes) = current else {
            return false;
        };
        let end = bytes.iter().position(|&b| b == 0).unwrap_or(bytes.len());
        &bytes[..end] == target.as_bytes()
    }

    /// Returns `Ok(true)` when extended `bbr-overrides` were accepted by the eBPF
    /// hook, or `Ok(false)` when legacy `CbccOpt` succeeded without overrides.
    fn apply_options(
        base: CbccOpt,
        cc: &TcpCongestion,
        extended: impl FnOnce(&CbccExtended) -> std::io::Result<()>,
        legacy: impl FnOnce(&CbccOpt) -> std::io::Result<()>,
    ) -> std::io::Result<bool> {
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
                Ok(()) => return Ok(true),
                Err(error) if error.raw_os_error() == Some(libc::ENOPROTOOPT) => {
                    // Hook is not attached; retrying legacy CBCC_OPT would also fail
                    // with ENOPROTOOPT and emit a misleading rejection warning.
                    return Err(error);
                }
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
        legacy(&base).map(|()| false)
    }

    fn reset_cbcc_opt(socket: &TcpStream) {
        let _ = set_cbcc_opt(socket, &zero_cbcc_opt());
    }

    /// tcp-brutal v1 parameters, accepted by every module version and by cb_brutal.
    #[repr(C, packed)]
    struct BrutalParams {
        rate: u64,
        cwnd_gain: u32,
    }

    fn setopt<T>(socket: &TcpStream, name: libc::c_int, value: &T) -> std::io::Result<()> {
        setopt_at(socket, libc::IPPROTO_TCP, name, value)
    }

    /// The BPF hook takes CBCC_OPT at the TCP level. The kernel module for older
    /// arm64 kernels (`tools/kernel/module/tcp-cc`) can only register it at the IP level,
    /// for IPv6 sockets too.
    fn set_cbcc_opt<T>(socket: &TcpStream, value: &T) -> std::io::Result<()> {
        match setopt(socket, CBCC_OPT, value) {
            Err(error) if error.raw_os_error() == Some(libc::ENOPROTOOPT) => {
                setopt_at(socket, libc::IPPROTO_IP, CBCC_OPT, value)
            }
            result => result,
        }
    }

    fn setopt_at<T>(
        socket: &TcpStream,
        level: libc::c_int,
        name: libc::c_int,
        value: &T,
    ) -> std::io::Result<()> {
        // SAFETY: `value` is a live, initialized plain-data struct and the
        // kernel copies exactly size_of::<T>() bytes from it.
        let r = unsafe {
            libc::setsockopt(
                socket.as_raw_fd(),
                level,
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

    /// socket2 does not offer TCP_CONGESTION on Android.
    fn set_tcp_congestion(socket: &TcpStream, name: &[u8]) -> std::io::Result<()> {
        // SAFETY: the kernel reads at most name.len() bytes from `name`.
        let r = unsafe {
            libc::setsockopt(
                socket.as_raw_fd(),
                libc::IPPROTO_TCP,
                libc::TCP_CONGESTION,
                name.as_ptr().cast(),
                name.len() as libc::socklen_t,
            )
        };
        if r == 0 {
            Ok(())
        } else {
            Err(std::io::Error::last_os_error())
        }
    }

    /// Current algorithm, NUL-padded to TCP_CA_NAME_MAX.
    fn tcp_congestion(socket: &TcpStream) -> std::io::Result<[u8; 16]> {
        let mut name = [0u8; 16];
        let mut len = name.len() as libc::socklen_t;
        // SAFETY: `name` and `len` are live and the kernel writes at most `len` bytes.
        let r = unsafe {
            libc::getsockopt(
                socket.as_raw_fd(),
                libc::IPPROTO_TCP,
                libc::TCP_CONGESTION,
                name.as_mut_ptr().cast(),
                &mut len,
            )
        };
        if r == 0 {
            Ok(name)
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

    /// Whether selecting `name` is worth trying. An unreadable list means yes.
    fn worth_trying(available: Option<&str>, name: &str) -> bool {
        available.is_none_or(|list| list.split_whitespace().any(|item| item == name))
    }

    /// Algorithms registered right now, consulted on Android only. Selecting a
    /// missing one with CAP_NET_ADMIN makes the kernel run modprobe every time.
    /// That autoload is wanted on Linux, but Android modules are loaded by hand.
    fn registered() -> Option<String> {
        if cfg!(target_os = "android") {
            std::fs::read_to_string("/proc/sys/net/ipv4/tcp_available_congestion_control").ok()
        } else {
            None
        }
    }

    pub(super) fn apply(
        socket: &TcpStream,
        cc: &TcpCongestion,
        scope: u64,
    ) -> (Option<&'static str>, bool) {
        let original = tcp_congestion(socket).ok();
        let restore = || {
            if let Some(name) = &original {
                let end = name.iter().position(|b| *b == 0).unwrap_or(name.len());
                let _ = set_tcp_congestion(socket, &name[..end]);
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
        let available = registered();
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
                    if !worth_trying(available.as_deref(), name) {
                        note("eBPF congestion control not registered", name);
                        continue;
                    }
                    let (rate, gain) = brutal.unwrap_or_default();
                    let opt = CbccOpt {
                        scope,
                        generation: network_key(),
                        brutal_rate: rate,
                        brutal_gain: gain,
                        flags: if warm { CBCC_F_WARM } else { 0 },
                    };
                    // Before TCP_CONGESTION, so the module's init sees it.
                    let hook = apply_options(
                        opt,
                        cc,
                        |value| set_cbcc_opt(socket, value),
                        |value| set_cbcc_opt(socket, value),
                    );
                    if let Err(error) = &hook {
                        if brutal.is_some() {
                            // Without the hook cb_brutal would run at its 1 Mbps default.
                            note(
                                "cb_brutal skipped, neither tools/kernel/ebpf/tcp-cc hook nor kernel module takes options",
                                error,
                            );
                            continue;
                        }
                        note(
                            "cb_bbr without hook, history scope and warm-start flag not passed",
                            error,
                        );
                    }
                    // If the socket is already running `name`, switch away briefly so
                    // Linux invokes tcp_reinit_congestion_control/.init with the new CBCC_OPT.
                    if should_reinit_cc(original.as_ref().map(|n| n.as_slice()), name)
                        && set_tcp_congestion(socket, b"cubic").is_err()
                    {
                        let _ = set_tcp_congestion(socket, b"reno");
                    }
                    match set_tcp_congestion(socket, name.as_bytes()) {
                        Ok(()) => {
                            note(name, "active");
                            return (Some(name), matches!(hook, Ok(true)));
                        }
                        Err(error) => {
                            if hook.is_ok() {
                                reset_cbcc_opt(socket);
                            }
                            note("eBPF module not loaded", error);
                        }
                    }
                }
                CcImpl::Kernel => {
                    let name = if brutal.is_some() { "brutal" } else { "bbr" };
                    if !worth_trying(available.as_deref(), name) {
                        note("kernel congestion control not registered", name);
                        continue;
                    }
                    if let Err(error) = set_tcp_congestion(socket, name.as_bytes()) {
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
                    return (Some(name), false);
                }
            }
        }
        restore();
        note(
            "no requested algorithm available, keeping system default",
            "",
        );
        (None, false)
    }

    #[test]
    fn registered_list_matches_whole_names() {
        assert!(worth_trying(Some("reno cubic bbr\n"), "bbr"));
        assert!(!worth_trying(Some("reno cubic cb_bbr\n"), "bbr"));
        assert!(!worth_trying(Some("reno cubic\n"), "bbr"));
        assert!(worth_trying(None, "bbr"));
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

    #[test]
    fn enoprotoopt_skips_legacy_retry_and_reports_error() {
        let base = CbccOpt {
            scope: 7,
            generation: 8,
            brutal_rate: 0,
            brutal_gain: 0,
            flags: CBCC_F_WARM,
        };
        let cc = TcpCongestion::Bbr {
            profile: BbrProfile::Standard,
            overrides: BbrOverrides {
                mask: 1 << 3,
                ..Default::default()
            },
            warm_start: true,
            prefer: CcImpl::Ebpf,
        };
        let err = apply_options(
            base,
            &cc,
            |_| Err(std::io::Error::from_raw_os_error(libc::ENOPROTOOPT)),
            |_| panic!("legacy retry must not run when hook is not attached (ENOPROTOOPT)"),
        )
        .unwrap_err();
        assert_eq!(err.raw_os_error(), Some(libc::ENOPROTOOPT));
    }

    #[test]
    fn should_reinit_cc_matches_nul_terminated_name() {
        assert!(!should_reinit_cc(None, "cb_bbr"));
        assert!(!should_reinit_cc(Some(b"cubic\0\0\0"), "cb_bbr"));
        assert!(!should_reinit_cc(Some(b"cb_bbr_insane\0"), "cb_bbr"));
        assert!(should_reinit_cc(Some(b"cb_bbr\0\0\0"), "cb_bbr"));
        assert!(should_reinit_cc(Some(b"cb_bbr"), "cb_bbr"));
        assert!(should_reinit_cc(Some(b"cb_brutal\0"), "cb_brutal"));
    }

    #[test]
    fn zero_cbcc_opt_is_all_zero_bytes() {
        let z = zero_cbcc_opt();
        assert_eq!(z.scope, 0);
        assert_eq!(z.generation, 0);
        assert_eq!(z.brutal_rate, 0);
        assert_eq!(z.brutal_gain, 0);
        assert_eq!(z.flags, 0);
        // SAFETY: CbccOpt is #[repr(C)] with no padding bytes (3*u64 + 2*u32 = 32 bytes).
        let bytes: [u8; 32] = unsafe { std::mem::transmute(z) };
        assert_eq!(bytes, [0u8; 32]);
    }
}

#[cfg(test)]
mod override_warn_tests {
    use super::*;

    #[test]
    fn should_warn_overrides_ignored_covers_inactive_cc_and_rejected_hook() {
        let with_mask = TcpCongestion::Bbr {
            profile: BbrProfile::Standard,
            overrides: BbrOverrides {
                mask: 1,
                ..Default::default()
            },
            warm_start: true,
            prefer: CcImpl::Ebpf,
        };
        let without_mask = TcpCongestion::Bbr {
            profile: BbrProfile::Standard,
            overrides: BbrOverrides::default(),
            warm_start: true,
            prefer: CcImpl::Ebpf,
        };
        let brutal = TcpCongestion::Brutal {
            rate: 1_250_000,
            cwnd_gain: 20,
            prefer: CcImpl::Ebpf,
        };

        assert!(!should_warn_overrides_ignored(&brutal, None, false));
        assert!(!should_warn_overrides_ignored(&without_mask, None, false));
        assert!(!should_warn_overrides_ignored(
            &with_mask,
            Some("cb_bbr"),
            true
        ));
        assert!(!should_warn_overrides_ignored(
            &with_mask,
            Some("cb_bbr_insane"),
            true
        ));
        // Active is cb_bbr, but extended CBCC_OPT was not accepted (hook absent or rejected).
        assert!(should_warn_overrides_ignored(
            &with_mask,
            Some("cb_bbr"),
            false
        ));
        // Active fell back to kernel bbr or system default.
        assert!(should_warn_overrides_ignored(
            &with_mask,
            Some("bbr"),
            false
        ));
        assert!(should_warn_overrides_ignored(&with_mask, None, false));
    }
}
