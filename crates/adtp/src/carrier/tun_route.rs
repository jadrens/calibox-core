//! Linux routing, `/30` and `/126` subnet allocation, device naming, and sysctl guards
//! for `ftcp-mode: tun`.

#![cfg(target_os = "linux")]

use std::collections::{HashMap, HashSet};
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Mutex;

use rand::RngCore;

/// Disjoint `/30` address pools tried in priority order:
/// 1. `100.127.{40..=240}.0/30` (RFC 6598 CGNAT upper block)
/// 2. `198.18.{40..=240}.0/30` (RFC 2544 benchmarking block)
/// 3. `172.31.{128..=250}.0/30` (RFC 1918 upper private block)
const SUBNET_POOLS: &[(u8, u8, u8, u8)] =
    &[(100, 127, 40, 240), (198, 18, 40, 240), (172, 31, 128, 250)];

/// In-process table of reserved `/30` network addresses (`cand_net`), ensuring concurrent
/// TUN carriers in the same process never race to claim the same point-to-point subnet
/// before the kernel assigns the interface address.
static RESERVED_TUN_SUBNETS: Mutex<Option<HashSet<u32>>> = Mutex::new(None);

/// Reservation guard for an auto-allocated point-to-point `/30` IPv4 TUN subnet.
/// Dropping the guard releases the reservation back to the in-process pool.
#[derive(Debug)]
pub(super) struct TunSubnetGuard {
    net: u32,
    pub(super) tun_host: Ipv4Addr,
    pub(super) fake_peer: Ipv4Addr,
    pub(super) prefix_len: u8,
}

impl Drop for TunSubnetGuard {
    fn drop(&mut self) {
        if let Ok(mut reg) = RESERVED_TUN_SUBNETS.lock()
            && let Some(set) = reg.as_mut()
        {
            set.remove(&self.net);
        }
    }
}

/// Generate a collision-free Linux TUN interface name (`<= 15` bytes `IFNAMSIZ - 1`).
pub(super) fn default_tun_name(is_server: bool, pid: u32, seq_id: u16) -> String {
    let prefix = if is_server { "adtps" } else { "adtpc" };
    // Max length: 5 + 3 + 1 + 5 = 14 bytes (<= 15 IFNAMSIZ-1).
    format!("{prefix}{}_{}", pid % 1000, seq_id)
}

/// Generate a unique nf_tables table name for a TUN carrier instance.
pub(super) fn default_nft_table_name(
    is_server: bool,
    pid: u32,
    effective_port: u16,
    seq_id: u16,
) -> String {
    let role = if is_server { 's' } else { 'c' };
    format!("calibox_adtp_tun_{role}{pid}_{effective_port}_{seq_id}")
}

/// Resolve effective routing mark from per-carrier `BindOptions` or global process mark.
pub(super) fn effective_routing_mark(bind: &calibox_transport::net::BindOptions) -> Option<u32> {
    bind.routing_mark.filter(|&m| m != 0).or_else(|| {
        let m = calibox_transport::net::routing_mark();
        (m != 0).then_some(m)
    })
}

/// Probe the egress address used as SNAT fallback when kernel `nft_masq` is unavailable.
pub(super) fn probe_snat_fallback_ip(
    peer_hint: Option<SocketAddr>,
    bind: &calibox_transport::net::BindOptions,
    ipv6: bool,
) -> Option<IpAddr> {
    let any: IpAddr = if ipv6 {
        Ipv6Addr::new(0x2001, 0x4860, 0x4860, 0, 0, 0, 0, 0x8888).into()
    } else {
        Ipv4Addr::new(8, 8, 8, 8).into()
    };
    let probe_dst = peer_hint
        .filter(|peer| peer.is_ipv6() == ipv6 && !peer.ip().is_unspecified())
        .unwrap_or(SocketAddr::new(any, 80));
    let local_bind: IpAddr = if ipv6 {
        bind.ipv6.unwrap_or(Ipv6Addr::UNSPECIFIED).into()
    } else {
        bind.ipv4.unwrap_or(Ipv4Addr::UNSPECIFIED).into()
    };
    let local_bind = SocketAddr::new(local_bind, 0);
    std::net::UdpSocket::bind(local_bind)
        .and_then(|s| {
            let _ = calibox_transport::net::mark_with_bind(&s, bind);
            if let Some(ref iface) = bind.interface {
                let _ = calibox_transport::net::bind_interface(&s, iface);
            }
            s.connect(probe_dst)?;
            s.local_addr()
        })
        .ok()
        .map(|a| a.ip())
        .filter(|ip| !ip.is_unspecified())
}

/// A random `/126` of the unique local addresses (RFC 4193). With 40 random bits, nobody else
/// has it.
pub(super) fn random_point_to_point_v6_subnet() -> (Ipv6Addr, Ipv6Addr, u8) {
    let mut ip = [0; 16];
    rand::rngs::OsRng.fill_bytes(&mut ip[1..6]);
    ip[0] = 0xfd;
    let net = u128::from(Ipv6Addr::from(ip));
    ((net | 1).into(), (net | 2).into(), 126)
}

fn collect_host_used_v4_prefixes() -> Vec<(u32, u32)> {
    let routes = std::fs::read_to_string("/proc/net/route").unwrap_or_default();
    let mut used_prefixes: Vec<(u32, u32)> = Vec::new();
    for line in routes.lines().skip(1) {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() >= 8
            && let (Ok(dest_le), Ok(mask_le)) = (
                u32::from_str_radix(cols[1], 16),
                u32::from_str_radix(cols[7], 16),
            )
        {
            let dest = u32::from_be(dest_le);
            let mask = u32::from_be(mask_le);
            used_prefixes.push((dest & mask, mask));
        }
    }

    // SAFETY: getifaddrs allocates a linked list freed by freeifaddrs before returning.
    unsafe {
        let mut ifap: *mut libc::ifaddrs = std::ptr::null_mut();
        if libc::getifaddrs(&mut ifap) == 0 {
            let mut cur = ifap;
            while !cur.is_null() {
                let ifa = &*cur;
                if !ifa.ifa_addr.is_null()
                    && !ifa.ifa_netmask.is_null()
                    && (*ifa.ifa_addr).sa_family as i32 == libc::AF_INET
                    && (*ifa.ifa_netmask).sa_family as i32 == libc::AF_INET
                {
                    let sin_addr = &*(ifa.ifa_addr as *const libc::sockaddr_in);
                    let sin_mask = &*(ifa.ifa_netmask as *const libc::sockaddr_in);
                    let addr = u32::from_be(sin_addr.sin_addr.s_addr);
                    let mask = u32::from_be(sin_mask.sin_addr.s_addr);
                    if mask != 0 {
                        used_prefixes.push((addr & mask, mask));
                    }
                }
                cur = ifa.ifa_next;
            }
            libc::freeifaddrs(ifap);
        }
    }
    used_prefixes
}

/// Allocate a conflict-free point-to-point `/30` IPv4 subnet across multiple pools,
/// checking both host routes/interfaces and the in-process reservation table.
pub(super) fn allocate_point_to_point_v4_subnet(seed: u16) -> io::Result<TunSubnetGuard> {
    let used_prefixes = collect_host_used_v4_prefixes();
    allocate_point_to_point_v4_subnet_against(seed, &used_prefixes)
}

fn allocate_point_to_point_v4_subnet_against(
    seed: u16,
    used_prefixes: &[(u32, u32)],
) -> io::Result<TunSubnetGuard> {
    let cand_mask: u32 = !3u32;
    let mut reg = RESERVED_TUN_SUBNETS.lock().unwrap();
    let reserved = reg.get_or_insert_with(HashSet::new);

    for &(o1, o2, third_lo, third_hi) in SUBNET_POOLS {
        let third_count = usize::from(third_hi - third_lo) + 1;
        let pool_total = third_count * 64;
        let start = usize::from(seed) % pool_total;
        for step in 0..pool_total {
            let slot = (start + step) % pool_total;
            let third = third_lo + (slot / 64) as u8;
            let fourth_base = ((slot % 64) as u8) * 4;
            let tun_host = Ipv4Addr::new(o1, o2, third, fourth_base + 1);
            let fake_peer = Ipv4Addr::new(o1, o2, third, fourth_base + 2);
            let cand_u32 = u32::from(tun_host);
            let cand_net = cand_u32 & cand_mask;
            if reserved.contains(&cand_net) {
                continue;
            }
            let conflict = used_prefixes.iter().any(|&(net, mask)| {
                mask != 0 && ((cand_u32 & mask) == net || (net & cand_mask) == cand_net)
            });
            if !conflict {
                reserved.insert(cand_net);
                return Ok(TunSubnetGuard {
                    net: cand_net,
                    tun_host,
                    fake_peer,
                    prefix_len: 30,
                });
            }
        }
    }

    Err(io::Error::new(
        io::ErrorKind::AddrNotAvailable,
        "all /30 address pools (100.127/16, 198.18/16, 172.31/16) are exhausted; configure explicit tun-ip",
    ))
}

/// Write a sysctl and verify it took effect. Returns `false` (after a warning) when it did
/// not, e.g. without `CAP_NET_ADMIN` or on a read-only `/proc/sys`, so a carrier that will
/// not pass traffic is visible in the logs instead of failing silently.
pub(super) fn write_sysctl_checked(path: &str, value: &str) -> bool {
    if let Err(e) = std::fs::write(path, value) {
        tracing::warn!(path, value = value.trim(), error = %e, "failed to write sysctl");
        return false;
    }
    match std::fs::read_to_string(path) {
        Ok(cur) if cur.trim() == value.trim() => true,
        Ok(cur) => {
            tracing::warn!(
                path,
                wanted = value.trim(),
                actual = cur.trim(),
                "sysctl write did not take effect"
            );
            false
        }
        Err(e) => {
            tracing::warn!(path, error = %e, "failed to verify sysctl");
            false
        }
    }
}

struct SysctlOverride {
    original: String,
    ours: String,
    holders: usize,
}

/// Host-global sysctls changed by live TUN carriers in this process, reference counted so
/// the original value is restored when the last carrier that needed the change goes away.
static GLOBAL_SYSCTL_OVERRIDES: Mutex<Option<HashMap<String, SysctlOverride>>> = Mutex::new(None);

/// Holds this carrier's share of the host-global sysctl overrides; restores them on drop.
#[derive(Default)]
pub(super) struct GlobalSysctlGuard {
    paths: Vec<String>,
}

impl GlobalSysctlGuard {
    /// Whether a carrier of this process has changed `path`.
    fn holds(&self, path: &str) -> bool {
        let reg = GLOBAL_SYSCTL_OVERRIDES.lock().unwrap();
        reg.as_ref().is_some_and(|reg| reg.contains_key(path))
    }

    /// Set a host-global sysctl to `value`, remembering the previous value for restore.
    /// Values that already match and were not set by us are left alone (and never restored).
    pub(super) fn set(&mut self, path: &str, value: &str) -> bool {
        let mut reg = GLOBAL_SYSCTL_OVERRIDES.lock().unwrap();
        let reg = reg.get_or_insert_with(HashMap::new);
        if let Some(ov) = reg.get_mut(path) {
            ov.holders += 1;
            self.paths.push(path.to_string());
            return true;
        }
        let original = match std::fs::read_to_string(path) {
            Ok(v) => v,
            Err(e) => {
                tracing::warn!(path, error = %e, "failed to read sysctl");
                return false;
            }
        };
        if original.trim() == value.trim() {
            return true;
        }
        if !write_sysctl_checked(path, value) {
            return false;
        }
        reg.insert(
            path.to_string(),
            SysctlOverride {
                original,
                ours: value.to_string(),
                holders: 1,
            },
        );
        self.paths.push(path.to_string());
        true
    }
}

/// Lets the kernel forward IPv6. A router ignores the announcements of other routers unless
/// `accept_ra` is 2, and a host that has its default route from them would lose it.
pub(super) fn forward_ipv6(guard: &mut GlobalSysctlGuard) {
    let conf = std::path::Path::new("/proc/sys/net/ipv6/conf");
    for interface in std::fs::read_dir(conf).into_iter().flatten().flatten() {
        let path = interface.path().join("accept_ra");
        // An interface that another carrier has changed is held by this one, too.
        let Some(path) = path.to_str() else { continue };
        if guard.holds(path) || std::fs::read_to_string(path).is_ok_and(|now| now.trim() == "1") {
            guard.set(path, "2\n");
        }
    }
    guard.set("/proc/sys/net/ipv6/conf/all/forwarding", "1\n");
}

impl Drop for GlobalSysctlGuard {
    fn drop(&mut self) {
        let Ok(mut reg) = GLOBAL_SYSCTL_OVERRIDES.lock() else {
            return;
        };
        let Some(reg) = reg.as_mut() else {
            return;
        };
        for path in self.paths.drain(..) {
            let Some(ov) = reg.get_mut(&path) else {
                continue;
            };
            ov.holders = ov.holders.saturating_sub(1);
            if ov.holders > 0 {
                continue;
            }
            let ov = reg.remove(&path).unwrap();
            // Only undo our own value: if something else changed it since, leave it alone.
            match std::fs::read_to_string(&path) {
                Ok(cur) if cur.trim() == ov.ours.trim() => {
                    if let Err(e) = std::fs::write(&path, &ov.original) {
                        tracing::warn!(path, error = %e, "failed to restore sysctl");
                    }
                }
                _ => {}
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cidr(ip: Ipv4Addr, prefix: u8) -> (u32, u32) {
        let mask = if prefix == 0 {
            0
        } else {
            !0u32 << (32 - prefix)
        };
        (u32::from(ip) & mask, mask)
    }

    #[test]
    fn ipv6_subnets_are_random_unique_local_ones() {
        let (host, peer, prefix) = random_point_to_point_v6_subnet();
        assert!(host.is_unique_local() && prefix == 126);
        assert_eq!(u128::from(host) + 1, u128::from(peer));
        assert_ne!(random_point_to_point_v6_subnet().0, host);
    }

    #[test]
    fn default_server_tun_name_is_unique_and_fits_ifnamsiz() {
        let a = default_tun_name(true, 999_999, 65_535);
        let b = default_tun_name(true, 999_999, 65_534);
        assert_ne!(a, b);
        assert!(a.len() <= 15, "tun_name '{}' exceeds IFNAMSIZ-1 (15)", a);
        assert!(b.len() <= 15, "tun_name '{}' exceeds IFNAMSIZ-1 (15)", b);

        let ta = default_nft_table_name(true, 1234, 443, 1);
        let tb = default_nft_table_name(true, 1234, 443, 2);
        assert_ne!(ta, tb);
    }

    #[test]
    fn subnet_allocator_falls_back_across_pools_and_releases_on_drop() {
        // 1) When 100.64.0.0/10 is occupied, allocator falls back cleanly to 198.18.x.x.
        let cgnat_occupied = vec![cidr(Ipv4Addr::new(100, 64, 0, 0), 10)];
        let g1 = allocate_point_to_point_v4_subnet_against(7, &cgnat_occupied).unwrap();
        assert_eq!(g1.tun_host.octets()[0], 198);
        assert_eq!(g1.tun_host.octets()[1], 18);
        assert_eq!(g1.prefix_len, 30);

        // Concurrent allocation with the same seed gets a distinct subnet while g1 is held.
        let g2 = allocate_point_to_point_v4_subnet_against(7, &cgnat_occupied).unwrap();
        assert_ne!(g1.net, g2.net);

        // Dropping g1 releases its reservation so the same seed can re-acquire g1's subnet.
        let released_host = g1.tun_host;
        drop(g1);
        let g3 = allocate_point_to_point_v4_subnet_against(7, &cgnat_occupied).unwrap();
        assert_eq!(g3.tun_host, released_host);
        drop(g2);
        drop(g3);

        // 2) When both 100.64.0.0/10 and 198.18.0.0/15 are occupied, falls back to 172.31.x.x.
        let two_occupied = vec![
            cidr(Ipv4Addr::new(100, 64, 0, 0), 10),
            cidr(Ipv4Addr::new(198, 18, 0, 0), 15),
        ];
        let g4 = allocate_point_to_point_v4_subnet_against(7, &two_occupied).unwrap();
        assert_eq!(g4.tun_host.octets()[0], 172);
        assert_eq!(g4.tun_host.octets()[1], 31);
        drop(g4);

        // 3) When all three pools are occupied, returns Err instead of colliding fallback.
        let all_occupied = vec![
            cidr(Ipv4Addr::new(100, 64, 0, 0), 10),
            cidr(Ipv4Addr::new(198, 18, 0, 0), 15),
            cidr(Ipv4Addr::new(172, 16, 0, 0), 12),
        ];
        let err = allocate_point_to_point_v4_subnet_against(7, &all_occupied).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::AddrNotAvailable);
    }

    #[test]
    fn global_sysctl_guard_restores_original_and_reports_failures() {
        let dir = std::env::temp_dir().join(format!("calibox-sysctl-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("ip_forward");
        let path_str = path.to_str().unwrap();
        std::fs::write(&path, "0\n").unwrap();

        let mut a = GlobalSysctlGuard::default();
        let mut b = GlobalSysctlGuard::default();
        assert!(a.set(path_str, "1\n"));
        assert!(b.set(path_str, "1\n"));
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "1\n");
        drop(a);
        // Still needed by `b`.
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "1\n");
        drop(b);
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "0\n");

        // A value that was already as wanted is not ours to restore.
        std::fs::write(&path, "1\n").unwrap();
        let mut c = GlobalSysctlGuard::default();
        assert!(c.set(path_str, "1\n"));
        drop(c);
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "1\n");

        // A value changed by someone else in the meantime is left alone.
        std::fs::write(&path, "0\n").unwrap();
        let mut d = GlobalSysctlGuard::default();
        assert!(d.set(path_str, "1\n"));
        std::fs::write(&path, "2\n").unwrap();
        drop(d);
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "2\n");

        // Failures are reported instead of being swallowed.
        let missing = dir.join("no-such-dir").join("knob");
        let mut e = GlobalSysctlGuard::default();
        assert!(!e.set(missing.to_str().unwrap(), "1\n"));
        assert!(!write_sysctl_checked(missing.to_str().unwrap(), "1\n"));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
