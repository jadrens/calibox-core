//! Pure-kernel Linux/Android `auto-redirect`: native `NETLINK_NETFILTER` (`nf_tables`)
//! TCP transparent redirection + live `NETLINK_ROUTE` topology change monitoring.
//! Zero reliance on `nft`, `iptables`, `ip6tables`, or `ip` CLI binaries.

use std::{
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6},
    os::fd::AsRawFd,
    sync::Arc,
    time::Duration,
};

use anyhow::{Context, Result};
use ipnet::IpNet;
use socket2::{Domain, Protocol, Socket, Type};
use tokio::{
    net::{TcpListener, TcpStream},
    task::JoinSet,
};
use tracing::debug;

use crate::{
    Config, effective_auto_redirect_marks,
    netlink::{NetlinkRoute, RT_TABLE_MAIN, open_route_monitor, resolve_table_id},
    nft::{NftParams, NftSession},
    routes::parse_uid_ranges,
    stack::Dispatcher,
    tun_dns_peers,
};

const NFT_TABLE: &str = "calibox_auto_redirect";
// Linux netfilter SO_ORIGINAL_DST / IP6T_SO_ORIGINAL_DST are both 80.
const SO_ORIGINAL_DST: libc::c_int = 80;

pub(crate) struct Redirect {
    v4: Option<TcpListener>,
    v6: Option<TcpListener>,
    port_v4: Option<u16>,
    port_v6: Option<u16>,
    dns_v4: Option<Ipv4Addr>,
    dns_v6: Option<Ipv6Addr>,
    mark_v4: bool,
    mark_v6: bool,
    routing_mark: (u32, Option<u32>),
    input_mark: (u32, Option<u32>),
    explicit_excluded_nets: Vec<IpNet>,
    config: Config,
    config_addrs: Vec<IpAddr>,
    uid_ranges: Vec<(u32, u32)>,
    current_exclusions: Vec<IpNet>,
    nft: NftSession,
}

fn bind_listener(is_v6: bool) -> Result<TcpListener> {
    let domain = if is_v6 { Domain::IPV6 } else { Domain::IPV4 };
    let socket = Socket::new(domain, Type::STREAM, Some(Protocol::TCP))?;
    socket.set_reuse_address(true)?;
    if is_v6 {
        socket.set_only_v6(true)?;
    }
    socket.set_nonblocking(true)?;
    // Bind unspecified so both `output` redir (127.0.0.1 / ::1) and `prerouting` redir
    // (rewritten to the ingress TUN or bridge interface address) reach this listener.
    // Direct un-redirected connections are dropped via `target == local` in `serve`.
    let addr: SocketAddr = if is_v6 {
        SocketAddr::V6(SocketAddrV6::new(Ipv6Addr::UNSPECIFIED, 0, 0, 0))
    } else {
        SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0))
    };
    socket.bind(&addr.into())?;
    socket.listen(1024)?;
    Ok(TcpListener::from_std(socket.into())?)
}

fn original_dst(stream: &TcpStream) -> io::Result<SocketAddr> {
    let fd = stream.as_raw_fd();
    let local = stream.local_addr()?;
    if local.is_ipv4() {
        let mut sin: libc::sockaddr_in = unsafe { std::mem::zeroed() };
        let mut len = std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t;
        // SAFETY: fd is open and sin/len match sockaddr_in.
        let rc = unsafe {
            libc::getsockopt(
                fd,
                libc::SOL_IP,
                SO_ORIGINAL_DST,
                (&mut sin as *mut libc::sockaddr_in).cast(),
                &mut len,
            )
        };
        if rc < 0 {
            return Err(io::Error::last_os_error());
        }
        let ip = Ipv4Addr::from(u32::from_be(sin.sin_addr.s_addr));
        let port = u16::from_be(sin.sin_port);
        Ok(SocketAddr::V4(SocketAddrV4::new(ip, port)))
    } else {
        let mut sin6: libc::sockaddr_in6 = unsafe { std::mem::zeroed() };
        let mut len = std::mem::size_of::<libc::sockaddr_in6>() as libc::socklen_t;
        // SAFETY: fd is open and sin6/len match sockaddr_in6.
        let rc = unsafe {
            libc::getsockopt(
                fd,
                libc::SOL_IPV6,
                SO_ORIGINAL_DST,
                (&mut sin6 as *mut libc::sockaddr_in6).cast(),
                &mut len,
            )
        };
        if rc < 0 {
            return Err(io::Error::last_os_error());
        }
        let ip = Ipv6Addr::from(sin6.sin6_addr.s6_addr);
        let port = u16::from_be(sin6.sin6_port);
        Ok(SocketAddr::V6(SocketAddrV6::new(
            ip,
            port,
            sin6.sin6_flowinfo,
            sin6.sin6_scope_id,
        )))
    }
}

fn is_covered_by_reserved(net: IpNet) -> bool {
    let reserved: &[&str] = if net.addr().is_ipv6() {
        &["::1/128", "fe80::/10", "ff00::/8"]
    } else {
        &[
            "127.0.0.0/8",
            "169.254.0.0/16",
            "224.0.0.0/4",
            "255.255.255.255/32",
        ]
    };
    reserved
        .iter()
        .filter_map(|cidr| cidr.parse::<IpNet>().ok())
        .any(|r| r.contains(&net))
}

fn push_if_not_covered(excluded: &mut Vec<IpNet>, net: IpNet) {
    if is_covered_by_reserved(net) {
        return;
    }
    if excluded.iter().any(|existing| {
        existing.addr().is_ipv6() == net.addr().is_ipv6() && existing.contains(&net)
    }) {
        return;
    }
    excluded.push(net);
}

fn route_tables_to_scan() -> Vec<u32> {
    let mut tables = vec![RT_TABLE_MAIN];
    if cfg!(target_os = "android")
        && let Ok(id) = resolve_table_id("local_network")
    {
        tables.push(id);
    }
    tables
}

/// Whether a failed route lookup aborts the computation or only loses its
/// contribution.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum RouteLookup {
    /// Startup: run with whatever could be discovered (and say so).
    BestEffort,
    /// Refresh: a failed lookup must not be mistaken for "no local routes",
    /// which would drop exclusions that are still needed.
    Required,
}

fn lookup_routes(
    mode: RouteLookup,
    what: &str,
    lookup: impl FnOnce() -> io::Result<Vec<IpNet>>,
) -> Result<Vec<IpNet>> {
    match lookup() {
        Ok(nets) => Ok(nets),
        Err(error) if mode == RouteLookup::BestEffort => {
            tracing::warn!(%error, what, "netlink route lookup failed; auto-redirect exclusions may be incomplete");
            Ok(Vec::new())
        }
        Err(error) => Err(error).with_context(|| format!("netlink lookup of {what} failed")),
    }
}

fn compute_exclusion_sets(
    config: &Config,
    config_addrs: &[IpAddr],
    need_v4: bool,
    need_v6: bool,
    mode: RouteLookup,
) -> Result<(Vec<IpNet>, Vec<IpNet>)> {
    let mut with_fib = config
        .route_exclude_address
        .iter()
        .map(|s| s.parse::<IpNet>())
        .collect::<Result<Vec<_>, _>>()?;

    let nl = match NetlinkRoute::open() {
        Ok(nl) => Some(nl),
        Err(error) if mode == RouteLookup::BestEffort => {
            tracing::warn!(%error, "cannot open netlink; auto-redirect exclusions limited to configured addresses");
            None
        }
        Err(error) => return Err(error).context("cannot open netlink for route lookup"),
    };

    if let Some(nl) = &nl
        && !config.auto_route_lan
    {
        let tables = route_tables_to_scan();
        for (needed, ipv6) in [(need_v4, false), (need_v6, true)] {
            if !needed {
                continue;
            }
            let nets = lookup_routes(mode, "local routes", || {
                nl.discover_local_routes(&config.device, ipv6, &tables, &config.fake_ip_ranges)
            })?;
            for net in nets {
                push_if_not_covered(&mut with_fib, net);
            }
        }
    }

    let mut without_fib = with_fib.clone();
    if let Some(nl) = &nl {
        for (needed, ipv6) in [(need_v4, false), (need_v6, true)] {
            if !needed {
                continue;
            }
            let nets = lookup_routes(mode, "local table addresses", || {
                nl.discover_local_table_addresses(ipv6)
            })?;
            for net in nets {
                push_if_not_covered(&mut without_fib, net);
            }
        }
    }
    for &ip in config_addrs {
        if (ip.is_ipv4() && need_v4) || (ip.is_ipv6() && need_v6) {
            push_if_not_covered(&mut without_fib, IpNet::from(ip));
        }
    }
    Ok((with_fib, without_fib))
}

/// Drains pending route events. Returns true when a refresh is due: either an
/// event arrived or the kernel reports that it dropped some (`ENOBUFS`).
pub(crate) fn drain_netlink_events(fd: RawFd) -> bool {
    let mut buf = [0u8; 8192];
    let mut any = false;
    loop {
        // SAFETY: fd is non-blocking and buf is valid writable stack storage.
        let n = unsafe { libc::recv(fd, buf.as_mut_ptr().cast(), buf.len(), libc::MSG_DONTWAIT) };
        if n > 0 {
            any = true;
            continue;
        }
        if n < 0 {
            match io::Error::last_os_error().raw_os_error() {
                Some(libc::EINTR) => continue,
                // Receive buffer overflowed: events were lost, so assume a change.
                Some(libc::ENOBUFS) => {
                    any = true;
                    continue;
                }
                _ => {}
            }
        }
        break;
    }
    any
}

use std::os::fd::RawFd;

const REFRESH_RETRY_MIN: Duration = Duration::from_secs(1);
const REFRESH_RETRY_MAX: Duration = Duration::from_secs(30);

fn is_nft_kernel_unsupported(err: &io::Error) -> bool {
    if matches!(
        err.kind(),
        io::ErrorKind::AddrInUse | io::ErrorKind::PermissionDenied
    ) {
        return false;
    }
    matches!(
        err.raw_os_error(),
        Some(
            libc::ENOENT
                | libc::EOPNOTSUPP
                | libc::EPROTONOSUPPORT
                | libc::EAFNOSUPPORT
                | libc::ENOSYS
                | libc::ENODEV
                | libc::EINVAL
        )
    )
}

impl Redirect {
    fn nft_params(&self) -> NftParams<'_> {
        NftParams {
            routing_mark: self.routing_mark,
            input_mark: self.input_mark,
            port_v4: self.port_v4,
            port_v6: self.port_v6,
            dns_v4: self.dns_v4,
            dns_v6: self.dns_v6,
            mark_v4: self.mark_v4,
            mark_v6: self.mark_v6,
            tun_device: &self.config.device,
            allow_lan: self.config.allow_lan,
            include_interfaces: &self.config.linux.include_interface,
            exclude_interfaces: &self.config.linux.exclude_interface,
            explicit_excluded_nets: &self.explicit_excluded_nets,
            uid_ranges: &self.uid_ranges,
        }
    }

    pub(crate) fn install(config: &Config) -> Result<Option<Self>> {
        if !config.linux.auto_redirect {
            return Ok(None);
        }
        let address_nets = config.validated_nets()?;
        let addresses: Vec<IpAddr> = address_nets.iter().map(|net| net.addr()).collect();
        if !config.auto_route && addresses.is_empty() {
            tracing::warn!(
                device = %config.device,
                "TUN addresses is empty with auto-route disabled; auto-redirect UDP/ICMP MarkMode and DNS DNAT require TUN addresses (only TCP redirect is active)"
            );
        }
        let mark_v4 = addresses.iter().any(|ip| ip.is_ipv4());
        let mark_v6 = addresses.iter().any(|ip| ip.is_ipv6());
        let need_v4 = addresses.is_empty() || mark_v4;
        let v4 = if need_v4 {
            Some(bind_listener(false).context("bind IPv4 auto-redirect listener")?)
        } else {
            None
        };
        let v6 = if mark_v6 {
            Some(bind_listener(true).context("bind IPv6 auto-redirect listener")?)
        } else if addresses.is_empty() {
            // Nothing says that this host has IPv6.
            bind_listener(true)
                .inspect_err(|error| {
                    tracing::warn!(%error, "IPv6 is unavailable; auto-redirect covers only IPv4");
                })
                .ok()
        } else {
            None
        };
        let need_v6 = v6.is_some();
        let port_v4 = v4
            .as_ref()
            .map(|l| l.local_addr())
            .transpose()?
            .map(|a| a.port());
        let port_v6 = v6
            .as_ref()
            .map(|l| l.local_addr())
            .transpose()?
            .map(|a| a.port());

        let explicit_excluded_nets = config
            .route_exclude_address
            .iter()
            .map(|s| s.parse::<IpNet>())
            .collect::<Result<Vec<_>, _>>()?;
        let (dns_v4, dns_v6) = if config.dns_hijack {
            let peers = tun_dns_peers(&address_nets, &explicit_excluded_nets);
            let v4 = peers.iter().find_map(|ip| match ip {
                IpAddr::V4(v) => Some(*v),
                IpAddr::V6(_) => None,
            });
            let v6 = peers.iter().find_map(|ip| match ip {
                IpAddr::V4(_) => None,
                IpAddr::V6(v) => Some(*v),
            });
            (v4, v6)
        } else {
            (None, None)
        };
        let (routing_mark, input_mark) = effective_auto_redirect_marks(
            config.linux.routing_mark,
            config.linux.auto_redirect_input_mark,
            cfg!(target_os = "android"),
        );

        let (excluded_with_fib, excluded_without_fib) = compute_exclusion_sets(
            config,
            &addresses,
            need_v4,
            need_v6,
            RouteLookup::BestEffort,
        )?;
        let uid_ranges = parse_uid_ranges(config)?;

        let params = NftParams {
            routing_mark,
            input_mark,
            port_v4,
            port_v6,
            dns_v4,
            dns_v6,
            mark_v4,
            mark_v6,
            tun_device: &config.device,
            allow_lan: config.allow_lan,
            include_interfaces: &config.linux.include_interface,
            exclude_interfaces: &config.linux.exclude_interface,
            explicit_excluded_nets: &explicit_excluded_nets,
            uid_ranges: &uid_ranges,
        };

        let nft = match NftSession::install(
            NFT_TABLE,
            &params,
            &excluded_with_fib,
            &excluded_without_fib,
            config.auto_route,
        ) {
            Ok(nft) => nft,
            Err(err) if config.auto_route && is_nft_kernel_unsupported(&err) => {
                tracing::warn!(
                    %err,
                    "kernel lacks nf_tables auto-redirect support; continuing with auto-route TUN stack"
                );
                return Ok(None);
            }
            Err(err) => {
                return Err(err)
                    .context("install kernel nf_tables auto-redirect rules via netlink");
            }
        };

        let current_exclusions = if nft.uses_fib() {
            excluded_with_fib
        } else {
            excluded_without_fib
        };

        tracing::info!(
            ?port_v4,
            ?port_v6,
            ?dns_v4,
            ?dns_v6,
            mark_mode = nft.uses_mark_mode(),
            "TUN auto-redirect installed natively via netlink"
        );
        Ok(Some(Self {
            v4,
            v6,
            port_v4,
            port_v6,
            dns_v4,
            dns_v6,
            mark_v4,
            mark_v6,
            routing_mark,
            input_mark,
            explicit_excluded_nets,
            config: config.clone(),
            config_addrs: addresses,
            uid_ranges,
            current_exclusions,
            nft,
        }))
    }

    /// Returns false when the refresh could not be done and should be retried.
    /// The installed exclusions are left untouched in that case.
    fn maybe_refresh_routes(&mut self) -> bool {
        let need_v4 = self.port_v4.is_some();
        let need_v6 = self.port_v6.is_some();
        let (with_fib, without_fib) = match compute_exclusion_sets(
            &self.config,
            &self.config_addrs,
            need_v4,
            need_v6,
            RouteLookup::Required,
        ) {
            Ok(sets) => sets,
            Err(error) => {
                tracing::warn!(error = %format!("{error:#}"), "cannot refresh auto-redirect exclusions; keeping the current set");
                return false;
            }
        };
        let next = if self.nft.uses_fib() {
            with_fib
        } else {
            without_fib
        };
        if next == self.current_exclusions {
            return true;
        }
        let params = self.nft_params();
        match self.nft.refresh(&params, &next) {
            Ok(()) => {
                debug!(
                    count = next.len(),
                    "refreshed nf_tables auto-redirect local route exclusions after network change"
                );
                self.current_exclusions = next;
                true
            }
            Err(error) => {
                tracing::warn!(%error, "failed to refresh nf_tables auto-redirect exclusions");
                false
            }
        }
    }

    pub(crate) async fn serve(mut self, dispatcher: Arc<Dispatcher>) -> Result<()> {
        let mut tasks = JoinSet::new();
        let monitor = match open_route_monitor() {
            Ok(monitor) => Some(monitor),
            Err(error) => {
                tracing::warn!(%error, "cannot watch route changes; auto-redirect exclusions will not follow network changes");
                None
            }
        };
        let mut refresh_deadline: Option<tokio::time::Instant> = None;
        let mut retry_delay = REFRESH_RETRY_MIN;

        loop {
            let (stream, source) = tokio::select! {
                Some(res) = tasks.join_next() => {
                    if let Ok(Err(error)) = res {
                        debug!(%error, "auto-redirect TCP connection failed");
                    }
                    continue;
                }
                _ = async {
                    match refresh_deadline {
                        Some(deadline) => tokio::time::sleep_until(deadline).await,
                        None => std::future::pending().await,
                    }
                } => {
                    refresh_deadline = None;
                    if self.maybe_refresh_routes() {
                        retry_delay = REFRESH_RETRY_MIN;
                    } else {
                        refresh_deadline = Some(tokio::time::Instant::now() + retry_delay);
                        retry_delay = (retry_delay * 2).min(REFRESH_RETRY_MAX);
                    }
                    continue;
                }
                guard = async {
                    match &monitor {
                        Some(m) => m.readable().await,
                        None => std::future::pending().await,
                    }
                } => {
                    if let Ok(mut ready) = guard {
                        let changed = drain_netlink_events(ready.get_inner().as_raw_fd());
                        ready.clear_ready();
                        if changed && refresh_deadline.is_none() {
                            refresh_deadline = Some(tokio::time::Instant::now() + Duration::from_millis(200));
                        }
                    }
                    continue;
                }
                res = async {
                    match &self.v4 {
                        Some(l) => calibox_transport::net::accept(l).await,
                        None => std::future::pending().await,
                    }
                } => match res {
                    Ok(conn) => conn,
                    Err(error) => {
                        debug!(%error, "auto-redirect IPv4 accept failed");
                        continue;
                    }
                },
                res = async {
                    match &self.v6 {
                        Some(l) => calibox_transport::net::accept(l).await,
                        None => std::future::pending().await,
                    }
                } => match res {
                    Ok(conn) => conn,
                    Err(error) => {
                        debug!(%error, "auto-redirect IPv6 accept failed");
                        continue;
                    }
                },
            };
            let Some(slot) = dispatcher.reserve_tcp() else {
                continue;
            };
            let target = match original_dst(&stream) {
                Ok(addr) => addr,
                Err(error) => {
                    debug!(%source, %error, "failed to read SO_ORIGINAL_DST");
                    continue;
                }
            };
            let local = match stream.local_addr() {
                Ok(addr) => addr,
                Err(error) => {
                    debug!(%source, %error, "failed to read redirected socket local_addr");
                    continue;
                }
            };
            if target == local {
                // Direct connection to the redirect listener itself; avoid loop.
                continue;
            }
            let dispatcher = dispatcher.clone();
            tasks.spawn(async move {
                dispatcher
                    .tcp_direct(slot, stream, source, target, None)
                    .await
            });
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::netlink::nets_overlap;

    #[test]
    fn failed_route_lookup_is_an_error_on_refresh_but_not_at_startup() {
        let fail = || Err(io::Error::from_raw_os_error(libc::ENOBUFS));
        assert!(lookup_routes(RouteLookup::Required, "local routes", fail).is_err());
        assert!(
            lookup_routes(RouteLookup::BestEffort, "local routes", fail)
                .unwrap()
                .is_empty()
        );
        let net: IpNet = "192.168.1.0/24".parse().unwrap();
        assert_eq!(
            lookup_routes(RouteLookup::Required, "local routes", || Ok(vec![net])).unwrap(),
            [net]
        );
    }

    #[test]
    fn overflowed_route_monitor_counts_as_a_change() {
        // SAFETY: plain socket creation; the fd is owned and closed below.
        let fd = unsafe {
            libc::socket(
                libc::AF_NETLINK,
                libc::SOCK_RAW | libc::SOCK_CLOEXEC,
                libc::NETLINK_ROUTE,
            )
        };
        assert!(fd >= 0);
        let fd = unsafe { <std::os::fd::OwnedFd as std::os::fd::FromRawFd>::from_raw_fd(fd) };
        let raw = std::os::fd::AsRawFd::as_raw_fd(&fd);
        assert!(!drain_netlink_events(raw), "idle socket has no events");

        // Shrink the receive buffer, then let dump replies overflow it unread.
        let size: libc::c_int = 1;
        // SAFETY: valid fd and option storage.
        unsafe {
            libc::setsockopt(
                raw,
                libc::SOL_SOCKET,
                libc::SO_RCVBUF,
                (&size as *const libc::c_int).cast(),
                4,
            );
        }
        let mut req = [0u8; 28];
        req[0..4].copy_from_slice(&28u32.to_ne_bytes());
        req[4..6].copy_from_slice(&26u16.to_ne_bytes()); // RTM_GETROUTE
        req[6..8].copy_from_slice(&0x301u16.to_ne_bytes()); // NLM_F_REQUEST | NLM_F_DUMP
        req[16] = libc::AF_INET as u8;
        let mut overflowed = false;
        for seq in 1u32..200 {
            req[8..12].copy_from_slice(&seq.to_ne_bytes());
            // SAFETY: valid fd and request buffer.
            unsafe { libc::send(raw, req.as_ptr().cast(), req.len(), 0) };
            let mut probe = [0u8; 1];
            // SAFETY: valid fd and buffer; MSG_PEEK leaves the queue intact.
            let n = unsafe {
                libc::recv(
                    raw,
                    probe.as_mut_ptr().cast(),
                    1,
                    libc::MSG_DONTWAIT | libc::MSG_PEEK,
                )
            };
            if n < 0 && io::Error::last_os_error().raw_os_error() == Some(libc::ENOBUFS) {
                overflowed = true;
                break;
            }
        }
        if !overflowed {
            let in_ci = std::env::var_os("CI").is_some_and(|v| {
                let s = v.to_string_lossy();
                let t = s.trim();
                !t.is_empty() && t != "0" && !t.eq_ignore_ascii_case("false")
            });
            assert!(
                !in_ci,
                "could not provoke ENOBUFS on this kernel; silent skip is forbidden when CI is set"
            );
            eprintln!("could not provoke ENOBUFS on this kernel; skipping");
            return;
        }
        // Peeking consumed the pending error; provoke it again for the real call.
        for seq in 200u32..400 {
            req[8..12].copy_from_slice(&seq.to_ne_bytes());
            // SAFETY: valid fd and request buffer.
            unsafe { libc::send(raw, req.as_ptr().cast(), req.len(), 0) };
        }
        assert!(drain_netlink_events(raw));
    }

    #[test]
    fn push_if_not_covered_deduplicates_and_skips_reserved() {
        let mut excl = Vec::new();
        push_if_not_covered(&mut excl, "127.0.0.1/32".parse().unwrap());
        push_if_not_covered(&mut excl, "fe80::1/128".parse().unwrap());
        assert!(excl.is_empty());

        push_if_not_covered(&mut excl, "172.17.0.0/16".parse().unwrap());
        push_if_not_covered(&mut excl, "172.17.20.101/32".parse().unwrap());
        assert_eq!(excl, vec!["172.17.0.0/16".parse::<IpNet>().unwrap()]);

        push_if_not_covered(&mut excl, "fd7a:3c91:8b42:1::/64".parse().unwrap());
        assert_eq!(excl.len(), 2);
    }

    #[test]
    fn configured_fake_ip_ranges_overlap_check_matches_custom_28_slash_8() {
        let custom_v4: IpNet = "28.0.0.0/8".parse().unwrap();
        let custom_v6: IpNet = "3e00:7a3c:91d2::/48".parse().unwrap();
        assert!(nets_overlap(custom_v4, "28.31.18.0/24".parse().unwrap()));
        assert!(!nets_overlap(custom_v4, "192.168.1.0/24".parse().unwrap()));
        assert!(nets_overlap(
            custom_v6,
            "3e00:7a3c:91d2:1::/64".parse().unwrap()
        ));
    }

    #[test]
    fn detects_unsupported_nft_kernel_errors() {
        for code in [
            libc::ENOENT,
            libc::EOPNOTSUPP,
            libc::EPROTONOSUPPORT,
            libc::EAFNOSUPPORT,
            libc::ENOSYS,
            libc::ENODEV,
            libc::EINVAL,
        ] {
            let err = io::Error::from_raw_os_error(code);
            assert!(
                is_nft_kernel_unsupported(&err),
                "expected errno {code} to be treated as unsupported"
            );
        }

        for err in [
            io::Error::new(io::ErrorKind::AddrInUse, "already owned"),
            io::Error::new(io::ErrorKind::PermissionDenied, "denied"),
            io::Error::from_raw_os_error(libc::EPERM),
            io::Error::from_raw_os_error(libc::EACCES),
            io::Error::from_raw_os_error(libc::EBUSY),
        ] {
            assert!(
                !is_nft_kernel_unsupported(&err),
                "expected error {err:?} not to be treated as unsupported"
            );
        }
    }
}
