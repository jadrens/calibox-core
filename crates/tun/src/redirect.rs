//! Linux auto-redirect: nftables (with iptables fallback) TCP transparent redirection.
use std::{
    io::{self, Write},
    net::{Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6},
    os::fd::AsRawFd,
    process::{Command, Stdio},
    sync::Arc,
};

use anyhow::{Context, Result, ensure};
use ipnet::IpNet;
use socket2::{Domain, Protocol, Socket, Type};
use tokio::{
    net::{TcpListener, TcpStream},
    task::JoinSet,
};
use tracing::debug;

use crate::{Config, routes::parse_uid_ranges, stack::Dispatcher};

const NFT_TABLE: &str = "calibox_auto_redirect";
const IPT_CHAIN_OUT: &str = "CALIBOX_REDIRECT_OUT";
const IPT_CHAIN_PRE: &str = "CALIBOX_REDIRECT_PRE";
// Linux netfilter SO_ORIGINAL_DST / IP6T_SO_ORIGINAL_DST are both 80.
const SO_ORIGINAL_DST: libc::c_int = 80;

enum FirewallGuard {
    Nft,
    Iptables { undo: Vec<(String, Vec<String>)> },
}

impl Drop for FirewallGuard {
    fn drop(&mut self) {
        match self {
            Self::Nft => {
                let _ = Command::new("nft")
                    .args(["delete", "table", "inet", NFT_TABLE])
                    .output();
            }
            Self::Iptables { undo } => {
                for (bin, args) in undo.iter().rev() {
                    if let Err(error) = run_cmd(bin, args) {
                        tracing::warn!(%error, "auto-redirect iptables cleanup failed");
                    }
                }
            }
        }
    }
}

pub(crate) struct Redirect {
    v4: Option<TcpListener>,
    v6: Option<TcpListener>,
    _guard: FirewallGuard,
}

fn bind_listener(is_v6: bool) -> Result<TcpListener> {
    let domain = if is_v6 { Domain::IPV6 } else { Domain::IPV4 };
    let socket = Socket::new(domain, Type::STREAM, Some(Protocol::TCP))?;
    socket.set_reuse_address(true)?;
    if is_v6 {
        socket.set_only_v6(true)?;
    }
    socket.set_nonblocking(true)?;
    let addr: SocketAddr = if is_v6 {
        SocketAddr::V6(SocketAddrV6::new(Ipv6Addr::UNSPECIFIED, 0, 0, 0))
    } else {
        SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0))
    };
    socket.bind(&addr.into())?;
    socket.listen(1024)?;
    Ok(TcpListener::from_std(socket.into())?)
}

fn run_cmd(bin: &str, args: &[String]) -> Result<()> {
    let output = Command::new(bin)
        .args(args)
        .output()
        .with_context(|| format!("failed to execute {bin}"))?;
    ensure!(
        output.status.success(),
        "{bin} {} failed: {}",
        args.join(" "),
        String::from_utf8_lossy(&output.stderr).trim()
    );
    Ok(())
}

fn run_nft_script(script: &str) -> Result<()> {
    let mut child = Command::new("nft")
        .args(["-f", "-"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .context("failed to execute nft")?;
    if let Some(mut stdin) = child.stdin.take() {
        stdin.write_all(script.as_bytes())?;
    }
    let output = child.wait_with_output()?;
    ensure!(
        output.status.success(),
        "nft failed: {}",
        String::from_utf8_lossy(&output.stderr).trim()
    );
    Ok(())
}

fn build_nft_script(
    config: &Config,
    port_v4: Option<u16>,
    port_v6: Option<u16>,
    excluded: &[IpNet],
    uid_ranges: &[(u32, u32)],
) -> String {
    let mut s = String::new();
    s.push_str(&format!("table inet {NFT_TABLE} {{\n"));
    for (chain, is_output) in [("output", true), ("prerouting", false)] {
        s.push_str(&format!(
            "    chain {chain} {{\n        type nat hook {chain} priority -100; policy accept;\n"
        ));
        s.push_str("        meta l4proto != tcp return\n");
        s.push_str(&format!(
            "        meta mark {} return\n",
            config.routing_mark
        ));
        if is_output {
            s.push_str("        oifname \"lo\" return\n");
        } else {
            s.push_str("        iifname \"lo\" return\n");
        }
        for iface in &config.exclude_interface {
            if is_output {
                s.push_str(&format!("        oifname \"{iface}\" return\n"));
            } else {
                s.push_str(&format!("        iifname \"{iface}\" return\n"));
            }
        }
        if is_output {
            for &(start, end) in uid_ranges {
                if start == end {
                    s.push_str(&format!("        meta skuid {start} return\n"));
                } else {
                    s.push_str(&format!("        meta skuid {start}-{end} return\n"));
                }
            }
        }
        s.push_str("        fib daddr type { local, broadcast, multicast } return\n");
        if port_v4.is_some() {
            s.push_str(
                "        ip daddr { 127.0.0.0/8, 169.254.0.0/16, 224.0.0.0/4, 255.255.255.255/32 } return\n",
            );
            for net in excluded.iter().filter(|n| n.addr().is_ipv4()) {
                s.push_str(&format!("        ip daddr {net} return\n"));
            }
        }
        if port_v6.is_some() {
            s.push_str("        ip6 daddr { ::1/128, fe80::/10, ff00::/8 } return\n");
            for net in excluded.iter().filter(|n| n.addr().is_ipv6()) {
                s.push_str(&format!("        ip6 daddr {net} return\n"));
            }
        }
        if let Some(port) = port_v4 {
            s.push_str(&format!("        ip protocol tcp redirect to :{port}\n"));
        }
        if let Some(port) = port_v6 {
            s.push_str(&format!("        ip6 nexthdr tcp redirect to :{port}\n"));
        }
        s.push_str("    }\n");
    }
    s.push_str("}\n");
    s
}

fn install_nft(
    config: &Config,
    port_v4: Option<u16>,
    port_v6: Option<u16>,
    excluded: &[IpNet],
    uid_ranges: &[(u32, u32)],
) -> Result<FirewallGuard> {
    let check = Command::new("nft")
        .args(["list", "table", "inet", NFT_TABLE])
        .output()
        .context("nft not available")?;
    ensure!(
        !check.status.success(),
        "nftables table inet {NFT_TABLE} is already in use"
    );
    let script = build_nft_script(config, port_v4, port_v6, excluded, uid_ranges);
    run_nft_script(&script)?;
    Ok(FirewallGuard::Nft)
}

fn install_iptables(
    config: &Config,
    port_v4: Option<u16>,
    port_v6: Option<u16>,
    excluded: &[IpNet],
    uid_ranges: &[(u32, u32)],
) -> Result<FirewallGuard> {
    let mut guard = FirewallGuard::Iptables { undo: Vec::new() };
    let add = |guard: &mut FirewallGuard,
               bin: &str,
               args: Vec<String>,
               undo_args: Vec<String>|
     -> Result<()> {
        run_cmd(bin, &args)?;
        if let FirewallGuard::Iptables { undo } = guard {
            undo.push((bin.to_owned(), undo_args));
        }
        Ok(())
    };

    for (bin, port, is_v4) in [("iptables", port_v4, true), ("ip6tables", port_v6, false)] {
        let Some(port) = port else { continue };
        let s = |v: &[&str]| v.iter().map(|x| (*x).to_owned()).collect::<Vec<_>>();
        let mark_str = config.routing_mark.to_string();
        let port_str = port.to_string();
        let reserved: &[&str] = if is_v4 {
            &[
                "127.0.0.0/8",
                "169.254.0.0/16",
                "224.0.0.0/4",
                "255.255.255.255/32",
            ]
        } else {
            &["::1/128", "fe80::/10", "ff00::/8"]
        };

        for (chain, hook, is_output) in [
            (IPT_CHAIN_OUT, "OUTPUT", true),
            (IPT_CHAIN_PRE, "PREROUTING", false),
        ] {
            add(
                &mut guard,
                bin,
                s(&["-t", "nat", "-N", chain]),
                s(&["-t", "nat", "-X", chain]),
            )?;
            if let FirewallGuard::Iptables { undo } = &mut guard {
                undo.push((bin.to_owned(), s(&["-t", "nat", "-F", chain])));
            }
            run_cmd(
                bin,
                &s(&[
                    "-t", "nat", "-A", chain, "-m", "mark", "--mark", &mark_str, "-j", "RETURN",
                ]),
            )?;
            run_cmd(
                bin,
                &s(&[
                    "-t",
                    "nat",
                    "-A",
                    chain,
                    "-m",
                    "addrtype",
                    "--dst-type",
                    "LOCAL",
                    "-j",
                    "RETURN",
                ]),
            )?;
            let dir_flag = if is_output { "-o" } else { "-i" };
            run_cmd(
                bin,
                &s(&["-t", "nat", "-A", chain, dir_flag, "lo", "-j", "RETURN"]),
            )?;
            for iface in &config.exclude_interface {
                run_cmd(
                    bin,
                    &s(&["-t", "nat", "-A", chain, dir_flag, iface, "-j", "RETURN"]),
                )?;
            }
            if is_output {
                for &(start, end) in uid_ranges {
                    let owner = if start == end {
                        start.to_string()
                    } else {
                        format!("{start}-{end}")
                    };
                    run_cmd(
                        bin,
                        &s(&[
                            "-t",
                            "nat",
                            "-A",
                            chain,
                            "-m",
                            "owner",
                            "--uid-owner",
                            &owner,
                            "-j",
                            "RETURN",
                        ]),
                    )?;
                }
            }
            for cidr in reserved {
                run_cmd(
                    bin,
                    &s(&["-t", "nat", "-A", chain, "-d", cidr, "-j", "RETURN"]),
                )?;
            }
            for net in excluded.iter().filter(|n| n.addr().is_ipv4() == is_v4) {
                let cidr = net.to_string();
                run_cmd(
                    bin,
                    &s(&["-t", "nat", "-A", chain, "-d", &cidr, "-j", "RETURN"]),
                )?;
            }
            run_cmd(
                bin,
                &s(&[
                    "-t",
                    "nat",
                    "-A",
                    chain,
                    "-p",
                    "tcp",
                    "-j",
                    "REDIRECT",
                    "--to-ports",
                    &port_str,
                ]),
            )?;
            add(
                &mut guard,
                bin,
                s(&["-t", "nat", "-A", hook, "-p", "tcp", "-j", chain]),
                s(&["-t", "nat", "-D", hook, "-p", "tcp", "-j", chain]),
            )?;
        }
    }
    Ok(guard)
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

impl Redirect {
    pub(crate) fn install(config: &Config) -> Result<Option<Self>> {
        if !config.auto_redirect {
            return Ok(None);
        }
        let addresses = config.addresses()?;
        let need_v4 = addresses.is_empty() || addresses.iter().any(|ip| ip.is_ipv4());
        let need_v6 = addresses.iter().any(|ip| ip.is_ipv6());
        let v4 = if need_v4 {
            Some(bind_listener(false).context("bind IPv4 auto-redirect listener")?)
        } else {
            None
        };
        let v6 = if need_v6 {
            Some(bind_listener(true).context("bind IPv6 auto-redirect listener")?)
        } else {
            None
        };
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
        let excluded = config
            .route_exclude_address
            .iter()
            .map(|s| s.parse::<IpNet>())
            .collect::<Result<Vec<_>, _>>()?;
        let uid_ranges = parse_uid_ranges(config)?;

        let guard = match install_nft(config, port_v4, port_v6, &excluded, &uid_ranges) {
            Ok(g) => g,
            Err(nft_err) => {
                debug!(%nft_err, "nftables auto-redirect unavailable, trying iptables fallback");
                install_iptables(config, port_v4, port_v6, &excluded, &uid_ranges).map_err(
                    |ipt_err| {
                        anyhow::anyhow!(
                            "auto-redirect failed (nft: {nft_err}; iptables: {ipt_err})"
                        )
                    },
                )?
            }
        };
        tracing::info!(?port_v4, ?port_v6, "TUN auto-redirect installed");
        Ok(Some(Self {
            v4,
            v6,
            _guard: guard,
        }))
    }

    pub(crate) async fn serve(self, dispatcher: Arc<Dispatcher>) -> Result<()> {
        let mut tasks = JoinSet::new();
        loop {
            let (stream, source) = tokio::select! {
                Some(res) = tasks.join_next() => {
                    if let Ok(Err(error)) = res {
                        debug!(%error, "auto-redirect TCP connection failed");
                    }
                    continue;
                }
                res = async {
                    match &self.v4 {
                        Some(l) => calibox_transport::net::accept(l).await,
                        None => std::future::pending().await,
                    }
                } => res?,
                res = async {
                    match &self.v6 {
                        Some(l) => calibox_transport::net::accept(l).await,
                        None => std::future::pending().await,
                    }
                } => res?,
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
            if target == stream.local_addr()? {
                // Direct connection to the redirect listener itself; avoid loop.
                continue;
            }
            let dispatcher = dispatcher.clone();
            tasks.spawn(async move { dispatcher.tcp_direct(slot, stream, source, target).await });
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generates_nft_script_with_exclusions() {
        let cfg = Config {
            auto_redirect: true,
            routing_mark: 7001,
            route_exclude_address: vec!["172.31.0.0/16".into()],
            exclude_interface: vec!["ap0".into()],
            exclude_uid: vec![1000],
            exclude_uid_range: vec!["2000:2005".into()],
            ..Config::default()
        };
        let excluded: Vec<IpNet> = cfg
            .route_exclude_address
            .iter()
            .map(|s| s.parse().unwrap())
            .collect();
        let uids = parse_uid_ranges(&cfg).unwrap();
        let script = build_nft_script(&cfg, Some(12345), None, &excluded, &uids);
        assert!(script.contains("meta mark 7001 return"));
        assert!(script.contains("oifname \"ap0\" return"));
        assert!(script.contains("iifname \"ap0\" return"));
        assert!(script.contains("meta skuid 1000 return"));
        assert!(script.contains("meta skuid 2000-2005 return"));
        assert!(script.contains("ip daddr 172.31.0.0/16 return"));
        assert!(script.contains("ip protocol tcp redirect to :12345"));
    }
}
