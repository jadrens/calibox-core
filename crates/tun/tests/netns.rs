//! Linux isolated network namespace integration tests for TUN MTU=1420,
//! auto-route + strict-route + exclude-interface + exclude-uid, and auto-redirect.
//! Run inside `unshare --user --map-root-user --net`.
#![cfg(target_os = "linux")]

use std::{
    process::Command,
    sync::{Arc, Mutex},
    time::Duration,
};

use anyhow::Result;
use async_trait::async_trait;
use calibox_transport::{CancellationToken, Flow, Handler, Stream, TcpSession};
use calibox_tun::{Config, RouteMode, Stack, prepare};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt, copy, duplex, split},
    net::TcpStream,
    time::timeout,
};

#[derive(Default)]
struct EchoHandler {
    flows: Mutex<Vec<Flow>>,
    cancel_next: Mutex<Option<CancellationToken>>,
}

#[async_trait]
impl Handler for EchoHandler {
    async fn connect(&self, flow: Flow) -> Result<Stream> {
        self.flows.lock().unwrap().push(flow);
        let (client, echo) = duplex(4096);
        let (mut rx, mut tx) = split(echo);
        tokio::spawn(async move {
            let _ = copy(&mut rx, &mut tx).await;
        });
        Ok(Box::new(client))
    }

    async fn open_tcp(&self, flow: Flow) -> Result<TcpSession> {
        let stream = self.connect(flow).await?;
        let token = self.cancel_next.lock().unwrap().take().unwrap_or_default();
        Ok((stream, token))
    }

    async fn exchange(&self, flow: Flow, payload: Vec<u8>) -> Result<Vec<u8>> {
        self.flows.lock().unwrap().push(flow);
        Ok(payload)
    }
}

fn cmd_out(bin: &str, args: &[&str]) -> String {
    let out = Command::new(bin).args(args).output().unwrap();
    assert!(
        out.status.success(),
        "{bin} {:?} failed: {}",
        args,
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).into_owned()
}

#[tokio::test]
#[ignore = "run inside isolated netns with CAP_NET_ADMIN"]
async fn linux_tun_mtu_1420_strict_route_exclusions_and_auto_redirect() -> Result<()> {
    let _ = calibox_transport::net::set_routing_mark(7001);
    cmd_out("ip", &["link", "set", "lo", "up"]);

    let rules_v4_before = cmd_out("ip", &["-4", "rule", "show"]);
    let rules_v6_before = cmd_out("ip", &["-6", "rule", "show"]);
    let nft_before = cmd_out("nft", &["list", "tables"]);

    let handler = Arc::new(EchoHandler::default());
    let config = Config {
        device: "calibox0".into(),
        stack: Stack::Smoltcp,
        mtu: 1420,
        addresses: vec!["172.19.0.1/32".into()],
        auto_route: true,
        auto_redirect: true,
        strict_route: true,
        route_exclude_address: vec!["172.31.0.0/16".into()],
        exclude_interface: vec!["dummy0".into()],
        exclude_uid: vec![0],
        exclude_uid_range: Vec::new(),
        linux: calibox_tun::LinuxOptions {
            routing_mark: 7001,
            ..Default::default()
        },
        endpoint_independent_nat: true,
        forward_icmp: calibox_tun::ForwardIcmp::Local,
        max_tcp_sessions: 4096,
        max_udp_sessions: 1024,
        file_descriptor: None,
        ..Config::default()
    };

    let service = prepare(config, "tun-in".into(), handler.clone()).await?;
    let task = tokio::spawn(service);

    // 1. Verify MTU 1420 on real Linux TUN interface
    let link_info = cmd_out("ip", &["-details", "link", "show", "calibox0"]);
    assert!(
        link_info.contains("mtu 1420"),
        "expected mtu 1420 in: {link_info}"
    );

    // 2. Verify policy rules: exclude-interface, exclude-uid, strict-route IPv6 unreachable
    let rules_v4 = cmd_out("ip", &["-4", "rule", "show"]);
    assert!(
        rules_v4.contains("iif dummy0 lookup main")
            || rules_v4.contains("iif dummy0 [detached] lookup main"),
        "{rules_v4}"
    );
    assert!(
        rules_v4.contains("oif dummy0 lookup main")
            || rules_v4.contains("oif dummy0 [detached] lookup main"),
        "{rules_v4}"
    );
    assert!(rules_v4.contains("uidrange 0-0 lookup main"), "{rules_v4}");
    assert!(rules_v4.contains("fwmark 0x1b59 goto 8801"), "{rules_v4}");

    let table6 = cmd_out("ip", &["-6", "route", "show", "table", "2026"]);
    assert!(
        table6.contains("unreachable default"),
        "expected strict-route IPv6 unreachable default, got: {table6}"
    );

    // 3. Verify nftables auto-redirect table exists
    let nft_tables = cmd_out("nft", &["list", "tables"]);
    assert!(
        nft_tables.contains("table inet calibox_auto_redirect"),
        "{nft_tables}"
    );

    // Drop service and verify complete rollback!
    task.abort();
    let _ = task.await;
    tokio::time::sleep(Duration::from_millis(100)).await;

    assert_eq!(cmd_out("ip", &["-4", "rule", "show"]), rules_v4_before);
    assert_eq!(cmd_out("ip", &["-6", "rule", "show"]), rules_v6_before);
    assert_eq!(cmd_out("nft", &["list", "tables"]), nft_before);

    // 4. Test real TCP transparent auto-redirect (without excluding uid 0 so root in netns hits redirect!)
    let redirect_handler = Arc::new(EchoHandler::default());
    let cancel = CancellationToken::new();
    *redirect_handler.cancel_next.lock().unwrap() = Some(cancel.clone());
    let redirect_cfg = Config {
        device: "calibox1".into(),
        stack: Stack::Smoltcp,
        mtu: 1420,
        addresses: vec!["172.19.0.2/32".into()],
        auto_route: false,
        auto_redirect: true,
        strict_route: false,
        route_exclude_address: vec!["172.31.0.0/16".into()],
        exclude_interface: vec!["ap0".into()],
        exclude_uid: Vec::new(),
        exclude_uid_range: Vec::new(),
        linux: calibox_tun::LinuxOptions {
            routing_mark: 7001,
            ..Default::default()
        },
        endpoint_independent_nat: false,
        forward_icmp: calibox_tun::ForwardIcmp::Local,
        max_tcp_sessions: 0,
        max_udp_sessions: 0,
        file_descriptor: None,
        user: Some(3),
        ..Config::default()
    };
    let svc2 = prepare(redirect_cfg, "redir-in".into(), redirect_handler.clone()).await?;
    let task2 = tokio::spawn(svc2);
    cmd_out(
        "ip",
        &["-4", "route", "add", "198.51.100.88/32", "dev", "calibox1"],
    );

    let mut tcp = timeout(
        Duration::from_secs(3),
        TcpStream::connect("198.51.100.88:443"),
    )
    .await??;
    tcp.write_all(b"auto-redirect-ok").await?;
    let mut buf = [0u8; 16];
    timeout(Duration::from_secs(3), tcp.read_exact(&mut buf)).await??;
    assert_eq!(&buf, b"auto-redirect-ok");
    cancel.cancel();
    let mut eof = [0u8; 1];
    assert_eq!(
        timeout(Duration::from_secs(3), tcp.read(&mut eof)).await??,
        0
    );

    {
        let flows = redirect_handler.flows.lock().unwrap();
        assert_eq!(flows.len(), 1);
        assert_eq!(flows[0].origin.client.inbound, "redir-in");
        assert_eq!(flows[0].origin.client.user, Some(3));
        assert_eq!(flows[0].target.host, "198.51.100.88");
        assert_eq!(flows[0].target.port, 443);
    }

    task2.abort();
    let _ = task2.await;
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(cmd_out("nft", &["list", "tables"]), nft_before);

    Ok(())
}

#[cfg(target_os = "linux")]
fn open_raw_tun_fd(name: &str) -> std::os::fd::OwnedFd {
    use std::ffi::CString;
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};

    const TUNSETIFF: libc::Ioctl = 0x4004_54ca;
    const IFF_TUN: libc::c_short = 0x0001;
    const IFF_NO_PI: libc::c_short = 0x1000;

    let path = CString::new("/dev/net/tun").unwrap();
    // SAFETY: valid nul-terminated path; no extra varargs required.
    let raw = unsafe {
        libc::open(
            path.as_ptr(),
            libc::O_RDWR | libc::O_CLOEXEC | libc::O_NONBLOCK,
        )
    };
    assert!(
        raw >= 0,
        "open /dev/net/tun failed: {}",
        std::io::Error::last_os_error()
    );
    // SAFETY: raw is a newly opened descriptor owned solely by fd.
    let fd = unsafe { OwnedFd::from_raw_fd(raw) };

    // SAFETY: ifreq is plain C data safe to zero-initialize.
    let mut ifr: libc::ifreq = unsafe { std::mem::zeroed() };
    let bytes = name.as_bytes();
    assert!(bytes.len() < libc::IFNAMSIZ);
    for (dst, &b) in ifr.ifr_name.iter_mut().zip(bytes) {
        *dst = b as libc::c_char;
    }
    ifr.ifr_ifru.ifru_flags = IFF_TUN | IFF_NO_PI;
    // SAFETY: fd is live and ifr contains valid device name + flags.
    let rc = unsafe { libc::ioctl(fd.as_raw_fd(), TUNSETIFF, &mut ifr) };
    assert!(
        rc >= 0,
        "TUNSETIFF {name} failed: {}",
        std::io::Error::last_os_error()
    );
    fd
}

#[tokio::test]
#[ignore = "run inside isolated netns with CAP_NET_ADMIN"]
async fn inherited_fd_mixed_and_system_stacks_work_without_bind_device() -> Result<()> {
    use tokio::net::UdpSocket;

    cmd_out("ip", &["link", "set", "lo", "up"]);

    for (idx, stack) in [Stack::Mixed, Stack::System].into_iter().enumerate() {
        let dev = format!("vpntun{idx}");
        let fd = open_raw_tun_fd(&dev);

        cmd_out("ip", &["link", "set", &dev, "mtu", "1420", "up"]);
        cmd_out("ip", &["-4", "addr", "add", "172.19.0.1/30", "dev", &dev]);
        cmd_out(
            "ip",
            &[
                "-6",
                "addr",
                "add",
                "fdfe:dcba:9876::1/126",
                "dev",
                &dev,
                "nodad",
            ],
        );
        cmd_out(
            "ip",
            &["-4", "route", "add", "198.51.100.7/32", "dev", &dev],
        );
        cmd_out(
            "ip",
            &["-6", "route", "add", "2001:db8::7/128", "dev", &dev],
        );

        let handler = Arc::new(EchoHandler::default());
        let config = Config {
            // Deliberately bogus name to prove SO_BINDTODEVICE is skipped for inherited fds.
            device: "nonexistent0".into(),
            stack,
            mtu: 1420,
            addresses: vec!["172.19.0.1/30".into(), "fdfe:dcba:9876::1/126".into()],
            auto_route: false,
            auto_redirect: false,
            strict_route: false,
            route_exclude_address: Vec::new(),
            exclude_interface: Vec::new(),
            exclude_uid: Vec::new(),
            exclude_uid_range: Vec::new(),
            ..Config::default()
        };

        let service = calibox_tun::prepare_fd(fd, config, "vpn-in".into(), handler.clone())?;
        let task = tokio::spawn(service);

        // IPv4 TCP echo
        let mut tcp4 = timeout(
            Duration::from_secs(3),
            TcpStream::connect("198.51.100.7:443"),
        )
        .await??;
        let payload4 = format!("tcp4-{stack:?}");
        tcp4.write_all(payload4.as_bytes()).await?;
        let mut buf4 = vec![0u8; payload4.len()];
        timeout(Duration::from_secs(3), tcp4.read_exact(&mut buf4)).await??;
        assert_eq!(buf4, payload4.as_bytes());
        drop(tcp4);

        // IPv6 TCP echo
        let mut tcp6 = timeout(
            Duration::from_secs(3),
            TcpStream::connect("[2001:db8::7]:443"),
        )
        .await??;
        let payload6 = format!("tcp6-{stack:?}");
        tcp6.write_all(payload6.as_bytes()).await?;
        let mut buf6 = vec![0u8; payload6.len()];
        timeout(Duration::from_secs(3), tcp6.read_exact(&mut buf6)).await??;
        assert_eq!(buf6, payload6.as_bytes());
        drop(tcp6);

        // IPv4 UDP echo
        let udp4 = UdpSocket::bind("0.0.0.0:0").await?;
        let udp4_payload = format!("udp4-{stack:?}");
        udp4.send_to(udp4_payload.as_bytes(), "198.51.100.7:53")
            .await?;
        let mut ubuf4 = [0u8; 256];
        let (n, from) = timeout(Duration::from_secs(3), udp4.recv_from(&mut ubuf4)).await??;
        assert_eq!(from, "198.51.100.7:53".parse()?);
        assert_eq!(&ubuf4[..n], udp4_payload.as_bytes());

        // IPv6 UDP echo
        let udp6 = UdpSocket::bind("[::]:0").await?;
        let udp6_payload = format!("udp6-{stack:?}");
        udp6.send_to(udp6_payload.as_bytes(), "[2001:db8::7]:53")
            .await?;
        let mut ubuf6 = [0u8; 256];
        let (n, from) = timeout(Duration::from_secs(3), udp6.recv_from(&mut ubuf6)).await??;
        assert_eq!(from, "[2001:db8::7]:53".parse()?);
        assert_eq!(&ubuf6[..n], udp6_payload.as_bytes());

        {
            let flows = handler.flows.lock().unwrap();
            assert!(
                flows.iter().any(|f| f.origin.client.inbound == "vpn-in"
                    && f.target.host == "198.51.100.7"
                    && f.target.port == 443),
                "missing IPv4 TCP flow for {stack:?}: {flows:?}"
            );
            assert!(
                flows.iter().any(|f| f.origin.client.inbound == "vpn-in"
                    && f.target.host == "2001:db8::7"
                    && f.target.port == 443),
                "missing IPv6 TCP flow for {stack:?}: {flows:?}"
            );
            assert!(
                flows.iter().any(|f| f.origin.client.inbound == "vpn-in"
                    && f.target.host == "198.51.100.7"
                    && f.target.port == 53),
                "missing IPv4 UDP flow for {stack:?}: {flows:?}"
            );
            assert!(
                flows.iter().any(|f| f.origin.client.inbound == "vpn-in"
                    && f.target.host == "2001:db8::7"
                    && f.target.port == 53),
                "missing IPv6 UDP flow for {stack:?}: {flows:?}"
            );
        }

        task.abort();
        let _ = task.await;
    }

    Ok(())
}

#[tokio::test]
#[ignore = "run inside isolated netns with CAP_NET_ADMIN"]
async fn linux_tun_dns_hijack_forces_lan_port_53_into_tun() -> Result<()> {
    let _ = calibox_transport::net::set_routing_mark(7001);

    cmd_out("ip", &["link", "set", "lo", "up"]);
    cmd_out("ip", &["tuntap", "add", "dev", "lan_dns0", "mode", "tun"]);
    cmd_out("ip", &["link", "set", "lan_dns0", "up"]);
    cmd_out("ip", &["addr", "add", "172.31.1.2/16", "dev", "lan_dns0"]);
    cmd_out(
        "ip",
        &[
            "-6",
            "addr",
            "add",
            "fd25:a07c:6a30::2/64",
            "dev",
            "lan_dns0",
            "nodad",
        ],
    );
    cmd_out(
        "ip",
        &[
            "route",
            "add",
            "default",
            "via",
            "172.31.0.1",
            "dev",
            "lan_dns0",
        ],
    );
    cmd_out(
        "ip",
        &[
            "-6",
            "route",
            "add",
            "default",
            "via",
            "fd25:a07c:6a30::1",
            "dev",
            "lan_dns0",
        ],
    );

    let rules_v4_before = cmd_out("ip", &["-4", "rule", "show"]);
    let rules_v6_before = cmd_out("ip", &["-6", "rule", "show"]);

    let handler = Arc::new(EchoHandler::default());
    let config = Config {
        device: "calibox0".into(),
        stack: Stack::Smoltcp,
        mtu: 1420,
        addresses: vec!["172.19.0.1/24".into(), "fd00:19::1/64".into()],
        auto_route: true,
        auto_redirect: false,
        strict_route: false,
        linux: calibox_tun::LinuxOptions {
            routing_mark: 7001,
            ..Default::default()
        },
        dns_hijack: true,
        ..Config::default()
    };

    let service = prepare(config, "tun-in".into(), handler).await?;
    let task = tokio::spawn(service);

    let rules_v4 = cmd_out("ip", &["-4", "rule", "show"]);
    let rules_v6 = cmd_out("ip", &["-6", "rule", "show"]);
    assert!(
        rules_v4.contains("not from all dport 53 lookup main suppress_prefixlength 0"),
        "expected IPv4 not dport 53 rule, got:\n{rules_v4}"
    );
    assert!(
        rules_v6.contains("not from all dport 53 lookup main suppress_prefixlength 0"),
        "expected IPv6 not dport 53 rule, got:\n{rules_v6}"
    );

    // Exercise forwarding lookups in this isolated namespace only.
    std::fs::write("/proc/sys/net/ipv4/ip_forward", "1")?;
    std::fs::write("/proc/sys/net/ipv6/conf/all/forwarding", "1")?;
    // The same remote peer can be an outbound target or an inbound client.
    // Source selection must survive a second lookup, including marked sockets.
    for (peer, physical, tun, client) in [
        ("198.51.100.7", "172.31.1.2", "172.19.0.1", "172.31.1.3"),
        (
            "2001:db8::7",
            "fd25:a07c:6a30::2",
            "fd00:19::1",
            "fd25:a07c:6a30::3",
        ),
    ] {
        for (args, dev) in [
            (&[][..], "calibox0"),
            (&["from", tun], "calibox0"),
            (&["from", physical], "lan_dns0"),
            (&["from", client, "iif", "lan_dns0"], "calibox0"),
            (&["from", client, "iif", "calibox0"], "lan_dns0"),
            (
                &["from", client, "iif", "lan_dns0", "mark", "7001"],
                "lan_dns0",
            ),
            (&["from", tun, "mark", "7001"], "lan_dns0"),
        ] {
            let mut query = vec!["route", "get", peer];
            query.extend_from_slice(args);
            let route = cmd_out("ip", &query);
            assert!(route.contains(&format!("dev {dev}")), "{query:?}: {route}");
        }
    }

    // systemd-resolved can select a physical address before the lookup.
    // No nftables DNAT or resolved link configuration is needed here.
    for (gateway, physical) in [
        ("172.31.0.1", "172.31.1.2"),
        ("fd25:a07c:6a30::1", "fd25:a07c:6a30::2"),
    ] {
        for proto in ["udp", "tcp"] {
            for (port, mark, dev) in [
                ("53", "0", "calibox0"),
                ("53", "7001", "lan_dns0"),
                ("443", "0", "lan_dns0"),
            ] {
                let query = [
                    "route", "get", gateway, "from", physical, "mark", mark, "ipproto", proto,
                    "dport", port,
                ];
                let route = cmd_out("ip", &query);
                assert!(route.contains(&format!("dev {dev}")), "{query:?}: {route}");
            }
        }
    }

    let v4_udp53 = cmd_out(
        "ip",
        &[
            "route",
            "get",
            "172.31.0.1",
            "ipproto",
            "udp",
            "dport",
            "53",
        ],
    );
    assert!(v4_udp53.contains("dev calibox0"), "got: {v4_udp53}");

    let v4_tcp53 = cmd_out(
        "ip",
        &[
            "route",
            "get",
            "172.31.0.1",
            "ipproto",
            "tcp",
            "dport",
            "53",
        ],
    );
    assert!(v4_tcp53.contains("dev calibox0"), "got: {v4_tcp53}");

    let v6_udp53 = cmd_out(
        "ip",
        &[
            "-6",
            "route",
            "get",
            "fd25:a07c:6a30::1",
            "ipproto",
            "udp",
            "dport",
            "53",
        ],
    );
    assert!(v6_udp53.contains("dev calibox0"), "got: {v6_udp53}");

    let v4_lan443 = cmd_out(
        "ip",
        &[
            "route",
            "get",
            "172.31.0.1",
            "ipproto",
            "tcp",
            "dport",
            "443",
        ],
    );
    assert!(v4_lan443.contains("dev lan_dns0"), "got: {v4_lan443}");

    let v4_marked53 = cmd_out(
        "ip",
        &[
            "route",
            "get",
            "172.31.0.1",
            "ipproto",
            "udp",
            "dport",
            "53",
            "mark",
            "7001",
        ],
    );
    assert!(v4_marked53.contains("dev lan_dns0"), "got: {v4_marked53}");

    let v4_lo53 = cmd_out(
        "ip",
        &[
            "route",
            "get",
            "127.0.0.53",
            "ipproto",
            "udp",
            "dport",
            "53",
        ],
    );
    assert!(v4_lo53.contains("dev lo"), "got: {v4_lo53}");

    task.abort();
    let _ = task.await;
    tokio::time::sleep(Duration::from_millis(100)).await;

    assert_eq!(cmd_out("ip", &["-4", "rule", "show"]), rules_v4_before);
    assert_eq!(cmd_out("ip", &["-6", "rule", "show"]), rules_v6_before);
    cmd_out("ip", &["link", "del", "lan_dns0"]);

    Ok(())
}

#[tokio::test]
#[ignore = "run inside isolated netns with CAP_NET_ADMIN"]
async fn linux_tun_auto_route_lan_captures_lan_unless_gateway_excluded() -> Result<()> {
    let _ = calibox_transport::net::set_routing_mark(7001);

    cmd_out("ip", &["link", "set", "lo", "up"]);
    cmd_out("ip", &["tuntap", "add", "dev", "lan_route0", "mode", "tun"]);
    cmd_out("ip", &["link", "set", "lan_route0", "up"]);
    cmd_out("ip", &["addr", "add", "172.31.1.2/16", "dev", "lan_route0"]);
    cmd_out(
        "ip",
        &[
            "-6",
            "addr",
            "add",
            "fd25:a07c:6a30::2/64",
            "dev",
            "lan_route0",
            "nodad",
        ],
    );
    cmd_out(
        "ip",
        &[
            "route",
            "add",
            "default",
            "via",
            "172.31.0.1",
            "dev",
            "lan_route0",
        ],
    );
    cmd_out(
        "ip",
        &[
            "-6",
            "route",
            "add",
            "default",
            "via",
            "fd25:a07c:6a30::1",
            "dev",
            "lan_route0",
        ],
    );

    let rules_v4_before = cmd_out("ip", &["-4", "rule", "show"]);
    let rules_v6_before = cmd_out("ip", &["-6", "rule", "show"]);
    let nft_before = cmd_out("nft", &["list", "tables"]);

    let handler = Arc::new(EchoHandler::default());
    let config = Config {
        device: "calibox0".into(),
        stack: Stack::Smoltcp,
        mtu: 1420,
        addresses: vec!["172.19.0.1/24".into(), "fd00:19::1/64".into()],
        auto_route: true,
        auto_redirect: true,
        strict_route: false,
        auto_route_lan: true,
        route_exclude_address: vec!["172.31.0.1/32".into(), "fd25:a07c:6a30::1/128".into()],
        linux: calibox_tun::LinuxOptions {
            routing_mark: 7001,
            ..Default::default()
        },
        ..Config::default()
    };

    let service = prepare(config, "tun-in".into(), handler).await?;
    let task = tokio::spawn(service);

    let rules_v4 = cmd_out("ip", &["-4", "rule", "show"]);
    let rules_v6 = cmd_out("ip", &["-6", "rule", "show"]);
    assert!(
        !rules_v4.contains("suppress_prefixlength"),
        "unexpected suppress_prefixlength in IPv4 rules:\n{rules_v4}"
    );
    assert!(
        !rules_v6.contains("suppress_prefixlength"),
        "unexpected suppress_prefixlength in IPv6 rules:\n{rules_v6}"
    );

    let v4_lan_host = cmd_out(
        "ip",
        &[
            "route",
            "get",
            "172.31.1.10",
            "ipproto",
            "tcp",
            "dport",
            "443",
        ],
    );
    assert!(v4_lan_host.contains("dev calibox0"), "got: {v4_lan_host}");

    let v6_lan_host = cmd_out(
        "ip",
        &[
            "-6",
            "route",
            "get",
            "fd25:a07c:6a30::10",
            "ipproto",
            "tcp",
            "dport",
            "443",
        ],
    );
    assert!(v6_lan_host.contains("dev calibox0"), "got: {v6_lan_host}");

    let v4_gw = cmd_out(
        "ip",
        &[
            "route",
            "get",
            "172.31.0.1",
            "ipproto",
            "tcp",
            "dport",
            "443",
        ],
    );
    assert!(v4_gw.contains("dev lan_route0"), "got: {v4_gw}");

    let v6_gw = cmd_out(
        "ip",
        &[
            "-6",
            "route",
            "get",
            "fd25:a07c:6a30::1",
            "ipproto",
            "tcp",
            "dport",
            "443",
        ],
    );
    assert!(v6_gw.contains("dev lan_route0"), "got: {v6_gw}");

    let nft_rules = cmd_out("nft", &["list", "table", "inet", "calibox_auto_redirect"]);
    assert!(
        !nft_rules.contains("172.31.0.0/16"),
        "unexpected LAN subnet auto-exclusion in nft:\n{nft_rules}"
    );
    assert!(
        !nft_rules.contains("fd25:a07c:6a30::/64"),
        "unexpected IPv6 LAN subnet auto-exclusion in nft:\n{nft_rules}"
    );
    assert!(
        nft_rules.contains("172.31.0.1"),
        "missing explicit IPv4 gateway exclusion in nft:\n{nft_rules}"
    );
    assert!(
        nft_rules.contains("fd25:a07c:6a30::1"),
        "missing explicit IPv6 gateway exclusion in nft:\n{nft_rules}"
    );

    task.abort();
    let _ = task.await;
    tokio::time::sleep(Duration::from_millis(100)).await;

    assert_eq!(cmd_out("ip", &["-4", "rule", "show"]), rules_v4_before);
    assert_eq!(cmd_out("ip", &["-6", "rule", "show"]), rules_v6_before);
    assert_eq!(cmd_out("nft", &["list", "tables"]), nft_before);
    cmd_out("ip", &["link", "del", "lan_route0"]);

    Ok(())
}

#[tokio::test]
#[ignore = "run inside isolated netns with CAP_NET_ADMIN"]
async fn linux_tun_auto_redirect_mark_mode_udp_icmp_and_dns_dnat_without_auto_route() -> Result<()>
{
    use calibox_tun::ForwardIcmp;
    use tokio::net::UdpSocket;

    let _ = calibox_transport::net::set_routing_mark(7001);

    cmd_out("ip", &["link", "set", "lo", "up"]);
    cmd_out("ip", &["tuntap", "add", "dev", "wan_mark0", "mode", "tun"]);
    cmd_out("ip", &["link", "set", "wan_mark0", "up"]);
    cmd_out("ip", &["addr", "add", "172.31.1.2/16", "dev", "wan_mark0"]);
    cmd_out(
        "ip",
        &[
            "-6",
            "addr",
            "add",
            "fd25:a07c:6a30::2/64",
            "dev",
            "wan_mark0",
            "nodad",
        ],
    );
    cmd_out(
        "ip",
        &[
            "route",
            "add",
            "default",
            "via",
            "172.31.0.1",
            "dev",
            "wan_mark0",
        ],
    );
    cmd_out(
        "ip",
        &[
            "-6",
            "route",
            "add",
            "default",
            "via",
            "fd25:a07c:6a30::1",
            "dev",
            "wan_mark0",
        ],
    );

    let rules_v4_before = cmd_out("ip", &["-4", "rule", "show"]);
    let rules_v6_before = cmd_out("ip", &["-6", "rule", "show"]);
    let nft_before = cmd_out("nft", &["list", "tables"]);

    // Verify ALL THREE TUN stacks (`Smoltcp`, `Mixed`, `System`) work with `/32` + `/128` TUN
    // addresses when `auto_route == false && auto_redirect == true`.
    for stack in [Stack::Smoltcp, Stack::Mixed, Stack::System] {
        let handler = Arc::new(EchoHandler::default());
        let config = Config {
            device: "calibox0".into(),
            stack,
            mtu: 1420,
            addresses: vec!["172.19.0.1/32".into(), "fd00:19::1/128".into()],
            auto_route: false,
            auto_redirect: true,
            linux: calibox_tun::LinuxOptions {
                routing_mark: 7001,
                auto_redirect_input_mark: 0x2023,
                ..Default::default()
            },
            forward_icmp: ForwardIcmp::Local,
            dns_hijack: true,
            allow_lan: true,
            ..Config::default()
        };

        let service = prepare(config.clone(), "redir-only".into(), handler.clone()).await?;
        let task = tokio::spawn(service);

        // 1. Verify all 5 chains in `table inet calibox_auto_redirect` are installed in the kernel.
        let nft_rules = cmd_out("nft", &["list", "table", "inet", "calibox_auto_redirect"]);
        for expected in [
            "chain output {",
            "chain prerouting {",
            "chain output_udp_icmp {",
            "chain prerouting_udp_icmp {",
            "chain forward {",
            "dnat ip to 172.19.0.2",
            "dnat ip6 to fd00:19::2",
            "meta mark set 0x00002023",
        ] {
            assert!(
                nft_rules.contains(expected),
                "stack={stack:?} missing {expected:?} in kernel nft ruleset:\n{nft_rules}"
            );
        }

        // 2. TCP REDIRECT works without auto-route.
        let mut tcp4 = timeout(
            Duration::from_secs(3),
            TcpStream::connect("198.51.100.42:443"),
        )
        .await??;
        tcp4.write_all(b"tcp4-redir").await?;
        let mut buf = [0u8; 10];
        timeout(Duration::from_secs(3), tcp4.read_exact(&mut buf)).await??;
        assert_eq!(&buf, b"tcp4-redir");
        drop(tcp4);
        let mut tcp6 = timeout(
            Duration::from_secs(3),
            TcpStream::connect("[2001:db8::42]:443"),
        )
        .await??;
        tcp6.write_all(b"tcp6-redir").await?;
        timeout(Duration::from_secs(3), tcp6.read_exact(&mut buf)).await??;
        assert_eq!(&buf, b"tcp6-redir");
        drop(tcp6);

        // 3. MarkMode UDP steering works without auto-route across Smoltcp, Mixed, AND System,
        // including sockets explicitly bound to the physical NIC IP!
        let udp4_bound = UdpSocket::bind("172.31.1.2:0").await?;
        udp4_bound
            .send_to(b"udp4-mark-bound", "198.51.100.42:8443")
            .await?;
        let mut ubuf = [0u8; 64];
        let (n, from) = timeout(Duration::from_secs(3), udp4_bound.recv_from(&mut ubuf)).await??;
        assert_eq!(from, "198.51.100.42:8443".parse()?);
        assert_eq!(&ubuf[..n], b"udp4-mark-bound");

        let udp6 = UdpSocket::bind("[fd25:a07c:6a30::2]:0").await?;
        udp6.send_to(b"udp6-mark", "[2001:db8::42]:8443").await?;
        let (n6, from6) = timeout(Duration::from_secs(3), udp6.recv_from(&mut ubuf)).await??;
        assert_eq!(from6, "[2001:db8::42]:8443".parse()?);
        assert_eq!(&ubuf[..n6], b"udp6-mark");

        // 4. MarkMode ICMPv4 & ICMPv6 Echo Request (`ping`) steering works without auto-route!
        for target_ip in ["198.51.100.42", "2001:db8::42"] {
            let ip_owned = target_ip.to_owned();
            let ping_res = tokio::task::spawn_blocking(move || {
                Command::new("ping")
                    .args(["-c", "1", "-W", "2", &ip_owned])
                    .output()
            })
            .await??;
            let ping_out = String::from_utf8_lossy(&ping_res.stdout);
            assert!(
                ping_res.status.success()
                    && (ping_out.contains("1 received") || ping_out.contains("1 packets received")),
                "stack={stack:?} expected ICMP Echo Reply for {target_ip} via MarkMode TUN, status={:?}, stdout={ping_out}, stderr={}",
                ping_res.status,
                String::from_utf8_lossy(&ping_res.stderr)
            );
        }

        // 5. DNS TCP & UDP port-53 DNAT hijacks LAN gateway `172.31.0.1:53` & `[fd25:a07c:6a30::1]:53`
        // into TUN peer `172.19.0.2:53` / `[fd00:19::2]:53` and conntrack transparently un-DNATs replies!
        let dns_udp4 = UdpSocket::bind("0.0.0.0:0").await?;
        dns_udp4.send_to(b"dns-udp4", "172.31.0.1:53").await?;
        let (dn4, dfrom4) =
            timeout(Duration::from_secs(3), dns_udp4.recv_from(&mut ubuf)).await??;
        assert_eq!(dfrom4, "172.31.0.1:53".parse()?);
        assert_eq!(&ubuf[..dn4], b"dns-udp4");

        let dns_udp6 = UdpSocket::bind("[::]:0").await?;
        dns_udp6
            .send_to(b"dns-udp6", "[fd25:a07c:6a30::1]:53")
            .await?;
        let (dn6, dfrom6) =
            timeout(Duration::from_secs(3), dns_udp6.recv_from(&mut ubuf)).await??;
        assert_eq!(dfrom6, "[fd25:a07c:6a30::1]:53".parse()?);
        assert_eq!(&ubuf[..dn6], b"dns-udp6");

        let mut dns_tcp4 =
            timeout(Duration::from_secs(3), TcpStream::connect("172.31.0.1:53")).await??;
        dns_tcp4.write_all(b"dns-tcp4").await?;
        let mut dtbuf = [0u8; 8];
        timeout(Duration::from_secs(3), dns_tcp4.read_exact(&mut dtbuf)).await??;
        assert_eq!(&dtbuf, b"dns-tcp4");
        drop(dns_tcp4);

        let mut dns_tcp6 = timeout(
            Duration::from_secs(3),
            TcpStream::connect("[fd25:a07c:6a30::1]:53"),
        )
        .await??;
        dns_tcp6.write_all(b"dns-tcp6").await?;
        timeout(Duration::from_secs(3), dns_tcp6.read_exact(&mut dtbuf)).await??;
        assert_eq!(&dtbuf, b"dns-tcp6");
        drop(dns_tcp6);

        // 6. Live `NETLINK_ROUTE` topology change triggers atomic `nf_tables` table refresh across all chains!
        if stack == Stack::System {
            cmd_out("ip", &["route", "add", "10.77.0.0/16", "dev", "wan_mark0"]);
            tokio::time::sleep(Duration::from_millis(450)).await;
            let refreshed_nft = cmd_out("nft", &["list", "table", "inet", "calibox_auto_redirect"]);
            assert!(
                refreshed_nft.contains("10.77.0.0/16"),
                "expected live route refresh to add 10.77.0.0/16 exclusion:\n{refreshed_nft}"
            );
            cmd_out("ip", &["route", "del", "10.77.0.0/16", "dev", "wan_mark0"]);
        }

        let intercept_ips = config.dns_intercept_ips();
        assert!(intercept_ips.contains(&"172.19.0.2".parse()?));
        assert!(intercept_ips.contains(&"fd00:19::2".parse()?));
        {
            let flows = handler.flows.lock().unwrap();
            assert!(
                flows
                    .iter()
                    .any(|f| f.target.host == "172.19.0.2" && f.target.port == 53),
                "stack={stack:?} expected DNAT'd IPv4 DNS flow to 172.19.0.2:53, got: {flows:?}"
            );
            assert!(
                flows
                    .iter()
                    .any(|f| f.target.host == "fd00:19::2" && f.target.port == 53),
                "stack={stack:?} expected DNAT'd IPv6 DNS flow to fd00:19::2:53, got: {flows:?}"
            );
        }

        task.abort();
        let _ = task.await;
        tokio::time::sleep(Duration::from_millis(120)).await;

        assert_eq!(cmd_out("ip", &["-4", "rule", "show"]), rules_v4_before);
        assert_eq!(cmd_out("ip", &["-6", "rule", "show"]), rules_v6_before);
        assert_eq!(cmd_out("nft", &["list", "tables"]), nft_before);
    }

    // Without TUN addresses only TCP is redirected, but for both families.
    let handler = Arc::new(EchoHandler::default());
    let config = Config {
        addresses: Vec::new(),
        auto_redirect: true,
        linux: calibox_tun::LinuxOptions {
            routing_mark: 7001,
            ..Default::default()
        },
        ..Config::default()
    };
    let task = tokio::spawn(prepare(config, "redir-tcp".into(), handler.clone()).await?);
    for target in ["198.51.100.42:443", "[2001:db8::42]:443"] {
        let mut tcp = timeout(Duration::from_secs(3), TcpStream::connect(target)).await??;
        tcp.write_all(b"tcp").await?;
        let mut buf = [0; 3];
        timeout(Duration::from_secs(3), tcp.read_exact(&mut buf)).await??;
        assert_eq!(&buf, b"tcp");
    }
    let hosts: Vec<_> = handler
        .flows
        .lock()
        .unwrap()
        .iter()
        .map(|flow| flow.target.host.clone())
        .collect();
    assert_eq!(hosts, ["198.51.100.42", "2001:db8::42"]);
    task.abort();
    let _ = task.await;
    assert_eq!(cmd_out("nft", &["list", "tables"]), nft_before);

    cmd_out("ip", &["link", "del", "wan_mark0"]);

    Ok(())
}

#[tokio::test]
#[ignore = "run inside isolated netns with CAP_NET_ADMIN"]
async fn white_captures_physical_sources_and_keeps_exclusions() -> Result<()> {
    use tokio::net::{TcpSocket, UdpSocket};

    calibox_transport::net::set_routing_mark(7001)?;
    for args in [
        "link add wan0 type dummy",
        "link set wan0 up",
        "addr add 192.0.2.2/24 dev wan0",
        "-6 addr add fd00:1::2/64 dev wan0 nodad",
        "route add default via 192.0.2.1",
        "-6 route add default via fd00:1::1",
    ] {
        cmd_out("ip", &args.split(' ').collect::<Vec<_>>());
    }
    let rules = ["-4", "-6"].map(|family| cmd_out("ip", &[family, "rule"]));
    let handler = Arc::new(EchoHandler::default());
    let config = Config {
        auto_route: true,
        linux: calibox_tun::LinuxOptions {
            route_mode: calibox_tun::RouteMode::White,
            routing_mark: 7001,
            ..Default::default()
        },
        addresses: vec!["172.19.0.1/30".into(), "fd00:19::1/126".into()],
        route_exclude_address: vec!["203.0.113.0/24".into(), "2001:db8:1::/48".into()],
        ..Config::default()
    };
    let service = prepare(config, "tun-in".into(), handler.clone()).await?;
    let task = tokio::spawn(service);

    for (family, src, public, excluded, lan) in [
        (
            "-4",
            "192.0.2.2",
            "198.51.100.1",
            "203.0.113.1",
            "192.0.2.9",
        ),
        (
            "-6",
            "fd00:1::2",
            "2001:db8::1",
            "2001:db8:1::1",
            "fd00:1::9",
        ),
    ] {
        let device = |args: &str| {
            let mut all = vec![family, "route", "get"];
            all.extend(args.split(' '));
            let out = cmd_out("ip", &all);
            let mut words = out.split_whitespace();
            words.find(|word| *word == "dev").unwrap();
            words.next().unwrap().to_owned()
        };
        assert_eq!(device(public), "calibox0");
        assert_eq!(device(&format!("{public} from {src}")), "calibox0");
        assert_eq!(device(&format!("{public} from {src} mark 7001")), "wan0");
        assert_eq!(device(&format!("{excluded} from {src}")), "wan0");
        assert_eq!(device(&format!("{lan} from {src}")), "wan0");
    }

    for (src, dst) in [
        ("192.0.2.2:0", "198.51.100.1:31002"),
        ("[fd00:1::2]:0", "[2001:db8::1]:31002"),
    ] {
        let src: std::net::SocketAddr = src.parse()?;
        let dst: std::net::SocketAddr = dst.parse()?;
        let socket = if src.is_ipv4() {
            TcpSocket::new_v4()?
        } else {
            TcpSocket::new_v6()?
        };
        socket.bind(src)?;
        let mut tcp = timeout(Duration::from_secs(5), socket.connect(dst)).await??;
        tcp.write_all(b"out").await?;
        let mut buf = [0; 3];
        timeout(Duration::from_secs(5), tcp.read_exact(&mut buf)).await??;
        assert_eq!(&buf, b"out");
        let udp = UdpSocket::bind(src).await?;
        udp.send_to(b"udp", dst).await?;
        let (n, from) = timeout(Duration::from_secs(5), udp.recv_from(&mut buf)).await??;
        assert_eq!((n, from), (3, dst));
    }
    assert_eq!(handler.flows.lock().unwrap().len(), 4);

    task.abort();
    let _ = task.await;
    assert_eq!(
        ["-4", "-6"].map(|family| cmd_out("ip", &[family, "rule"])),
        rules
    );
    Ok(())
}

#[tokio::test]
#[ignore = "run inside isolated netns with CAP_NET_ADMIN and nft_ct"]
async fn contra_tun_preserves_server_replies_and_captures_bound_clients() -> Result<()> {
    check_inbound(RouteMode::ContraTun, Stack::Smoltcp, false).await
}

#[tokio::test]
#[ignore = "run inside isolated netns with CAP_NET_ADMIN and nft_ct"]
async fn contra_tun_system_relay() -> Result<()> {
    check_inbound(RouteMode::ContraTun, Stack::System, false).await
}

#[tokio::test]
#[ignore = "run inside isolated netns with CAP_NET_ADMIN and nft_ct"]
async fn contra_tun_mixed_with_auto_redirect() -> Result<()> {
    check_inbound(RouteMode::ContraTun, Stack::Mixed, true).await
}

#[tokio::test]
#[ignore = "run inside isolated netns with CAP_NET_ADMIN, nft_ct and nft_fib"]
async fn all_tun_passes_inbound_connections_through_the_device() -> Result<()> {
    check_inbound(RouteMode::AllTun, Stack::Smoltcp, false).await
}

#[tokio::test]
#[ignore = "run inside isolated netns with CAP_NET_ADMIN, nft_ct and nft_fib"]
async fn all_tun_system_relay() -> Result<()> {
    check_inbound(RouteMode::AllTun, Stack::System, false).await
}

#[tokio::test]
#[ignore = "run inside isolated netns with CAP_NET_ADMIN, nft_ct and nft_fib"]
async fn all_tun_mixed_with_auto_redirect() -> Result<()> {
    check_inbound(RouteMode::AllTun, Stack::Mixed, true).await
}

/// More that `all-tun` has to carry: a long answer and a fragmented datagram.
fn serve_bulk(address: &str) -> Result<()> {
    use std::io::Write;
    let tcp = std::net::TcpListener::bind(address)?;
    let udp = std::net::UdpSocket::bind(address)?;
    std::thread::spawn(move || {
        let (mut client, _) = tcp.accept().unwrap();
        client.write_all(&[7; 300_000]).unwrap();
    });
    std::thread::spawn(move || {
        let mut buf = [0; 4096];
        let (n, from) = udp.recv_from(&mut buf).unwrap();
        udp.send_to(&buf[..n], from).unwrap();
    });
    Ok(())
}

/// Another host connects to services here, and this host connects back to the same address.
async fn check_inbound(mode: RouteMode, stack: Stack, auto_redirect: bool) -> Result<()> {
    use std::io::{BufRead, BufReader, Write};
    use std::process::Stdio;
    use tokio::net::{TcpListener, TcpSocket, UdpSocket};

    calibox_transport::net::set_routing_mark(7001)?;
    let before = cmd_out("nft", &["list", "tables"]);
    let rules = ["-4", "-6"].map(|family| cmd_out("ip", &[family, "rule"]));
    let all = mode == RouteMode::AllTun;
    if all {
        for family in ["ipv4", "ipv6"] {
            std::fs::write(format!("/proc/sys/net/{family}/conf/all/forwarding"), "0")?;
        }
        // Values that turning forwarding on and off would lose.
        std::fs::write("/proc/sys/net/ipv4/conf/lo/forwarding", "1")?;
        std::fs::write("/proc/sys/net/ipv4/conf/all/accept_redirects", "0")?;
        // What a killed process leaves behind. The next one has to put the rule back.
        for family in ["-4", "-6"] {
            let local = ["lookup", "local"];
            cmd_out(
                "ip",
                &[&[family, "rule", "add", "pref", "8792"], &local[..]].concat(),
            );
            cmd_out(
                "ip",
                &[&[family, "rule", "del", "pref", "0"], &local[..]].concat(),
            );
        }
    }
    // A separate network namespace sends both TCP and UDP to local listeners.
    // Use a source behind the gateway so main's connected prefix cannot hide
    // a broken reply path. No named namespaces survive a failed assertion.
    let mut peer = Command::new("unshare")
        .args([
            "--net",
            "python3",
            "-uc",
            r#"
import socket, subprocess, sys
print('ready')
input()
def ip(args):
    subprocess.run(['ip'] + args.split(), check=True)
ip('link set lo up')
# The kernel cannot look for neighbours of 2001:db8::1 until the link-local address is ready.
for name in ('all', 'peer0'):
    with open(f'/proc/sys/net/ipv6/conf/{name}/accept_dad', 'w') as f:
        f.write('0')
ip('link set peer0 up')
ip('addr add 192.0.2.1/24 dev peer0')
ip('-6 addr add fd00:1::1/64 dev peer0 nodad')
ip('addr add 198.51.100.1/32 dev lo')
ip('-6 addr add 2001:db8::1/128 dev lo nodad')
for af, src, dst in [(socket.AF_INET,'198.51.100.1','192.0.2.2'),
                      (socket.AF_INET6,'2001:db8::1','fd00:1::2')]:
    for kind in (socket.SOCK_STREAM, socket.SOCK_DGRAM):
        with socket.socket(af,kind) as s:
            s.settimeout(5)
            s.bind((src,0))
            s.connect((dst,31001))
            for msg in (b'one', b'two'):
                s.sendall(msg)
                assert s.recv(3, socket.MSG_WAITALL) == msg
    if sys.argv[1] == 'true':
        subprocess.run(['ping','-c1','-W3','-I',src,dst], check=True, stdout=subprocess.DEVNULL)
        with socket.socket(af,socket.SOCK_STREAM) as s:
            s.settimeout(5)
            s.bind((src,0))
            try:
                s.connect((dst,31009))
                raise SystemExit('closed port accepted')
            except ConnectionRefusedError:
                pass
        with socket.socket(af,socket.SOCK_DGRAM) as s:
            s.settimeout(5)
            s.bind((src,0))
            s.connect((dst,31009))
            s.send(b'x')
            try:
                s.recv(1)
                raise SystemExit('closed UDP port answered')
            except ConnectionRefusedError:
                pass
        with socket.socket(af,socket.SOCK_STREAM) as s:
            s.settimeout(10)
            s.bind((src,0))
            s.connect((dst,31003))
            with s.makefile('rb') as f:
                assert len(f.read()) == 300000
        with socket.socket(af,socket.SOCK_DGRAM) as s:
            s.settimeout(5)
            s.bind((src,0))
            s.connect((dst,31003))
            # A veth drops frames above the MTU of the other end.
            ip('link set peer0 mtu 1400')
            s.send(b'z' * 3000)
            assert s.recv(4096) == b'z' * 3000
            ip('link set peer0 mtu 1500')
print('passed')
input()
"#,
            &all.to_string(),
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()?;
    let mut ready = String::new();
    let mut peer_out = BufReader::new(peer.stdout.take().unwrap());
    peer_out.read_line(&mut ready)?;
    assert_eq!(ready.trim(), "ready");
    cmd_out(
        "ip",
        &[
            "link",
            "add",
            "wan0",
            "type",
            "veth",
            "peer",
            "name",
            "peer0",
            "netns",
            &peer.id().to_string(),
        ],
    );
    cmd_out("ip", &["link", "set", "wan0", "up"]);
    cmd_out("ip", &["addr", "add", "192.0.2.2/24", "dev", "wan0"]);
    cmd_out(
        "ip",
        &["-6", "addr", "add", "fd00:1::2/64", "dev", "wan0", "nodad"],
    );
    cmd_out(
        "ip",
        &["route", "add", "default", "via", "192.0.2.1", "dev", "wan0"],
    );
    cmd_out(
        "ip",
        &[
            "-6",
            "route",
            "add",
            "default",
            "via",
            "fd00:1::1",
            "dev",
            "wan0",
        ],
    );
    std::fs::write("/proc/sys/net/ipv4/conf/wan0/rp_filter", "2")?;
    std::fs::write("/proc/sys/net/ipv6/conf/wan0/accept_ra", "1")?;
    let settings = || {
        [
            "ipv4/conf/all/forwarding",
            "ipv4/conf/default/forwarding",
            "ipv4/conf/lo/forwarding",
            "ipv4/conf/wan0/forwarding",
            "ipv4/conf/all/accept_redirects",
            "ipv4/ip_early_demux",
            "ipv6/conf/all/forwarding",
            "ipv6/conf/default/forwarding",
            "ipv6/conf/wan0/forwarding",
            "ipv6/conf/wan0/accept_ra",
        ]
        .map(|name| std::fs::read_to_string(format!("/proc/sys/net/{name}")).unwrap())
    };
    let settings_before = settings();
    let handler = Arc::new(EchoHandler::default());
    let config = Config {
        auto_route: true,
        stack,
        auto_redirect,
        linux: calibox_tun::LinuxOptions {
            route_mode: mode,
            routing_mark: 7001,
            ..Default::default()
        },
        addresses: vec!["172.19.0.1/30".into(), "fd00:19::1/126".into()],
        ..Config::default()
    };
    let service = prepare(config, "tun-in".into(), handler.clone()).await?;
    let task = tokio::spawn(service);
    if all {
        let [forward, _, _, _, _, demux, forward_v6, _, _, accept_ra] =
            settings().map(|value| value.trim().to_owned());
        assert_eq!(
            [forward, demux, forward_v6, accept_ra],
            ["1", "0", "1", "2"]
        );
    } else {
        assert_eq!(settings(), settings_before);
    }
    let servers = ["192.0.2.2:31001", "[fd00:1::2]:31001"];
    let mut listeners = Vec::new();
    for addr in servers {
        listeners.push((TcpListener::bind(addr).await?, UdpSocket::bind(addr).await?));
        if all {
            serve_bulk(&addr.replace("31001", "31003"))?;
        }
    }
    if all {
        // The peer still offers the larger segments of its own link.
        cmd_out("ip", &["link", "set", "wan0", "mtu", "1400"]);
    }
    writeln!(peer.stdin.as_mut().unwrap(), "go")?;
    timeout(Duration::from_secs(15), async {
        for (listener, udp) in listeners {
            let (mut tcp, _) = listener.accept().await?;
            let mut buf = [0; 3];
            for _ in 0..2 {
                tcp.read_exact(&mut buf).await?;
                tcp.write_all(&buf).await?;
            }
            for _ in 0..2 {
                let (n, from) = udp.recv_from(&mut buf).await?;
                udp.send_to(&buf[..n], from).await?;
            }
        }
        Ok::<_, std::io::Error>(())
    })
    .await??;
    let passed = tokio::task::spawn_blocking(move || {
        let mut line = String::new();
        peer_out.read_line(&mut line).map(|_| line)
    });
    assert_eq!(
        timeout(Duration::from_secs(40), passed).await???.trim(),
        "passed"
    );
    assert!(handler.flows.lock().unwrap().is_empty());
    // Unlike /sys, this belongs to the current network namespace.
    let devices = std::fs::read_to_string("/proc/net/dev")?;
    let through: u64 = devices
        .lines()
        .find_map(|line| line.trim().strip_prefix("calibox0:"))
        .and_then(|line| line.split_whitespace().nth(9))
        .unwrap()
        .parse()?;
    // Both directions of 600 KB, or nothing at all.
    assert_eq!(through > 400, all, "{through} packets entered the TUN");
    // A bound client using the very same address pair is a new connection.
    for (src, dst) in [
        ("192.0.2.2:0", "198.51.100.1:31002"),
        ("[fd00:1::2]:0", "[2001:db8::1]:31002"),
    ] {
        let src: std::net::SocketAddr = src.parse()?;
        let dst: std::net::SocketAddr = dst.parse()?;
        let socket = if src.is_ipv4() {
            TcpSocket::new_v4()?
        } else {
            TcpSocket::new_v6()?
        };
        socket.bind(src)?;
        let mut tcp = timeout(Duration::from_secs(5), socket.connect(dst)).await??;
        tcp.write_all(b"out").await?;
        let mut buf = [0; 3];
        timeout(Duration::from_secs(5), tcp.read_exact(&mut buf)).await??;
        assert_eq!(&buf, b"out");
        let udp = UdpSocket::bind(src).await?;
        udp.send_to(b"udp", dst).await?;
        let (n, from) = timeout(Duration::from_secs(5), udp.recv_from(&mut buf)).await??;
        assert_eq!((n, from), (3, dst));
        assert_eq!(&buf, b"udp");
    }
    assert_eq!(handler.flows.lock().unwrap().len(), 4);
    task.abort();
    let _ = task.await;
    assert_eq!(cmd_out("nft", &["list", "tables"]), before);
    assert_eq!(
        ["-4", "-6"].map(|family| cmd_out("ip", &[family, "rule"])),
        rules
    );
    assert_eq!(settings(), settings_before);
    // The veth pair disappears with the peer.
    writeln!(peer.stdin.take().unwrap(), "done")?;
    assert!(peer.wait()?.success());
    Ok(())
}

#[tokio::test]
#[ignore = "run inside isolated netns with CAP_NET_ADMIN"]
async fn default_addresses_take_ipv6_along_if_the_host_has_it() -> Result<()> {
    let _ = calibox_transport::net::set_routing_mark(7001);
    cmd_out("ip", &["link", "set", "lo", "up"]);
    let disable = "/proc/sys/net/ipv6/conf/default/disable_ipv6";
    for (value, count) in [("1", 1), ("0", 2)] {
        std::fs::write(disable, value)?;
        let config = Config {
            auto_route: true,
            linux: calibox_tun::LinuxOptions {
                routing_mark: 7001,
                ..Default::default()
            },
            ..Config::default()
        };
        assert_eq!(config.addresses.len(), count);
        let handler = Arc::new(EchoHandler::default());
        let task = tokio::spawn(prepare(config, "tun".into(), handler).await?);
        // The host has no default route, so only the TUN can take these.
        for target in &["198.51.100.42:443", "[2001:db8::42]:443"][..count] {
            let mut tcp = timeout(Duration::from_secs(3), TcpStream::connect(*target)).await??;
            tcp.write_all(b"tcp").await?;
            let mut buf = [0; 3];
            timeout(Duration::from_secs(3), tcp.read_exact(&mut buf)).await??;
            assert_eq!(&buf, b"tcp");
        }
        task.abort();
        let _ = task.await;
        tokio::time::sleep(Duration::from_millis(120)).await;
    }
    Ok(())
}
