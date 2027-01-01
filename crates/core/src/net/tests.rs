use super::*;
#[cfg(any(target_os = "linux", windows))]
use std::net::IpAddr;
use std::{
    io as stdio,
    net::{Ipv4Addr, Ipv6Addr, SocketAddr},
    time::Duration,
};

mod net_tests {
    use super::super::PRESSURE_LOCK;
    use super::*;
    use crate::net::io::{accept_error_is_fatal, pressure, record_result, resolve_udp_buffer_size};
    #[cfg(windows)]
    use crate::net::socket::set_unicast_interface;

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
            assert!(
                !accept_error_is_fatal(&stdio::Error::from_raw_os_error(code)),
                "{code}"
            );
        }
        for code in [libc::EBADF, libc::EINVAL, libc::ENOTSOCK] {
            assert!(
                accept_error_is_fatal(&stdio::Error::from_raw_os_error(code)),
                "{code}"
            );
        }
    }

    #[cfg(windows)]
    #[test]
    fn windows_accept_error_classification() {
        for code in [10053, 10054, 10050, 10051, 10060, 10065] {
            assert!(
                !accept_error_is_fatal(&stdio::Error::from_raw_os_error(code)),
                "{code}"
            );
        }
        for code in [10009, 10014, 10022, 10038, 10045] {
            assert!(
                accept_error_is_fatal(&stdio::Error::from_raw_os_error(code)),
                "{code}"
            );
        }
    }

    #[test]
    fn backoff_recovers_and_preserves_other_errors() {
        let _guard = PRESSURE_LOCK.blocking_lock();
        #[cfg(unix)]
        let (normal_code, exhausted_codes): (i32, &[i32]) = (
            libc::ECONNREFUSED,
            &[libc::EMFILE, libc::ENFILE, libc::ENOBUFS, libc::ENOMEM],
        );
        #[cfg(windows)]
        let (normal_code, exhausted_codes): (i32, &[i32]) = (10061, &[10024, 10055]);
        let normal = stdio::Error::from_raw_os_error(normal_code);
        assert!(!pressure::record(&normal));
        assert_eq!(
            record_result::<()>(Err(normal)).unwrap_err().raw_os_error(),
            Some(normal_code)
        );
        for &code in exhausted_codes {
            assert!(pressure::record(&stdio::Error::from_raw_os_error(code)));
            assert_eq!(
                check_capacity().unwrap_err().kind(),
                stdio::ErrorKind::WouldBlock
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
            stdio::ErrorKind::NotFound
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
        let stream = connect_addresses(&[dead_addr, live_addr], true.into(), Some(&he))
            .await
            .unwrap();
        assert_eq!(stream.peer_addr().unwrap(), live_addr);
        // ECONNREFUSED launches next attempt immediately without waiting 5s try_delay.
        // Windows only reports it after about 2s, because it sends the SYN again first.
        let limit = Duration::from_secs(if cfg!(windows) { 4 } else { 1 });
        assert!(started.elapsed() < limit);
    }

    #[test]
    fn bind_options_filters_address_families_and_validates_interface_names() {
        let v4: SocketAddr = "192.0.2.10:443".parse().unwrap();
        let v6: SocketAddr = "[2001:db8::10]:443".parse().unwrap();

        let only_v4 = BindOptions::default().with_ips(Some(Ipv4Addr::new(127, 0, 0, 2)), None);
        assert_eq!(only_v4.filter_addresses(&[v6, v4]).unwrap(), vec![v4]);
        assert_eq!(
            only_v4.filter_addresses(&[v6]).unwrap_err().kind(),
            stdio::ErrorKind::AddrNotAvailable
        );
        assert!(only_v4.local_udp_addr(true).is_ok());
        assert!(only_v4.local_udp_addr(false).is_err());

        let only_v6 = BindOptions::default().with_ips(None, Some(Ipv6Addr::LOCALHOST));
        assert_eq!(only_v6.filter_addresses(&[v4, v6]).unwrap(), vec![v6]);
        assert_eq!(
            only_v6.filter_addresses(&[v4]).unwrap_err().kind(),
            stdio::ErrorKind::AddrNotAvailable
        );
        assert!(only_v6.local_udp_addr(false).is_ok());
        assert!(only_v6.local_udp_addr(true).is_err());

        let dual =
            BindOptions::default().with_ips(Some(Ipv4Addr::LOCALHOST), Some(Ipv6Addr::LOCALHOST));
        assert_eq!(dual.filter_addresses(&[v4, v6]).unwrap(), vec![v4, v6]);

        assert!(validate_interface_name("eth0").is_ok());
        assert!(validate_interface_name("wg-wan0").is_ok());
        assert!(validate_interface_name("").is_err());
        assert!(validate_interface_name(" eth0").is_err());
        assert!(validate_interface_name("eth/0").is_err());
        #[cfg(unix)]
        assert!(validate_interface_name("0123456789abcdef").is_err());
        #[cfg(windows)]
        assert!(validate_interface_name("以太网").is_ok());

        let empty = BindOptions::default();
        assert!(empty.is_empty());
        let marked = BindOptions::default().with_routing_mark(Some(17217));
        assert!(!marked.is_empty());
        assert_ne!(marked, empty);
        assert_eq!(
            marked,
            BindOptions::default().with_routing_mark(Some(17217))
        );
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
            connect_addresses_with_bind(&candidates, false.into(), None, &bind_v4),
            tcp_srv.accept()
        );
        let client = client.unwrap();
        let (_srv_stream, peer_addr) = accepted.unwrap();
        assert_eq!(
            client.local_addr().unwrap().ip(),
            IpAddr::V4(Ipv4Addr::new(127, 0, 0, 2))
        );
        assert_eq!(peer_addr.ip(), IpAddr::V4(Ipv4Addr::new(127, 0, 0, 2)));

        // UDP outbound bound to 127.0.0.2 sends datagram to server on 127.0.0.1
        let udp_srv = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let std_udp = udp_socket_with_bind(true, &bind_v4).unwrap();
        let udp_cli = tokio::net::UdpSocket::from_std(std_udp).unwrap();
        udp_cli
            .send_to(b"ping", udp_srv.local_addr().unwrap())
            .await
            .unwrap();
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
    async fn a_wildcard_listener_takes_both_families() {
        use super::super::io::wildcard;
        let any: SocketAddr = "[::]:0".parse().unwrap();
        assert_eq!(wildcard(any, || true), any);
        assert_eq!(wildcard(any, || false), "0.0.0.0:0".parse().unwrap());
        let one: SocketAddr = "[::1]:0".parse().unwrap();
        assert_eq!(wildcard(one, || false), one);

        let _guard = PRESSURE_LOCK.lock().await;
        let tcp = listen_tcp_with_interface(any, false, None).unwrap();
        let udp = bind_udp_with_interface(any, None).unwrap();
        let localhost = Ipv4Addr::LOCALHOST;
        tokio::net::TcpStream::connect((localhost, tcp.local_addr().unwrap().port()))
            .await
            .unwrap();
        let client = tokio::net::UdpSocket::bind((localhost, 0)).await.unwrap();
        let port = udp.local_addr().unwrap().port();
        client.send_to(b"v4", (localhost, port)).await.unwrap();
        assert_eq!(udp.recv(&mut [0; 8]).await.unwrap(), 2);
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
            udp_recv_buffer_fixed: true,
            udp_send_buffer_fixed: false,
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
        #[cfg(any(unix, windows))]
        {
            assert!(socket2::SockRef::from(&client).keepalive().unwrap());
            assert!(socket2::SockRef::from(&server_stream).keepalive().unwrap());
            let udp = udp_socket_with_bind(true, &BindOptions::default()).unwrap();
            assert!(socket2::SockRef::from(&udp).recv_buffer_size().unwrap() >= 64 * 1024);
        }
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn macos_bind_interface_works_on_lo0_and_rejects_missing_interface() {
        for (domain, target) in [
            (socket2::Domain::IPV4, "127.0.0.1:0"),
            (socket2::Domain::IPV6, "[::1]:0"),
        ] {
            let tcp = socket2::Socket::new(domain, socket2::Type::STREAM, None).unwrap();
            bind_interface(&tcp, "lo0").unwrap();
            let missing = bind_interface(&tcp, "utun65530").unwrap_err();
            assert_eq!(missing.kind(), stdio::ErrorKind::NotFound);

            let udp = socket2::Socket::new(domain, socket2::Type::DGRAM, None).unwrap();
            bind_interface(&udp, "lo0").unwrap();
            udp.bind(&target.parse::<SocketAddr>().unwrap().into())
                .unwrap();
        }
    }

    #[cfg(windows)]
    #[tokio::test]
    async fn windows_udp_disables_connreset_and_tracks_local_ips() {
        let _guard = PRESSURE_LOCK.lock().await;
        assert!(is_local_ip(IpAddr::V4(Ipv4Addr::LOCALHOST)));
        assert!(is_local_ip(IpAddr::V6(Ipv6Addr::LOCALHOST)));
        // Reserve and drop a UDP port so sending to it triggers ICMP Port Unreachable.
        let closed_port = {
            let tmp = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
            tmp.local_addr().unwrap().port()
        };
        let std_sock = udp_socket_with_bind(true, &BindOptions::default()).unwrap();
        let sock = tokio::net::UdpSocket::from_std(std_sock).unwrap();
        sock.send_to(b"probe", SocketAddr::from(([127, 0, 0, 1], closed_port)))
            .await
            .unwrap();
        let mut buf = [0u8; 32];
        let res = tokio::time::timeout(Duration::from_millis(200), sock.recv_from(&mut buf)).await;
        // Must time out cleanly rather than returning WSAECONNRESET (10054).
        assert!(res.is_err(), "expected clean timeout, got {res:?}");
    }

    #[cfg(windows)]
    const WINDOWS_LOOPBACK: Option<u32> = Some(1);
    /// No interface has this index, so binding to it fails.
    #[cfg(windows)]
    const WINDOWS_NO_INTERFACE: Option<u32> = Some(0x00ff_fff0);

    #[cfg(windows)]
    fn windows_socket(ipv6: bool, only_v6: bool, kind: socket2::Type) -> socket2::Socket {
        let domain = if ipv6 {
            socket2::Domain::IPV6
        } else {
            socket2::Domain::IPV4
        };
        let socket = socket2::Socket::new(domain, kind, None).unwrap();
        if ipv6 {
            socket.set_only_v6(only_v6).unwrap();
        }
        socket
    }

    #[cfg(windows)]
    #[test]
    fn windows_interface_fails_only_for_the_family_of_the_socket() {
        let (lo, none) = (WINDOWS_LOOPBACK, WINDOWS_NO_INTERFACE);
        for kind in [socket2::Type::STREAM, socket2::Type::DGRAM] {
            // (IPv6, only IPv6, index for IPv4, index for IPv6, works)
            for (ipv6, only_v6, v4, v6, works) in [
                (false, false, lo, none, true),
                (false, false, none, lo, false),
                (true, true, none, lo, true),
                (true, true, lo, none, false),
                (true, false, lo, lo, true),
                (true, false, none, lo, false),
                (true, false, lo, none, false),
            ] {
                let socket = windows_socket(ipv6, only_v6, kind);
                let result = set_unicast_interface(&socket, v4, v6);
                assert_eq!(
                    result.is_ok(),
                    works,
                    "{kind:?} ipv6={ipv6} only_v6={only_v6} v4={v4:?} v6={v6:?}: {result:?}"
                );
            }
        }
    }

    #[cfg(windows)]
    #[test]
    fn windows_sockets_connect_through_their_interface() {
        let (lo, none) = (WINDOWS_LOOPBACK, WINDOWS_NO_INTERFACE);
        for (listen, target, ipv6, v4, v6) in [
            ("127.0.0.1:0", "127.0.0.1", false, lo, none),
            ("[::1]:0", "::1", true, none, lo),
            ("127.0.0.1:0", "::ffff:127.0.0.1", true, lo, lo),
        ] {
            let listener = std::net::TcpListener::bind(listen).unwrap();
            let port = listener.local_addr().unwrap().port();
            let target = SocketAddr::new(target.parse().unwrap(), port);
            let socket = windows_socket(ipv6, v4 == none, socket2::Type::STREAM);
            set_unicast_interface(&socket, v4, v6).unwrap();
            socket.connect(&target.into()).unwrap();
        }
    }

    #[cfg(windows)]
    #[tokio::test]
    async fn windows_interface_name_connects_over_loopback() {
        let _guard = PRESSURE_LOCK.lock().await;
        let bind = BindOptions::default().with_interface(Some("loopback_0"));
        for ip in [
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            IpAddr::V6(Ipv6Addr::LOCALHOST),
        ] {
            let listener = tokio::net::TcpListener::bind((ip, 0)).await.unwrap();
            let addr = listener.local_addr().unwrap();
            connect_addresses_with_bind(&[addr], false.into(), None, &bind)
                .await
                .unwrap();

            let server = tokio::net::UdpSocket::bind((ip, 0)).await.unwrap();
            let client = udp_socket_with_bind(ip.is_ipv4(), &bind).unwrap();
            client
                .send_to(b"ping", server.local_addr().unwrap())
                .unwrap();
            let mut buf = [0u8; 8];
            let (n, _) = server.recv_from(&mut buf).await.unwrap();
            assert_eq!(&buf[..n], b"ping");
        }
    }

    #[test]
    fn a_profile_does_not_shrink_the_udp_buffer_of_a_tunnel() {
        const K: usize = 1024;
        for (configured, fixed, preferred, expected) in [
            (512 * K, false, 7168 * K, 7168 * K),
            (8192 * K, false, 7168 * K, 8192 * K),
            (64 * K, true, 7168 * K, 64 * K),
            (8192 * K, true, 1024 * K, 8192 * K),
            (0, false, 7168 * K, 7168 * K),
            (0, true, 7168 * K, 7168 * K),
            (0, false, 0, 0),
        ] {
            let size = resolve_udp_buffer_size(configured, fixed, preferred);
            assert_eq!(size, expected, "{configured} {fixed} {preferred}");
        }
    }

    #[tokio::test]
    async fn apply_tcp_stream_options_is_public_and_applies_settings() {
        let _guard = PRESSURE_LOCK.lock().await;
        struct ResetGuard;
        impl Drop for ResetGuard {
            fn drop(&mut self) {
                configure_socket_tuning(SocketTuning::default());
            }
        }
        let _reset = ResetGuard;

        configure_socket_tuning(SocketTuning {
            tcp_nodelay: false,
            tcp_keepalive_secs: 30,
            ..Default::default()
        });
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (client, accepted) =
            tokio::join!(tokio::net::TcpStream::connect(addr), listener.accept());
        let client = client.unwrap();
        let _server = accepted.unwrap();
        apply_tcp_stream_options(&client);
        assert!(!client.nodelay().unwrap());
        assert!(socket2::SockRef::from(&client).keepalive().unwrap());
    }
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn tcp_congestion_falls_back_and_stays_socket_local() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpStream;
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
            let got = tcp_cc::apply_tcp_congestion(&client, &bbr, 7);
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
    // CALIBOX_TCPCC_HOOK=1 (set in the tools/kernel/ebpf/tcp-cc VM run) asserts the hook is attached.
    let hook = std::env::var_os("CALIBOX_TCPCC_HOOK").is_some();
    for prefer in [CcImpl::Ebpf, CcImpl::Kernel] {
        let brutal = TcpCongestion::Brutal {
            rate: 1_250_000,
            cwnd_gain: 20,
            prefer,
        };
        let got = tcp_cc::apply_tcp_congestion(&client, &brutal, 7);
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
