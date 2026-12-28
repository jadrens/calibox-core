use super::*;
use crate::{Config, serve};
use async_trait::async_trait;
use calibox_transport::Stream;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt, duplex},
    net::UnixDatagram,
};

impl PacketDevice for UnixDatagram {
    async fn read_packet(&self, buf: &mut [u8]) -> io::Result<usize> {
        self.recv(buf).await
    }

    async fn write_packet(&self, packet: &[u8]) -> io::Result<usize> {
        self.send(packet).await
    }
}

struct Mock;

#[async_trait]
impl Handler for Mock {
    async fn connect(&self, flow: Flow) -> Result<Stream> {
        assert_eq!(flow.origin.client.inbound, "vpn");
        assert_eq!(
            flow.origin.client.source,
            "192.0.2.1:32000".parse().unwrap()
        );
        assert_eq!(flow.target.host, "198.51.100.7");
        assert_eq!(flow.target.port, 443);
        let (client, mut remote) = duplex(64);
        tokio::spawn(async move {
            let mut data = [0; 4];
            remote.read_exact(&mut data).await.unwrap();
            assert_eq!(&data, b"ping");
            remote.write_all(b"pong").await.unwrap();
        });
        Ok(Box::new(client))
    }

    async fn exchange(&self, flow: Flow, payload: Vec<u8>) -> Result<Vec<u8>> {
        assert_eq!(flow.origin.client.inbound, "vpn");
        if flow.target.port == 53 {
            assert_eq!(flow.target.host, "198.51.100.7");
            assert_eq!(payload, b"query");
            return Ok(b"answer".to_vec());
        }
        assert_eq!(
            flow.origin.client.source,
            "[2001:db8::1]:32000".parse().unwrap()
        );
        assert_eq!(flow.target.host, "2001:db8::2");
        assert_eq!(flow.target.port, 443);
        ensure!(payload != b"denied", "blocked by route");
        Ok(payload)
    }
}

async fn with_stack(test: impl AsyncFnOnce(UnixDatagram)) {
    let (host, device) = UnixDatagram::pair().unwrap();
    let service = run(device, Config::default(), "vpn".into(), Arc::new(Mock));
    tokio::select! {
        result = service => panic!("stack stopped: {result:?}"),
        result = timeout(Duration::from_secs(3), test(host)) => result.unwrap(),
    }
}

#[tokio::test]
async fn udp_v6_preserves_endpoints_and_empty_payload_after_malformed_packet() {
    with_stack(async |host| {
        host.send(&[0x45, 0, 0]).await.unwrap();
        let src = "2001:db8::1".parse::<std::net::Ipv6Addr>().unwrap();
        let dst = "2001:db8::2".parse::<std::net::Ipv6Addr>().unwrap();
        for payload in [b"some bytes".as_slice(), b""] {
            let mut request = Vec::new();
            PacketBuilder::ipv6(src.octets(), dst.octets(), 64)
                .udp(32000, 443)
                .write(&mut request, payload)
                .unwrap();
            host.send(&request).await.unwrap();
            let mut reply = [0; 128];
            let n = host.recv(&mut reply).await.unwrap();
            let ip = IpSlice::from_slice(&reply[..n]).unwrap();
            assert_eq!(ip.source_addr(), dst);
            assert_eq!(ip.destination_addr(), src);
            let udp = UdpSlice::from_slice(ip.payload().payload).unwrap();
            assert_eq!((udp.source_port(), udp.destination_port()), (443, 32000));
            assert_eq!(udp.payload(), payload);
        }
    })
    .await;
}

#[tokio::test]
async fn udp_dns_reaches_handler_and_preserves_original_resolver() {
    with_stack(async |host| {
        let mut request = Vec::new();
        PacketBuilder::ipv4([192, 0, 2, 1], [198, 51, 100, 7], 64)
            .udp(32000, 53)
            .write(&mut request, b"query")
            .unwrap();
        host.send(&request).await.unwrap();
        let mut buf = [0; 256];
        let n = host.recv(&mut buf).await.unwrap();
        let ip = IpSlice::from_slice(&buf[..n]).unwrap();
        assert_eq!(ip.source_addr().to_string(), "198.51.100.7");
        assert_eq!(ip.destination_addr().to_string(), "192.0.2.1");
        let udp = UdpSlice::from_slice(ip.payload().payload).unwrap();
        assert_eq!((udp.source_port(), udp.destination_port()), (53, 32000));
        assert_eq!(udp.payload(), b"answer");
    })
    .await;
}

#[tokio::test]
async fn tcp_handshake_and_bidirectional_payload() {
    with_stack(async |host| {
        let build = |seq| {
            PacketBuilder::ipv4([192, 0, 2, 1], [198, 51, 100, 7], 64).tcp(32000, 443, seq, 65535)
        };
        let mut request = Vec::new();
        build(100).syn().write(&mut request, &[]).unwrap();
        host.send(&request).await.unwrap();
        let mut buf = [0; 1500];
        let n = host.recv(&mut buf).await.unwrap();
        let ip = IpSlice::from_slice(&buf[..n]).unwrap();
        let syn_ack = TcpSlice::from_slice(ip.payload().payload).unwrap();
        assert!(syn_ack.syn() && syn_ack.ack());
        assert_eq!(syn_ack.acknowledgment_number(), 101);
        let ack = syn_ack.sequence_number().wrapping_add(1);
        request.clear();
        build(101).ack(ack).write(&mut request, &[]).unwrap();
        host.send(&request).await.unwrap();
        request.clear();
        build(101)
            .ack(ack)
            .psh()
            .write(&mut request, b"ping")
            .unwrap();
        host.send(&request).await.unwrap();
        loop {
            let n = host.recv(&mut buf).await.unwrap();
            let ip = IpSlice::from_slice(&buf[..n]).unwrap();
            let tcp = TcpSlice::from_slice(ip.payload().payload).unwrap();
            assert_eq!((tcp.source_port(), tcp.destination_port()), (443, 32000));
            if !tcp.payload().is_empty() {
                assert_eq!(tcp.payload(), b"pong");
                break;
            }
        }
    })
    .await;
}

#[tokio::test]
async fn rejected_udp_does_not_generate_a_reply() {
    let dispatcher = Dispatcher::new("vpn".into(), Arc::new(Mock), 0);
    let mut sessions = calibox_transport::udp::Sessions::new(1);
    dispatcher.udp(
        &mut sessions,
        "[2001:db8::1]:32000".parse().unwrap(),
        "[2001:db8::2]:443".parse().unwrap(),
        None,
        b"denied".to_vec(),
    );
    assert!(
        timeout(Duration::from_millis(50), sessions.recv())
            .await
            .is_err()
    );
}

#[tokio::test]
async fn validates_config_before_opening_device() {
    let config = Config {
        addresses: vec!["invalid".into()],
        ..Config::default()
    };
    let err = serve(config, "vpn".into(), Arc::new(Mock))
        .await
        .unwrap_err();
    assert!(err.to_string().contains("CIDR"));
}

async fn with_config(config: Config, test: impl AsyncFnOnce(UnixDatagram)) {
    let (host, device) = UnixDatagram::pair().unwrap();
    let service = run(device, config, "vpn".into(), Arc::new(Mock));
    tokio::select! {
        result = service => panic!("stack stopped: {result:?}"),
        result = timeout(Duration::from_secs(3), test(host)) => result.unwrap(),
    }
}

#[tokio::test]
async fn icmpv4_and_icmpv6_echo_reply_and_forward_modes() {
    let local_cfg = Config {
        forward_icmp: crate::ForwardIcmp::Local,
        ..Config::default()
    };
    with_config(local_cfg, async |host| {
        // ICMPv4 Echo Request
        let mut req4 = Vec::new();
        PacketBuilder::ipv4([192, 0, 2, 1], [198, 51, 100, 7], 64)
            .icmpv4_echo_request(0x0042, 3)
            .write(&mut req4, b"hello-icmp4")
            .unwrap();
        host.send(&req4).await.unwrap();
        let mut buf = [0u8; 1500];
        let n = host.recv(&mut buf).await.unwrap();
        let ip = IpSlice::from_slice(&buf[..n]).unwrap();
        assert_eq!(ip.source_addr().to_string(), "198.51.100.7");
        assert_eq!(ip.destination_addr().to_string(), "192.0.2.1");
        let icmp4 = etherparse::Icmpv4Slice::from_slice(ip.payload().payload).unwrap();
        assert!(matches!(
            icmp4.icmp_type(),
            etherparse::Icmpv4Type::EchoReply(e) if e.id == 0x0042 && e.seq == 3
        ));
        assert_eq!(icmp4.payload(), b"hello-icmp4");

        // ICMPv6 Echo Request
        let src6 = "2001:db8::1".parse::<std::net::Ipv6Addr>().unwrap();
        let dst6 = "2001:db8::2".parse::<std::net::Ipv6Addr>().unwrap();
        let mut req6 = Vec::new();
        PacketBuilder::ipv6(src6.octets(), dst6.octets(), 64)
            .icmpv6_echo_request(0x0099, 5)
            .write(&mut req6, b"hello-icmp6")
            .unwrap();
        host.send(&req6).await.unwrap();
        let n = host.recv(&mut buf).await.unwrap();
        let ip6 = IpSlice::from_slice(&buf[..n]).unwrap();
        assert_eq!(ip6.source_addr(), dst6);
        assert_eq!(ip6.destination_addr(), src6);
        let icmp6 = etherparse::Icmpv6Slice::from_slice(ip6.payload().payload).unwrap();
        assert!(matches!(
            icmp6.icmp_type(),
            etherparse::Icmpv6Type::EchoReply(e) if e.id == 0x0099 && e.seq == 5
        ));
        assert_eq!(icmp6.payload(), b"hello-icmp6");
    })
    .await;

    // Default (`forward-icmp: blackhole`) drops Echo Requests silently.
    with_config(Config::default(), async |host| {
        let mut req4 = Vec::new();
        PacketBuilder::ipv4([192, 0, 2, 1], [198, 51, 100, 7], 64)
            .icmpv4_echo_request(1, 1)
            .write(&mut req4, b"quiet")
            .unwrap();
        host.send(&req4).await.unwrap();
        let mut buf = [0u8; 256];
        assert!(
            timeout(Duration::from_millis(80), host.recv(&mut buf))
                .await
                .is_err()
        );
    })
    .await;
}

#[tokio::test]
async fn fragmented_udp_and_icmp_over_mtu_1420() {
    let config = Config {
        mtu: 1420,
        endpoint_independent_nat: true,
        max_tcp_sessions: 0,
        max_udp_sessions: 0,
        ..Config::default()
    };
    with_config(config, async |host| {
        let src6 = "2001:db8::1".parse::<std::net::Ipv6Addr>().unwrap();
        let dst6 = "2001:db8::2".parse::<std::net::Ipv6Addr>().unwrap();
        let payload: Vec<u8> = (0..2200).map(|i| (i % 251) as u8).collect();
        let mut full = Vec::new();
        PacketBuilder::ipv6(src6.octets(), dst6.octets(), 64)
            .udp(32000, 443)
            .write(&mut full, &payload)
            .unwrap();
        let frags = frag::fragment_if_needed(full, 1420).unwrap();
        assert!(frags.len() >= 2);
        // Send fragments out of order
        for f in frags.iter().rev() {
            host.send(f).await.unwrap();
        }
        // Receive fragmented reply packets, each <= 1420 bytes, and reassemble
        let mut client_reasm = frag::Reassembler::default();
        let mut buf = [0u8; 2048];
        let rebuilt = loop {
            let n = host.recv(&mut buf).await.unwrap();
            assert!(n <= 1420, "outbound packet {n} exceeded MTU 1420");
            if let Some(pkt) = client_reasm.push(&buf[..n], Instant::now()) {
                break pkt;
            }
        };
        let ip = IpSlice::from_slice(&rebuilt).unwrap();
        assert_eq!(ip.source_addr(), dst6);
        assert_eq!(ip.destination_addr(), src6);
        let udp = UdpSlice::from_slice(ip.payload().payload).unwrap();
        assert_eq!(udp.payload(), payload.as_slice());
    })
    .await;
}

#[test]
fn tcp_limit_is_shared_and_released_on_drop() {
    let stack = Arc::new(Dispatcher::new("vpn".into(), Arc::new(Mock), 1));
    let redirect = stack.clone();
    let slot = stack.reserve_tcp().unwrap();
    assert!(redirect.reserve_tcp().is_none());
    assert!(stack.last_overflow.lock().unwrap().is_some());
    drop(slot);
    assert!(redirect.reserve_tcp().is_some());
}

struct RejectTcp;

#[async_trait]
impl Handler for RejectTcp {
    async fn connect(&self, _flow: Flow) -> Result<Stream> {
        anyhow::bail!("rejected by rule")
    }
}

#[tokio::test]
async fn rejected_tcp_sends_rst_to_client() {
    let (host, device) = UnixDatagram::pair().unwrap();
    let service = run(device, Config::default(), "vpn".into(), Arc::new(RejectTcp));
    let test = async {
        let mut syn = Vec::new();
        PacketBuilder::ipv4([192, 0, 2, 1], [198, 51, 100, 7], 64)
            .tcp(32001, 443, 500, 65535)
            .syn()
            .write(&mut syn, &[])
            .unwrap();
        host.send(&syn).await.unwrap();
        let mut buf = [0u8; 1500];
        loop {
            let n = host.recv(&mut buf).await.unwrap();
            let ip = IpSlice::from_slice(&buf[..n]).unwrap();
            let tcp = TcpSlice::from_slice(ip.payload().payload).unwrap();
            assert_eq!((tcp.source_port(), tcp.destination_port()), (443, 32001));
            if tcp.rst() {
                assert_eq!(tcp.acknowledgment_number(), 501);
                break;
            }
        }
    };
    tokio::select! {
        result = service => panic!("stack stopped: {result:?}"),
        result = timeout(Duration::from_secs(3), test) => result.unwrap(),
    }
}

struct CountingHoldTcp {
    connects: Arc<std::sync::atomic::AtomicUsize>,
    release: Arc<tokio::sync::Notify>,
}

#[async_trait]
impl Handler for CountingHoldTcp {
    async fn connect(&self, _flow: Flow) -> Result<Stream> {
        self.connects
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        let (client, _remote) = duplex(64);
        self.release.notified().await;
        Ok(Box::new(client))
    }
}

#[tokio::test]
async fn syn_retransmit_is_deduplicated_and_limit_is_enforced_synchronously() {
    let connects = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let release = Arc::new(tokio::sync::Notify::new());
    let handler = Arc::new(CountingHoldTcp {
        connects: connects.clone(),
        release: release.clone(),
    });
    let config = Config {
        max_tcp_sessions: 1,
        ..Config::default()
    };
    let (host, device) = UnixDatagram::pair().unwrap();
    let service = run(device, config, "vpn".into(), handler);
    let test = async {
        let mut syn1 = Vec::new();
        PacketBuilder::ipv4([192, 0, 2, 1], [198, 51, 100, 7], 64)
            .tcp(32010, 443, 1000, 65535)
            .syn()
            .write(&mut syn1, &[])
            .unwrap();
        // Send initial SYN and an immediate retransmit of the exact same 4-tuple.
        host.send(&syn1).await.unwrap();
        host.send(&syn1).await.unwrap();

        // Also send a second distinct 4-tuple SYN that must be dropped due to max_tcp_sessions=1.
        let mut syn2 = Vec::new();
        PacketBuilder::ipv4([192, 0, 2, 1], [198, 51, 100, 8], 64)
            .tcp(32011, 443, 2000, 65535)
            .syn()
            .write(&mut syn2, &[])
            .unwrap();
        host.send(&syn2).await.unwrap();

        // Wait for SYN-ACK of the first connection.
        let mut buf = [0u8; 1500];
        let n = host.recv(&mut buf).await.unwrap();
        let ip = IpSlice::from_slice(&buf[..n]).unwrap();
        let tcp = TcpSlice::from_slice(ip.payload().payload).unwrap();
        assert!(tcp.syn() && tcp.ack());
        assert_eq!(tcp.destination_port(), 32010);

        tokio::time::sleep(Duration::from_millis(80)).await;
        assert_eq!(connects.load(std::sync::atomic::Ordering::SeqCst), 1);
        release.notify_waiters();
    };
    tokio::select! {
        result = service => panic!("stack stopped: {result:?}"),
        result = timeout(Duration::from_secs(3), test) => result.unwrap(),
    }
}

struct FlakyWriteDevice {
    inner: UnixDatagram,
    fail_once: std::sync::atomic::AtomicBool,
}

impl PacketDevice for FlakyWriteDevice {
    async fn read_packet(&self, buf: &mut [u8]) -> io::Result<usize> {
        self.inner.recv(buf).await
    }

    async fn write_packet(&self, packet: &[u8]) -> io::Result<usize> {
        if self
            .fail_once
            .swap(false, std::sync::atomic::Ordering::SeqCst)
        {
            return Err(io::Error::other("simulated transient TUN write error"));
        }
        self.inner.send(packet).await
    }
}

#[tokio::test]
async fn transient_write_error_does_not_terminate_smoltcp_loop() {
    let (host, device) = UnixDatagram::pair().unwrap();
    let flaky = FlakyWriteDevice {
        inner: device,
        fail_once: std::sync::atomic::AtomicBool::new(true),
    };
    let local_cfg = Config {
        forward_icmp: crate::ForwardIcmp::Local,
        ..Config::default()
    };
    let service = run(flaky, local_cfg, "vpn".into(), Arc::new(Mock));
    let test = async {
        // First ICMP echo reply hits the simulated write error and is dropped without exiting.
        let mut req = Vec::new();
        PacketBuilder::ipv4([192, 0, 2, 1], [198, 51, 100, 7], 64)
            .icmpv4_echo_request(1, 1)
            .write(&mut req, b"first")
            .unwrap();
        host.send(&req).await.unwrap();

        // Second ICMP echo reply succeeds, proving the TUN loop is still alive.
        req.clear();
        PacketBuilder::ipv4([192, 0, 2, 1], [198, 51, 100, 7], 64)
            .icmpv4_echo_request(1, 2)
            .write(&mut req, b"second")
            .unwrap();
        host.send(&req).await.unwrap();

        let mut buf = [0u8; 1500];
        let n = host.recv(&mut buf).await.unwrap();
        let ip = IpSlice::from_slice(&buf[..n]).unwrap();
        let icmp4 = etherparse::Icmpv4Slice::from_slice(ip.payload().payload).unwrap();
        assert_eq!(icmp4.payload(), b"second");
    };
    tokio::select! {
        result = service => panic!("stack stopped on transient write error: {result:?}"),
        result = timeout(Duration::from_secs(3), test) => result.unwrap(),
    }
}

struct MockIcmpForwarder {
    seen: std::sync::Mutex<Vec<Flow>>,
}

#[async_trait]
impl Handler for MockIcmpForwarder {
    async fn connect(&self, _flow: Flow) -> Result<Stream> {
        anyhow::bail!("unexpected tcp")
    }
    async fn ping_icmp(
        &self,
        flow: Flow,
        echo: calibox_transport::icmp::IcmpEchoRequest,
    ) -> Result<calibox_transport::icmp::IcmpEchoReply> {
        self.seen.lock().unwrap().push(flow);
        Ok(calibox_transport::icmp::IcmpEchoReply {
            id: echo.id,
            seq: echo.seq,
            ttl: 47,
            payload: echo.payload,
        })
    }
}

#[tokio::test]
async fn routes_pings_and_keeps_the_ttl() {
    let (host, device) = UnixDatagram::pair().unwrap();
    let mock = Arc::new(MockIcmpForwarder {
        seen: std::sync::Mutex::new(Vec::new()),
    });
    let cfg = Config {
        forward_icmp: crate::ForwardIcmp::Route,
        ..Config::default()
    };
    let service = run(device, cfg, "utun-test".into(), mock.clone());
    let check = async {
        let mut req = Vec::new();
        PacketBuilder::ipv4([172, 17, 20, 101], [8, 210, 189, 160], 64)
            .icmpv4_echo_request(0x1357, 9)
            .write(&mut req, b"real-rtt")
            .unwrap();
        host.send(&req).await.unwrap();
        let mut buf = [0u8; 1500];
        let n = host.recv(&mut buf).await.unwrap();
        assert_eq!(buf[8], 47, "expected forwarded TTL=47 in IPv4 header");
        let ip = IpSlice::from_slice(&buf[..n]).unwrap();
        let icmp4 = etherparse::Icmpv4Slice::from_slice(ip.payload().payload).unwrap();
        assert!(matches!(
            icmp4.icmp_type(),
            etherparse::Icmpv4Type::EchoReply(e) if e.id == 0x1357 && e.seq == 9
        ));
        assert_eq!(icmp4.payload(), b"real-rtt");
    };
    tokio::select! {
        res = service => panic!("service exited: {res:?}"),
        res = timeout(Duration::from_secs(3), check) => res.unwrap(),
    }
    let seen = mock.seen.lock().unwrap();
    assert_eq!(seen.len(), 1);
    assert_eq!(
        seen[0].target.addr().unwrap(),
        ([8, 210, 189, 160], 0).into()
    );
    assert_eq!(seen[0].origin.client.source, ([172, 17, 20, 101], 0).into());
    assert_eq!(seen[0].origin.client.inbound, "utun-test");
}

#[tokio::test]
async fn drops_tcp_packets_with_corrupted_ip_or_tcp_checksum() {
    with_stack(async |host| {
        let build_syn = || {
            let mut pkt = Vec::new();
            PacketBuilder::ipv4([192, 0, 2, 1], [198, 51, 100, 7], 64)
                .tcp(32050, 443, 900, 65535)
                .syn()
                .write(&mut pkt, &[])
                .unwrap();
            pkt
        };

        // Bad IPv4 header checksum
        let mut bad_ip = build_syn();
        bad_ip[10] ^= 0xff;
        host.send(&bad_ip).await.unwrap();

        // Bad TCP checksum
        let mut bad_tcp = build_syn();
        bad_tcp[20 + 16] ^= 0xff;
        host.send(&bad_tcp).await.unwrap();

        let mut buf = [0u8; 256];
        assert!(
            timeout(Duration::from_millis(80), host.recv(&mut buf))
                .await
                .is_err()
        );

        // Valid SYN on the same 4-tuple still succeeds immediately
        let good = build_syn();
        host.send(&good).await.unwrap();
        let n = host.recv(&mut buf).await.unwrap();
        let ip = IpSlice::from_slice(&buf[..n]).unwrap();
        let syn_ack = TcpSlice::from_slice(ip.payload().payload).unwrap();
        assert!(syn_ack.syn() && syn_ack.ack());
    })
    .await;
}

#[tokio::test]
async fn dispatcher_from_config_propagates_user_to_flows() {
    struct UserRecorder(std::sync::Mutex<Option<Option<usize>>>);

    #[async_trait]
    impl Handler for UserRecorder {
        async fn connect(&self, _flow: Flow) -> Result<Stream> {
            unreachable!()
        }

        async fn exchange(&self, flow: Flow, payload: Vec<u8>) -> Result<Vec<u8>> {
            *self.0.lock().unwrap() = Some(flow.origin.client.user);
            Ok(payload)
        }
    }

    let (host, device) = UnixDatagram::pair().unwrap();
    let handler = Arc::new(UserRecorder(std::sync::Mutex::new(None)));
    let config = Config {
        user: Some(7),
        ..Config::default()
    };
    let dispatcher = Dispatcher::from_config("lfp-in".into(), handler.clone(), &config, false);
    let service = run_tun(device, config, dispatcher, false, None);

    let send_recv = async {
        let mut request = Vec::new();
        PacketBuilder::ipv4([192, 0, 2, 1], [198, 51, 100, 7], 64)
            .udp(32000, 53)
            .write(&mut request, b"query")
            .unwrap();
        host.send(&request).await.unwrap();
        let mut reply = [0; 128];
        let n = host.recv(&mut reply).await.unwrap();
        assert!(n > 0);
    };

    tokio::select! {
        result = service => panic!("service stopped: {result:?}"),
        result = timeout(Duration::from_secs(3), send_recv) => result.unwrap(),
    }
    assert_eq!(*handler.0.lock().unwrap(), Some(Some(7)));
}
