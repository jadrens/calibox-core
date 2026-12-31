//! Root smoke test for macOS `utun` + `smoltcp` using scoped test routes
//! (`198.51.100.0/24` and `2001:db8:ca11::/48`) so the host default route is untouched.
#![cfg(target_os = "macos")]

use std::{
    collections::HashSet,
    net::SocketAddr,
    process::Command,
    sync::{Arc, Mutex},
    time::Duration,
};

use anyhow::Result;
use async_trait::async_trait;
use calibox_transport::{CancellationToken, Flow, Handler, Stream, TcpSession};
use calibox_tun::{Config, ForwardIcmp, Stack, prepare};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt, copy, duplex, split},
    net::{TcpStream, UdpSocket},
    time::timeout,
};

#[derive(Default)]
struct EchoHandler {
    flows: Mutex<Vec<Flow>>,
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
        Ok((stream, CancellationToken::default()))
    }

    async fn exchange(&self, flow: Flow, payload: Vec<u8>) -> Result<Vec<u8>> {
        self.flows.lock().unwrap().push(flow);
        Ok(payload)
    }
}

fn list_utun_ifaces() -> HashSet<String> {
    let out = Command::new("ifconfig")
        .arg("-l")
        .output()
        .expect("ifconfig -l");
    String::from_utf8_lossy(&out.stdout)
        .split_whitespace()
        .filter(|n| n.starts_with("utun"))
        .map(str::to_owned)
        .collect()
}

struct ScopedRoutes {
    undo: Vec<Vec<String>>,
}

impl ScopedRoutes {
    fn new() -> Self {
        Self { undo: Vec::new() }
    }

    fn add(&mut self, ipv6: bool, cidr: &str, ifname: &str) {
        let mut add = vec!["-n", "add"];
        let mut del = vec!["-n", "delete"];
        if ipv6 {
            add.push("-inet6");
            del.push("-inet6");
        }
        add.extend(["-net", cidr, "-interface", ifname]);
        del.extend(["-net", cidr, "-interface", ifname]);
        let status = Command::new("route")
            .args(&add)
            .status()
            .expect("route add");
        assert!(status.success(), "route {:?} failed", add);
        self.undo.push(del.into_iter().map(str::to_owned).collect());
    }
}

impl Drop for ScopedRoutes {
    fn drop(&mut self) {
        for args in self.undo.iter().rev() {
            let _ = Command::new("route").args(args).status();
        }
    }
}

#[tokio::test]
#[ignore = "requires root on macOS to open utun"]
async fn macos_utun_smoke_v4_v6_tcp_udp_and_dns() -> Result<()> {
    let before = list_utun_ifaces();
    let handler = Arc::new(EchoHandler::default());
    let config = Config {
        device: "utun".into(),
        stack: Stack::Smoltcp,
        mtu: 1420,
        addresses: vec!["172.19.250.1/30".into(), "fdfe:dcba:9876:250::1/126".into()],
        auto_route: false,
        dns_hijack: true,
        forward_icmp: ForwardIcmp::Local,
        ..Config::default()
    };

    let service = prepare(config, "tun-in".into(), handler.clone()).await?;
    let task = tokio::spawn(service);

    let after = list_utun_ifaces();
    let ifname = after
        .difference(&before)
        .next()
        .expect("new utun interface should appear")
        .clone();

    let mut routes = ScopedRoutes::new();
    routes.add(false, "198.51.100.0/24", &ifname);
    routes.add(true, "2001:db8:ca11::/48", &ifname);

    // 1. IPv4 TCP echo through utun
    let dst_v4_tcp: SocketAddr = "198.51.100.10:8080".parse()?;
    let mut tcp4 = timeout(Duration::from_secs(5), TcpStream::connect(dst_v4_tcp)).await??;
    tcp4.write_all(b"hello-v4-tcp").await?;
    let mut buf4 = [0u8; 12];
    timeout(Duration::from_secs(5), tcp4.read_exact(&mut buf4)).await??;
    assert_eq!(&buf4, b"hello-v4-tcp");
    drop(tcp4);

    // 2. IPv6 TCP echo through utun
    let dst_v6_tcp: SocketAddr = "[2001:db8:ca11::10]:8080".parse()?;
    let mut tcp6 = timeout(Duration::from_secs(5), TcpStream::connect(dst_v6_tcp)).await??;
    tcp6.write_all(b"hello-v6-tcp").await?;
    let mut buf6 = [0u8; 12];
    timeout(Duration::from_secs(5), tcp6.read_exact(&mut buf6)).await??;
    assert_eq!(&buf6, b"hello-v6-tcp");
    drop(tcp6);

    // 3. IPv4 UDP & port-53 DNS query through utun
    let udp4 = UdpSocket::bind("0.0.0.0:0").await?;
    udp4.send_to(b"hello-v4-udp", "198.51.100.11:9000").await?;
    let mut ubuf = [0u8; 64];
    let (n, _) = timeout(Duration::from_secs(5), udp4.recv_from(&mut ubuf)).await??;
    assert_eq!(&ubuf[..n], b"hello-v4-udp");

    udp4.send_to(b"dns-probe-53", "198.51.100.53:53").await?;
    let (n, _) = timeout(Duration::from_secs(5), udp4.recv_from(&mut ubuf)).await??;
    assert_eq!(&ubuf[..n], b"dns-probe-53");

    // 4. IPv6 UDP echo through utun
    let udp6 = UdpSocket::bind("[::]:0").await?;
    udp6.send_to(b"hello-v6-udp", "[2001:db8:ca11::11]:9000")
        .await?;
    let (n, _) = timeout(Duration::from_secs(5), udp6.recv_from(&mut ubuf)).await??;
    assert_eq!(&ubuf[..n], b"hello-v6-udp");

    // Teardown routes and utun device
    drop(routes);
    task.abort();
    let _ = task.await;

    // Give the kernel a moment to destroy the utun interface after closing the fd.
    for _ in 0..20 {
        if !list_utun_ifaces().contains(&ifname) {
            return Ok(());
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(
        !list_utun_ifaces().contains(&ifname),
        "{ifname} should disappear after teardown"
    );
    Ok(())
}
