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
use calibox_tun::{Config, Stack, prepare};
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
        routing_mark: 7001,
        endpoint_independent_nat: true,
        icmp: true,
        max_tcp_sessions: 4096,
        max_udp_sessions: 1024,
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
    assert!(rules_v4.contains("iif dummy0 lookup main"), "{rules_v4}");
    assert!(rules_v4.contains("oif dummy0 lookup main"), "{rules_v4}");
    assert!(rules_v4.contains("uidrange 0-0 lookup main"), "{rules_v4}");
    assert!(rules_v4.contains("fwmark 0x1b59 lookup 2022"), "{rules_v4}");

    let table6 = cmd_out("ip", &["-6", "route", "show", "table", "2022"]);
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
        routing_mark: 7001,
        endpoint_independent_nat: false,
        icmp: true,
        max_tcp_sessions: 0,
        max_udp_sessions: 0,
    };
    let svc2 = prepare(redirect_cfg, "redir-in".into(), redirect_handler.clone()).await?;
    let task2 = tokio::spawn(svc2);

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
        assert_eq!(flows[0].inbound, "redir-in");
        assert_eq!(flows[0].host, "198.51.100.88");
        assert_eq!(flows[0].port, 443);
    }

    task2.abort();
    let _ = task2.await;
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(cmd_out("nft", &["list", "tables"]), nft_before);

    Ok(())
}
