use anyhow::Result;
use async_trait::async_trait;
use calibox_inbound::Listener;
use calibox_transport::{CancellationToken, Flow, Handler, Stream, TcpSession};
use serde_json::json;
use std::sync::{Arc, Mutex};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt, copy, duplex, split},
    net::TcpStream,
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

    async fn exchange(&self, flow: Flow, mut payload: Vec<u8>) -> Result<Vec<u8>> {
        self.flows.lock().unwrap().push(flow);
        payload.reverse();
        Ok(payload)
    }
}

#[test]
fn inbound_validates_mixed_and_tproxy_configs() {
    let valid_mixed: calibox_config::Inbound = serde_json::from_value(json!({
        "name": "mix",
        "type": "mixed",
        "listen": "127.0.0.1:17891",
        "fullcone": true,
        "users": [{"username": "u", "password": "p"}]
    }))
    .unwrap();
    assert!(Listener::new(&valid_mixed).is_ok());

    let valid_socks_cone: calibox_config::Inbound = serde_json::from_value(json!({
        "name": "socks-cone",
        "type": "socks5",
        "listen": "127.0.0.1:17895",
        "fullcone": false
    }))
    .unwrap();
    assert!(Listener::new(&valid_socks_cone).is_ok());

    let http_fullcone: calibox_config::Inbound = serde_json::from_value(json!({
        "name": "http-cone",
        "type": "http",
        "listen": "127.0.0.1:17896",
        "fullcone": true
    }))
    .unwrap();
    assert!(Listener::new(&http_fullcone).is_err());

    let single_auth_mixed: calibox_config::Inbound = serde_json::from_value(json!({
        "name": "mix-legacy",
        "type": "mixed",
        "listen": "127.0.0.1:17891",
        "auth": {"username": "u", "password": "p"}
    }))
    .unwrap();
    assert!(Listener::new(&single_auth_mixed).is_err());

    let bad_mixed: calibox_config::Inbound = serde_json::from_value(json!({
        "name": "mix-bad",
        "type": "mixed",
        "listen": "127.0.0.1:17892",
        "users": [{"username": "bad:user", "password": "p"}]
    }))
    .unwrap();
    assert!(Listener::new(&bad_mixed).is_err());

    let valid_tproxy: calibox_config::Inbound = serde_json::from_value(json!({
        "name": "tp",
        "type": "tproxy",
        "listen": "127.0.0.1:17893",
        "allow-tcp": true,
        "allow-udp": true,
        "max-udp-sessions": 512,
        "fullcone": true
    }))
    .unwrap();
    #[cfg(any(target_os = "linux", target_os = "android"))]
    assert!(Listener::new(&valid_tproxy).is_ok());
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    assert!(Listener::new(&valid_tproxy).is_err());

    let bad_tproxy: calibox_config::Inbound = serde_json::from_value(json!({
        "name": "tp-bad",
        "type": "tproxy",
        "listen": "127.0.0.1:17894",
        "allow-tcp": false,
        "allow-udp": false
    }))
    .unwrap();
    assert!(Listener::new(&bad_tproxy).is_err());
}

#[tokio::test]
async fn listener_serves_mixed_http_and_socks5() -> Result<()> {
    let probe = std::net::TcpListener::bind("127.0.0.1:0")?;
    let addr = probe.local_addr()?;
    drop(probe);

    let cfg: calibox_config::Inbound = serde_json::from_value(json!({
        "name": "mix-in",
        "type": "mixed",
        "listen": addr.to_string(),
        "users": [{"username": "dev", "password": "pw"}]
    }))?;
    let handler = Arc::new(EchoHandler::default());
    let listener = Listener::new(&cfg)?;
    let task = tokio::spawn(listener.start(handler.clone()).await?);

    // SOCKS5 CONNECT
    let mut s = TcpStream::connect(addr).await?;
    s.write_all(&[5, 1, 2]).await?;
    let mut r = [0u8; 2];
    s.read_exact(&mut r).await?;
    assert_eq!(r, [5, 2]);
    s.write_all(&[1, 3, b'd', b'e', b'v', 2, b'p', b'w'])
        .await?;
    s.read_exact(&mut r).await?;
    assert_eq!(r, [1, 0]);
    s.write_all(&[5, 1, 0, 1, 198, 51, 100, 9, 0x01, 0xbb])
        .await?;
    let mut rep = [0u8; 10];
    s.read_exact(&mut rep).await?;
    assert_eq!(rep[1], 0);
    s.write_all(b"hey").await?;
    let mut out = [0u8; 3];
    s.read_exact(&mut out).await?;
    assert_eq!(&out, b"hey");
    drop(s);

    // HTTP CONNECT on the same port
    let mut h = TcpStream::connect(addr).await?;
    h.write_all(
        b"CONNECT 198.51.100.9:443 HTTP/1.1\r\nHost: 198.51.100.9:443\r\n\
          Proxy-Authorization: Basic ZGV2OnB3\r\n\r\n",
    )
    .await?;
    let mut header = [0u8; 64];
    let n = h.read(&mut header).await?;
    assert!(std::str::from_utf8(&header[..n])?.starts_with("HTTP/1.1 200"));
    h.write_all(b"ok").await?;
    let mut ok = [0u8; 2];
    h.read_exact(&mut ok).await?;
    assert_eq!(&ok, b"ok");
    drop(h);

    let flows = handler.flows.lock().unwrap();
    assert_eq!(flows.len(), 2);
    assert!(flows.iter().all(|f| f.origin.client.inbound == "mix-in"
        && f.target.host == "198.51.100.9"
        && f.target.port == 443
        && f.origin.client.user == Some(0)));
    task.abort();
    Ok(())
}

/// Exercises real Linux TPROXY TCP + UDP interception when running with CAP_NET_ADMIN
/// (for example inside `unshare --user --map-root-user --net`).
#[cfg(any(target_os = "linux", target_os = "android"))]
#[tokio::test]
#[ignore = "run inside isolated netns with CAP_NET_ADMIN"]
async fn tproxy_tcp_and_udp_in_isolated_netns() -> Result<()> {
    use anyhow::Context as _;
    use std::{net::SocketAddr, time::Duration};
    use tokio::{net::UdpSocket, time::timeout};

    let tproxy_addr: SocketAddr = "127.0.0.1:17899".parse()?;
    let cfg: calibox_config::Inbound = serde_json::from_value(json!({
        "name": "tp-in",
        "type": "tproxy",
        "listen": tproxy_addr.to_string(),
        "allow-tcp": true,
        "allow-udp": true
    }))?;
    let handler = Arc::new(EchoHandler::default());
    let listener = Listener::new(&cfg)?;
    let task = tokio::spawn(listener.start(handler.clone()).await?);

    // Send packets for `target` back in through `lo`, where TPROXY hands them to the listener.
    let target: SocketAddr = "192.0.2.1:4433".parse()?;
    let rules = format!(
        "table ip tproxy_test {{
            chain out {{
                type route hook output priority mangle
                ip daddr {ip} meta mark set 1
            }}
            chain pre {{
                type filter hook prerouting priority mangle
                ip daddr {ip} meta l4proto {{ tcp, udp }} tproxy to {tproxy_addr} accept
            }}
        }}",
        ip = target.ip()
    );
    for command in [
        "ip link set lo up",
        "ip addr add 198.51.100.1/32 dev lo",
        "ip route add default dev lo src 198.51.100.1",
        "ip rule add fwmark 1 lookup 100",
        "ip route add local default dev lo table 100",
        &format!("nft '{rules}'"),
    ] {
        let output = std::process::Command::new("sh")
            .args(["-c", command])
            .output()?;
        anyhow::ensure!(output.status.success(), "{command}: {output:?}");
    }

    // Verify TCP + cancellation token
    let cancel = CancellationToken::new();
    *handler.cancel_next.lock().unwrap() = Some(cancel.clone());
    let mut tcp = timeout(Duration::from_secs(3), TcpStream::connect(target))
        .await
        .context("TCP connect")??;
    tcp.write_all(b"hello-tproxy").await?;
    let mut buf = [0u8; 12];
    timeout(Duration::from_secs(3), tcp.read_exact(&mut buf))
        .await
        .context("TCP echo")??;
    assert_eq!(&buf, b"hello-tproxy");
    cancel.cancel();
    let mut eof = [0u8; 1];
    let n = timeout(Duration::from_secs(3), tcp.read(&mut eof))
        .await
        .context("TCP close")??;
    assert_eq!(n, 0);

    // Verify UDP TPROXY with original destination preservation
    let udp = UdpSocket::bind("0.0.0.0:0").await?;
    udp.send_to(b"abcd", target).await?;
    let mut ubuf = [0u8; 16];
    let (n, peer) = timeout(Duration::from_secs(3), udp.recv_from(&mut ubuf))
        .await
        .context("UDP echo")??;
    assert_eq!(&ubuf[..n], b"dcba");
    assert_eq!(peer, target);

    let flows = handler.flows.lock().unwrap();
    assert_eq!(flows.len(), 2);
    for flow in flows.iter() {
        assert_eq!(flow.origin.client.inbound, "tp-in");
        assert_eq!(flow.target, target.into());
    }
    task.abort();
    Ok(())
}
