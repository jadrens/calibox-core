//! Client TCP splice wiring through the actual CLI: SOCKS5 inbound, engine routing and
//! the per-node dialer wrapper, up to the raw-socket VLESS outbound.
#![cfg(target_os = "linux")]
use anyhow::{Result, ensure};
use hickory_proto::{
    op::{Message, MessageType},
    rr::{RData, Record, RecordType, rdata::A},
};
use std::{
    net::{Ipv4Addr, SocketAddr},
    process::Stdio,
    time::Duration,
};
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
    net::{TcpListener, TcpStream, UdpSocket},
    process::Command,
    time::timeout,
};

const WAIT: Duration = Duration::from_secs(5);

async fn api(address: SocketAddr, method: &str, path: &str) -> Result<String> {
    let mut conn = TcpStream::connect(address).await?;
    let request =
        format!("{method} {path} HTTP/1.1\r\nHost: {address}\r\nConnection: close\r\n\r\n");
    conn.write_all(request.as_bytes()).await?;
    let mut response = String::new();
    conn.read_to_string(&mut response).await?;
    ensure!(
        response.starts_with("HTTP/1.1 2"),
        "controller failed {response}"
    );
    Ok(response)
}

async fn eof(socket: &mut TcpStream) -> Result<()> {
    let mut buf = [0u8; 4096];
    timeout(WAIT, async {
        while socket.read(&mut buf).await? != 0 {}
        Ok(())
    })
    .await?
}

#[tokio::test]
async fn socks5_connect_reaches_raw_vless_relay_and_api_close_cancels_it() -> Result<()> {
    let socks = TcpListener::bind("127.0.0.1:0").await?;
    let api_listener = TcpListener::bind("127.0.0.1:0").await?;
    let server = TcpListener::bind("127.0.0.1:0").await?;
    let dns = UdpSocket::bind("127.0.0.1:0").await?;
    let dns_addr = dns.local_addr()?;
    let socks_addr = socks.local_addr()?;
    let controller = api_listener.local_addr()?;
    drop((socks, api_listener));

    let dir = tempfile::tempdir()?;
    let config_path = dir.path().join("config.yaml");
    std::fs::write(
        &config_path,
        format!(
            r#"
api:
  enable: true
  listen: {controller}
dns:
  enable: false
  enable-ipv6: false
  proxy-ns: ['udp://{dns_addr}']
inbounds:
  - name: local
    type: socks5
    listen: {socks_addr}
outbounds:
  - name: v
    type: vless
    server: edge.invalid
    port: {}
    uuid: 6ba7b810-9dad-11d1-80b4-00c04fd430c8
    transport:
      type: dirtls-reality-vision
      config:
        server-name: example.com
        public-key: hSDwCYkwp1R0i33ctD73Wg2_Og0mOBr066SpjqqbTmo
        splice-secret: wiring-test
route:
  - MATCH,v
"#,
            server.local_addr()?.port(),
        ),
    )?;

    let mut child = Command::new(env!("CARGO_BIN_EXE_calibox-core"))
        .arg("-c")
        .arg(&config_path)
        .env("RUST_LOG", "debug")
        .env("NO_COLOR", "1")
        .stdout(Stdio::piped())
        .kill_on_drop(true)
        .spawn()?;
    let mut lines = BufReader::new(child.stdout.take().unwrap()).lines();
    let (seen, mut raw_relay) = tokio::sync::oneshot::channel();
    tokio::spawn(async move {
        let mut seen = Some(seen);
        while let Ok(Some(line)) = lines.next_line().await {
            if line.contains("dirtls client raw TCP relay")
                && let Some(seen) = seen.take()
            {
                let _ = seen.send(());
            }
        }
    });

    let mut ready = false;
    for _ in 0..100 {
        if api(controller, "GET", "/configs").await.is_ok() {
            ready = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    ensure!(ready, "calibox-core controller did not start");

    let mut app = TcpStream::connect(socks_addr).await?;
    app.write_all(&[5, 1, 0]).await?;
    assert_eq!(app.read_u16().await?, 0x0500);
    app.write_all(&[5, 1, 0, 1, 198, 51, 100, 7, 1, 187])
        .await?;

    // Only the configured proxy DNS can resolve the VLESS server address.
    let mut packet = [0; 1500];
    let (len, peer) = timeout(WAIT, dns.recv_from(&mut packet)).await??;
    let mut answer = Message::from_vec(&packet[..len])?;
    let query = answer.queries()[0].clone();
    assert_eq!(query.name().to_ascii(), "edge.invalid.");
    assert_eq!(query.query_type(), RecordType::A);
    answer
        .set_message_type(MessageType::Response)
        .add_answer(Record::from_rdata(
            query.name().clone(),
            60,
            RData::A(A(Ipv4Addr::LOCALHOST)),
        ));
    dns.send_to(&answer.to_vec()?, peer).await?;

    // The node dials before the client sees the SOCKS5 success reply.
    let (mut upstream, _) = timeout(WAIT, server.accept()).await??;
    let mut reply = [0u8; 10];
    timeout(WAIT, app.read_exact(&mut reply)).await??;
    assert_eq!(reply, [5, 0, 0, 1, 0, 0, 0, 0, 0, 0]);
    timeout(WAIT, &mut raw_relay)
        .await
        .map_err(|_| anyhow::anyhow!("engine did not hand the socket to the outbound"))??;

    let listed = api(controller, "GET", "/connections").await?;
    ensure!(listed.contains("198.51.100.7"), "untracked relay: {listed}");

    // Closing through the controller tears down both sockets of the raw relay.
    api(controller, "DELETE", "/connections").await?;
    eof(&mut upstream).await?;
    eof(&mut app).await?;
    let listed = api(controller, "GET", "/connections").await?;
    ensure!(
        !listed.contains("198.51.100.7"),
        "relay survived close: {listed}"
    );
    Ok(())
}
