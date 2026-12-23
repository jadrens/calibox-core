//! End-to-end verification of `perf` runtime/socket/datapath tuning options and `/configs` snapshot exposure.
#![cfg(target_os = "linux")]

use anyhow::{Result, ensure};
use serde_json::Value;
use std::{net::SocketAddr, process::Stdio, time::Duration};
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
    net::{TcpListener, TcpStream},
    process::Command,
    sync::Mutex,
    time::timeout,
};

const WAIT: Duration = Duration::from_secs(5);

async fn get_configs_json(address: SocketAddr) -> Result<Value> {
    let mut conn = TcpStream::connect(address).await?;
    let request = format!(
        "GET /configs HTTP/1.1\r\nHost: {address}\r\nConnection: close\r\n\r\n"
    );
    conn.write_all(request.as_bytes()).await?;
    let mut response = String::new();
    conn.read_to_string(&mut response).await?;
    ensure!(
        response.starts_with("HTTP/1.1 200"),
        "unexpected /configs status: {response}"
    );
    let (_, body) = response
        .split_once("\r\n\r\n")
        .ok_or_else(|| anyhow::anyhow!("missing HTTP body separator"))?;
    Ok(serde_json::from_str(body)?)
}

#[tokio::test]
async fn perf_tuning_options_expose_in_configs_and_disable_tcp_splice_cleanly() -> Result<()> {
    let socks_probe = TcpListener::bind("127.0.0.1:0").await?;
    let api_probe = TcpListener::bind("127.0.0.1:0").await?;
    let echo = TcpListener::bind("127.0.0.1:0").await?;
    let socks_addr = socks_probe.local_addr()?;
    let api_addr = api_probe.local_addr()?;
    let echo_addr = echo.local_addr()?;
    drop((socks_probe, api_probe));

    tokio::spawn(async move {
        if let Ok((mut stream, _)) = echo.accept().await {
            let mut buf = [0u8; 1024];
            while let Ok(n) = stream.read(&mut buf).await {
                if n == 0 || stream.write_all(&buf[..n]).await.is_err() {
                    break;
                }
            }
        }
    });

    let dir = tempfile::tempdir()?;
    let config_path = dir.path().join("config.yaml");
    std::fs::write(
        &config_path,
        format!(
            r#"
perf:
  profile: server-lite
  worker-threads: 2
  max-blocking-threads: 16
  thread-stack-kb: 2048
  tokio-event-interval: 45
  tokio-global-queue-interval: 23
  tcp-splice: false
  tcp-nodelay: true
  tcp-listen-backlog: 512
  tcp-keepalive-secs: 90
  tcp-recv-buffer-kb: 128
  tcp-send-buffer-kb: 128
  udp-recv-buffer-kb: 256
  udp-send-buffer-kb: 256
  udp-session-idle-secs: 45
  udp-channel-capacity: 96
  fullcone-max-bindings: 128
  dns-max-concurrent: 512
  probe-concurrency: 12
  tun-icmp-concurrency: 64
  icmp-mux-pool-size: 4
  icmp-mux-idle-secs: 20
  adtp-conn-window-kb: 2048
  adtp-stream-window-kb: 512
  adtp-fec-max-window: 24
  adtp-replay-window: 1024
  adtp-slab-pool-kb: 1024
api:
  enable: true
  listen: {api_addr}
dns:
  enable: false
inbounds:
  - name: local
    type: socks5
    listen: {socks_addr}
route:
  - MATCH,DIRECT
"#
        ),
    )?;

    // `--check` validates the expanded perf block cleanly.
    let check_status = Command::new(env!("CARGO_BIN_EXE_calibox-core"))
        .arg("-c")
        .arg(&config_path)
        .arg("--check")
        .status()
        .await?;
    ensure!(check_status.success(), "--check failed on custom perf block");

    let mut child = Command::new(env!("CARGO_BIN_EXE_calibox-core"))
        .arg("-c")
        .arg(&config_path)
        .env("RUST_LOG", "debug")
        .env("NO_COLOR", "1")
        .stdout(Stdio::piped())
        .kill_on_drop(true)
        .spawn()?;

    let captured_logs = std::sync::Arc::new(Mutex::new(Vec::<String>::new()));
    let logs_clone = captured_logs.clone();
    let mut lines = BufReader::new(child.stdout.take().unwrap()).lines();
    tokio::spawn(async move {
        while let Ok(Some(line)) = lines.next_line().await {
            logs_clone.lock().await.push(line);
        }
    });

    let mut snapshot = None;
    for _ in 0..100 {
        if let Ok(cfg) = get_configs_json(api_addr).await {
            snapshot = Some(cfg);
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let snapshot = snapshot.ok_or_else(|| anyhow::anyhow!("controller did not become ready"))?;
    let perf = &snapshot["perf"];
    assert_eq!(perf["profile"], "server-lite");
    assert_eq!(perf["worker-threads"], 2);
    assert_eq!(perf["max-blocking-threads"], 16);
    assert_eq!(perf["thread-stack-bytes"], 2048 * 1024);
    assert_eq!(perf["tokio-event-interval"], 45);
    assert_eq!(perf["tokio-global-queue-interval"], 23);
    assert_eq!(perf["tcp-splice"], false);
    assert_eq!(perf["tcp-nodelay"], true);
    assert_eq!(perf["tcp-listen-backlog"], 512);
    assert_eq!(perf["tcp-keepalive-secs"], 90);
    assert_eq!(perf["tcp-recv-buffer-bytes"], 128 * 1024);
    assert_eq!(perf["tcp-send-buffer-bytes"], 128 * 1024);
    assert_eq!(perf["udp-recv-buffer-bytes"], 256 * 1024);
    assert_eq!(perf["udp-send-buffer-bytes"], 256 * 1024);
    assert_eq!(perf["udp-session-idle-secs"], 45);
    assert_eq!(perf["udp-channel-capacity"], 96);
    assert_eq!(perf["fullcone-max-bindings"], 128);
    assert_eq!(perf["dns-max-concurrent"], 512);
    assert_eq!(perf["probe-concurrency"], 12);
    assert_eq!(perf["tun-icmp-concurrency"], 64);
    assert_eq!(perf["icmp-mux-pool-size"], 4);
    assert_eq!(perf["icmp-mux-idle-secs"], 20);
    assert_eq!(perf["adtp-conn-window-bytes"], 2048 * 1024);
    assert_eq!(perf["adtp-stream-window-bytes"], 512 * 1024);
    assert_eq!(perf["adtp-fec-max-window"], 24);
    assert_eq!(perf["adtp-replay-window"], 1024);
    assert_eq!(perf["adtp-slab-pool-bytes"], 1024 * 1024);

    // Connect through SOCKS5 -> DIRECT -> echo server and verify user-space relay works without splice(2).
    let mut app = TcpStream::connect(socks_addr).await?;
    app.write_all(&[5, 1, 0]).await?;
    assert_eq!(timeout(WAIT, app.read_u16()).await??, 0x0500);
    let port_be = echo_addr.port().to_be_bytes();
    app.write_all(&[5, 1, 0, 1, 127, 0, 0, 1, port_be[0], port_be[1]])
        .await?;
    let mut reply = [0u8; 10];
    timeout(WAIT, app.read_exact(&mut reply)).await??;
    assert_eq!(reply, [5, 0, 0, 1, 0, 0, 0, 0, 0, 0]);

    let payload = b"perf-tuning-userspace-copy-verification";
    app.write_all(payload).await?;
    let mut echoed = vec![0u8; payload.len()];
    timeout(WAIT, app.read_exact(&mut echoed)).await??;
    assert_eq!(echoed, payload);
    drop(app);
    tokio::time::sleep(Duration::from_millis(50)).await;

    let logs = captured_logs.lock().await;
    ensure!(
        !logs.iter().any(|l| l.contains("client DIRECT TCP splice")),
        "expected DIRECT TCP splice to be omitted when enable-tcp-splice: false"
    );
    let _ = child.kill().await;

    // Also verify the full documented `perf` reference block from `docs/configuration.md` passes `--check`.
    let doc_config_path = dir.path().join("doc_perf.yaml");
    std::fs::write(
        &doc_config_path,
        format!(
            r#"
perf:
  profile: client
  ip-matcher: profile
  domain-matcher: profile
  dir24-8-min-ranges: 512
  huge-pages: false
  checksum: auto
  salamander-xor: auto
  gf256-fec: auto
  worker-threads: 0
  max-blocking-threads: 32
  thread-stack-kb: 4096
  tokio-event-interval: 61
  tokio-global-queue-interval: 31
  allocator-arenas: 2
  allocator-trim: true
  tcp-splice: true
  relay-buffer-kb: 64
  splice-pipe-kb: 64
  tun-tcp-buffer-kb: 64
  tcp-nodelay: true
  tcp-listen-backlog: 1024
  tcp-keepalive-secs: 0
  tcp-recv-buffer-kb: 0
  tcp-send-buffer-kb: 0
  udp-recv-buffer-kb: 512
  udp-send-buffer-kb: 512
  udp-session-idle-secs: 60
  udp-channel-capacity: 64
  fullcone-max-bindings: 2048
  dynamic-scaling: false
  dynamic-shrink-idle-secs: 60
  dynamic-tick-secs: 15
  route-cache-size: 2048
  route-cache-ttl-secs: 60
  dns-answer-cache-size: 2048
  dns-message-cache-size: 4096
  dns-max-concurrent: 1024
  probe-concurrency: 16
  tun-icmp-concurrency: 256
  icmp-mux-pool-size: 8
  icmp-mux-idle-secs: 30
  stats-batch-kb: 64
  stats-batch-ops: 32
  stats-max-buckets: 2048
  sqlite-cache-kb: 512
  adtp-conn-window-kb: 4096
  adtp-stream-window-kb: 1024
  adtp-fec-max-window: 32
  adtp-replay-window: 2048
  adtp-slab-pool-kb: 2048
inbounds:
  - name: local
    type: socks5
    listen: {socks_addr}
route:
  - MATCH,DIRECT
"#
        ),
    )?;
    let doc_check = Command::new(env!("CARGO_BIN_EXE_calibox-core"))
        .arg("-c")
        .arg(&doc_config_path)
        .arg("--check")
        .status()
        .await?;
    ensure!(doc_check.success(), "--check failed on documented perf reference block");
    Ok(())
}
