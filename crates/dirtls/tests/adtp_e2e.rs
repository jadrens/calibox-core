use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use anyhow::Result;
use async_trait::async_trait;
use calibox_dirtls::{Inbound, Outbound, Proxy, Server};
use calibox_transport::{Flow, Handler, Stream};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::time::timeout;

struct DirectLoopback;

#[async_trait]
impl Handler for DirectLoopback {
    async fn connect(&self, flow: Flow) -> Result<Stream> {
        let addr: SocketAddr = format!("{}:{}", flow.host, flow.port).parse()?;
        Ok(Box::new(TcpStream::connect(addr).await?))
    }

    async fn associate(&self, _flow: Flow) -> Result<Option<calibox_transport::udp::Association>> {
        Ok(None)
    }
}

async fn spawn_half_close_echo_server() -> Result<(SocketAddr, tokio::task::JoinHandle<()>)> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let handle = tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut req = Vec::new();
                if sock.read_to_end(&mut req).await.is_ok() {
                    let mut resp = b"ECHO:".to_vec();
                    resp.extend_from_slice(&req);
                    let _ = sock.write_all(&resp).await;
                    let _ = sock.shutdown().await;
                }
            });
        }
    });
    Ok((addr, handle))
}

fn make_vless_adtp_pair(
    port: u16,
    uuid: &str,
    psk_hex: &str,
    enable_zero_rtt: bool,
) -> Result<(Outbound, Server)> {
    let inbound: Inbound = serde_json::from_value(serde_json::json!({
        "users": [{ "uuid": uuid }],
        "transport": {
            "type": "adtp-udp",
            "config": {
                "psks": [psk_hex],
                "allow-zero-rtt": enable_zero_rtt
            }
        }
    }))?;
    let proxy: Proxy = serde_json::from_value(serde_json::json!({
        "server": "127.0.0.1",
        "port": port,
        "uuid": uuid,
        "transport": {
            "type": "adtp-udp",
            "config": {
                "psk": psk_hex,
                "enable-zero-rtt": enable_zero_rtt
            }
        }
    }))?;
    let server = Server::new_with_perf(inbound, Some(calibox_adtp::AdtpPerf::default()))?;
    let outbound = Outbound::new_with_perf(proxy, Some(calibox_adtp::AdtpPerf::default()))?;
    Ok((outbound, server))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn vless_over_adtp_forwarding_half_close_0rtt_and_concurrent_streams() -> Result<()> {
    let (echo_addr, echo_task) = spawn_half_close_echo_server().await?;
    let uuid = "11111111-2222-3333-4444-555555555555";
    let psk_hex = "42".repeat(32);

    // Bind first on ephemeral UDP port via Server::bind
    let (_, server) = make_vless_adtp_pair(1, uuid, &psk_hex, true)?;
    let bound = server.bind("127.0.0.1:0".parse()?).await?;
    let listen_addr = bound.local_addr()?;

    let serve_task = tokio::spawn(async move {
        let _ = server
            .serve(bound, "vless-adtp-in".into(), Arc::new(DirectLoopback))
            .await;
    });

    let (outbound, _) = make_vless_adtp_pair(listen_addr.port(), uuid, &psk_hex, true)?;
    let outbound = Arc::new(outbound);

    // 1. Single-stream 0-RTT forwarding + half-close verification
    let payload = vec![0x5Au8; 24 * 1024];
    let mut stream = timeout(
        Duration::from_secs(5),
        outbound.connect(Flow {
            user: Some(0),
            inbound: "test".into(),
            host: echo_addr.ip().to_string(),
            port: echo_addr.port(),
            source: "127.0.0.1:10000".parse()?,
            ingress: Default::default(),
        }),
    )
    .await??;
    stream.write_all(&payload).await?;
    stream.shutdown().await?;

    let mut received = Vec::new();
    timeout(Duration::from_secs(5), stream.read_to_end(&mut received)).await??;
    let mut expected = b"ECHO:".to_vec();
    expected.extend_from_slice(&payload);
    assert_eq!(received, expected);

    // 2. Multi-stream concurrency over the pooled ADTP connection
    let mut handles = Vec::new();
    for idx in 0..8usize {
        let out = outbound.clone();
        handles.push(tokio::spawn(async move {
            let msg = format!("vless-adtp-stream-{idx}-{}", "x".repeat(4096));
            let mut s = timeout(
                Duration::from_secs(5),
                out.connect(Flow {
                    user: Some(0),
                    inbound: "test".into(),
                    host: echo_addr.ip().to_string(),
                    port: echo_addr.port(),
                    source: "127.0.0.1:10001".parse().unwrap(),
                    ingress: Default::default(),
                }),
            )
            .await??;
            s.write_all(msg.as_bytes()).await?;
            s.shutdown().await?;
            let mut buf = Vec::new();
            timeout(Duration::from_secs(5), s.read_to_end(&mut buf)).await??;
            let expected = format!("ECHO:{msg}");
            assert_eq!(buf, expected.as_bytes());
            Ok::<_, anyhow::Error>(())
        }));
    }
    for h in handles {
        h.await??;
    }

    serve_task.abort();
    echo_task.abort();
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn vless_over_adtp_resolves_hostname_server() -> Result<()> {
    let (echo_addr, echo_task) = spawn_half_close_echo_server().await?;
    let uuid = "22222222-3333-4444-5555-666666666666";
    let psk_hex = "77".repeat(32);

    let (_, server) = make_vless_adtp_pair(1, uuid, &psk_hex, true)?;
    let bound = server.bind("127.0.0.1:0".parse()?).await?;
    let listen_addr = bound.local_addr()?;

    let serve_task = tokio::spawn(async move {
        let _ = server
            .serve(bound, "vless-adtp-dns-in".into(), Arc::new(DirectLoopback))
            .await;
    });

    let proxy: Proxy = serde_json::from_value(serde_json::json!({
        "server": "edge-adtp.example.invalid",
        "port": listen_addr.port(),
        "uuid": uuid,
        "transport": {
            "type": "adtp-udp",
            "config": {
                "psk": psk_hex,
                "enable-zero-rtt": true
            }
        }
    }))?;
    let resolver: Arc<calibox_transport::net::HostResolver> = Arc::new(move |host, port| {
        Box::pin(async move {
            assert_eq!(host, "edge-adtp.example.invalid");
            Ok(vec![SocketAddr::new("127.0.0.1".parse().unwrap(), port)])
        })
    });
    let outbound = Outbound::new_with_perf(proxy, Some(calibox_adtp::AdtpPerf::default()))?
        .with_resolver(Some(resolver));

    let mut stream = timeout(
        Duration::from_secs(5),
        outbound.connect(Flow {
            user: Some(0),
            inbound: "test".into(),
            host: echo_addr.ip().to_string(),
            port: echo_addr.port(),
            source: "127.0.0.1:10002".parse()?,
            ingress: Default::default(),
        }),
    )
    .await??;
    stream.write_all(b"dns-resolved-vless-adtp").await?;
    stream.shutdown().await?;
    let mut got = Vec::new();
    timeout(Duration::from_secs(5), stream.read_to_end(&mut got)).await??;
    assert_eq!(got, b"ECHO:dns-resolved-vless-adtp");

    serve_task.abort();
    echo_task.abort();
    Ok(())
}
