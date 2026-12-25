use std::{
    fs,
    future::Future,
    net::{SocketAddr, UdpSocket},
    sync::Arc,
    time::Duration,
};

use anyhow::{Result, ensure};
use async_trait::async_trait;
use calibox_hy2::{Inbound, Outbound, Proxy, serve};
use calibox_transport::{Flow, Handler, Stream};
use serde_json::json;
use tempfile::TempDir;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    time::timeout,
};

#[test]
fn public_api() {
    fn check_serve<F: Future<Output = Result<()>> + Send + 'static>(
        _: fn(SocketAddr, String, Inbound, Arc<dyn Handler>) -> F,
    ) {
    }
    fn check_handler<T: Handler>() {}
    check_serve(serve);
    check_handler::<Outbound>();
    let _: fn(Proxy) -> Result<Outbound> = Outbound::new;
}

struct Echo;

fn check_flow(flow: &Flow) -> Result<()> {
    ensure!(flow.inbound == "test-in");
    ensure!(flow.source.ip().is_loopback() && flow.source.port() != 0);
    ensure!(matches!(
        flow.host.as_str(),
        "target.invalid" | "2001:db8::1" | "192.0.2.1"
    ));
    ensure!(flow.port == 443, "blocked by test handler");
    Ok(())
}

#[async_trait]
impl Handler for Echo {
    async fn connect(&self, flow: Flow) -> Result<Stream> {
        check_flow(&flow)?;
        let (client, server) = tokio::io::duplex(4096);
        tokio::spawn(async move {
            let (mut read, mut write) = tokio::io::split(server);
            tokio::io::copy(&mut read, &mut write).await
        });
        Ok(Box::new(client))
    }

    async fn exchange(&self, flow: Flow, payload: Vec<u8>) -> Result<Vec<u8>> {
        check_flow(&flow)?;
        Ok(payload)
    }
}

fn config() -> Result<(TempDir, Inbound, Proxy)> {
    configured(json!({}), false)
}

fn configured(quic: serde_json::Value, early: bool) -> Result<(TempDir, Inbound, Proxy)> {
    pair(
        quic,
        json!({"congestion": "bbr", "bbr-profile":"aggressive"}),
        early,
    )
}
fn pair(
    quic: serde_json::Value,
    server_quic: serde_json::Value,
    early: bool,
) -> Result<(TempDir, Inbound, Proxy)> {
    let dir = tempfile::tempdir()?;
    let certificate = rcgen::generate_simple_self_signed(vec!["localhost".into()])?;
    let cert = dir.path().join("cert.pem");
    let key = dir.path().join("key.pem");
    fs::write(&cert, certificate.cert.pem())?;
    fs::write(&key, certificate.signing_key.serialize_pem())?;
    let password = dir.path().file_name().unwrap().to_string_lossy();
    let port = UdpSocket::bind("127.0.0.1:0")?.local_addr()?.port();
    let inbound = serde_json::from_value(json!({
        "tls": {"certs": [{"cert-file": cert, "key-file": key}]},
        "users": [{"auth": password}],
        "quic": server_quic
    }))?;
    let mut quic = quic;
    quic["enable-zero-rtt"] = json!(early);
    let proxy = serde_json::from_value(json!({
        "server": "127.0.0.1", "port": port, "password": password,
        "tls": {"server-name": "localhost", "ca-file": cert}, "quic": quic
    }))?;
    Ok((dir, inbound, proxy))
}

fn start(inbound: Inbound, port: u16) {
    tokio::spawn(serve(
        SocketAddr::from(([127, 0, 0, 1], port)),
        "test-in".into(),
        inbound,
        Arc::new(Echo),
    ));
}

fn flow(host: &str) -> Flow {
    Flow {
        user: None,
        inbound: "client".into(),
        source: SocketAddr::from(([192, 0, 2, 42], 5555)),
        host: host.into(),
        port: 443,
        ingress: Default::default(),
    }
}

#[tokio::test]
async fn multiplexed_loopback() -> Result<()> {
    let (_dir, inbound, proxy) = config()?;
    start(inbound, proxy.port);
    let outbound = Outbound::new(proxy)?;
    let tcp = outbound.connect(flow("target.invalid"));
    let payload = vec![42; 3500];
    let (tcp, udp, fragmented) = tokio::try_join!(
        tcp,
        outbound.exchange(flow("192.0.2.1"), vec![9]),
        outbound.exchange(flow("2001:db8::1"), payload.clone()),
    )?;
    assert_eq!(udp, vec![9]);
    assert_eq!(fragmented, payload);
    let mut rejected = flow("target.invalid");
    rejected.port = 80;
    assert!(outbound.connect(rejected).await.is_err());
    drop(outbound);
    let mut tcp = tcp;
    tcp.write_all(b"hello").await?;
    tcp.shutdown().await?;
    let mut reply = Vec::new();
    timeout(Duration::from_secs(3), tcp.read_to_end(&mut reply)).await??;
    assert_eq!(reply, b"hello");
    Ok(())
}

#[tokio::test]
async fn rejects_invalid_tls_and_auth_and_honors_udp_policy() -> Result<()> {
    let (_dir, mut inbound, proxy) = config()?;
    inbound.udp = false;
    start(inbound, proxy.port);
    let mut wrong_name = proxy.clone();
    wrong_name.tls.server_name = Some("wrong.invalid".into());
    let mut unknown_ca = proxy.clone();
    unknown_ca.tls.ca_file = None;
    let mut wrong_password = proxy.clone();
    wrong_password.password.push('x');
    for config in [wrong_name, unknown_ca, wrong_password] {
        let outbound = Outbound::new(config)?;
        assert!(outbound.connect(flow("target.invalid")).await.is_err());
    }
    let outbound = Outbound::new(proxy)?;
    outbound.connect(flow("target.invalid")).await?;
    let error = outbound
        .exchange(flow("target.invalid"), vec![7])
        .await
        .unwrap_err();
    assert!(error.to_string().contains("does not support UDP"));
    Ok(())
}

#[tokio::test]
async fn chrome_initial_and_zero_rtt_override() -> Result<()> {
    for (disabled, early) in [(false, false), (true, false), (false, true)] {
        let (_dir, _, proxy) = configured(json!({"disable-chrome-parrot": disabled}), early)?;
        let socket = tokio::net::UdpSocket::bind(("127.0.0.1", proxy.port)).await?;
        let outbound = Outbound::new(proxy)?;
        let mut data = [0u8; 2048];
        let len = tokio::select! {
            len = timeout(Duration::from_secs(3), socket.recv(&mut data)) => len??,
            _ = outbound.connect(flow("target.invalid")) => anyhow::bail!("missing Initial"),
        };
        assert_eq!(&data[1..5], &1u32.to_be_bytes());
        let source_len = data[6 + data[5] as usize];
        if disabled || early {
            assert_ne!(source_len, 0);
        } else {
            assert_eq!((len, data[5], source_len), (1250, 8, 0));
        }
    }
    Ok(())
}

#[tokio::test]
async fn bbr_bidirectional_and_fragmented_datagrams() -> Result<()> {
    for profile in ["aggressive", "standard", "conservative"] {
        let (_dir, inbound, proxy) =
            configured(json!({"congestion":"bbr", "bbr-profile":profile}), false)?;
        transfer(inbound, proxy).await?;
    }
    Ok(())
}

#[tokio::test]
async fn brutal_bidirectional_and_fragmented_datagrams() -> Result<()> {
    let client = json!({"congestion":"brutal", "brutal":{"up":"100 Mbps", "down":"64 Mbps"}});
    let server = json!({"congestion":"brutal", "brutal":{"up":"80 Mbps", "down":"16 Mbps"}});
    let (_dir, inbound, proxy) = pair(client, server, false)?;
    let start = std::time::Instant::now();
    transfer(inbound, proxy).await?;
    assert!(start.elapsed() >= Duration::from_millis(900));
    Ok(())
}

async fn transfer(inbound: Inbound, proxy: Proxy) -> Result<()> {
    start(inbound, proxy.port);
    let outbound = Outbound::new(proxy)?;
    let stream = outbound.connect(flow("target.invalid")).await?;
    let (mut rx, mut tx) = tokio::io::split(stream);
    let payload: Vec<_> = (0..2 * 1024 * 1024).map(|i| (i % 251) as u8).collect();
    let mut received = Vec::new();
    timeout(Duration::from_secs(15), async {
        tokio::try_join!(
            async {
                tx.write_all(&payload).await?;
                tx.shutdown().await
            },
            rx.read_to_end(&mut received)
        )
    })
    .await??;
    assert_eq!(received.len(), payload.len());
    assert!(received == payload);
    let mut udp = outbound.associate(flow("192.0.2.1")).await?.unwrap();
    for n in 0..32 {
        udp.send(vec![n; 4096]).await?;
        assert_eq!(
            timeout(Duration::from_secs(3), udp.recv()).await??,
            vec![n; 4096]
        );
    }
    Ok(())
}

#[test]
fn rejects_field_aliases() {
    for key in [
        "cert",
        "key",
        "version",
        "password",
        "auth",
        "clients",
        "certificate",
        "private-key",
    ] {
        assert!(
            serde_json::from_value::<Inbound>(json!({
                "users": [{"auth": "pw"}],
                "tls": {"certs": []},
                (key): null
            }))
            .is_err(),
            "{key}"
        );
    }
    assert!(
        serde_json::from_value::<Inbound>(json!({
            "users": [{"auth": "pw"}],
            "tls": {"certificates": []}
        }))
        .is_err()
    );
    assert!(
        serde_json::from_value::<Inbound>(json!({
            "users": [{"auth": "pw"}],
            "tls": {"certs": [{"certificate-file": "c", "key-file": "k"}]}
        }))
        .is_err()
    );
    for key in ["version", "auth", "server-name", "sni"] {
        assert!(
            serde_json::from_value::<Proxy>(
                json!({"server":"localhost","port":443,"password":"",(key):null})
            )
            .is_err(),
            "{key}"
        );
    }
    assert!(
        serde_json::from_value::<Inbound>(json!({
            "tls": {"certs": []},
            "users": [{"password": ""}]
        }))
        .is_err()
    );
    let empty_users: Inbound = serde_json::from_value(json!({
        "users": [],
        "tls": {"certs": []}
    }))
    .unwrap();
    assert!(empty_users.check().is_err());
    let empty_certs: Inbound = serde_json::from_value(json!({
        "users": [{"auth": "pw"}],
        "tls": {"certs": []}
    }))
    .unwrap();
    assert!(empty_certs.check().is_err());
}

#[test]
fn rejects_inconsistent_brutal_options() -> Result<()> {
    for options in [
        json!({"congestion":"brutal", "brutal":{"up":"0 Mbps"}}),
        json!({"congestion":"force-brutal", "brutal":{"down":"10 Mbps"}}),
        json!({"congestion":"brutal", "brutal":{}}),
        json!({"congestion":"brutal", "brutal":{"up":"10 Mbps"}, "bbr-profile":"standard"}),
        json!({"congestion":"bbr", "brutal":{"up":"10 Mbps"}}),
        json!({"brutal":{"up":"10 Mbps"}}),
        json!({"congestion":"cubic", "bbr-profile":"standard"}),
    ] {
        let (_dir, _, proxy) = configured(options, false)?;
        assert!(Outbound::new(proxy).is_err());
    }
    for flat_key in [
        "brutal-up",
        "brutal-down",
        "brutal-disable-loss-compensation",
    ] {
        assert!(
            serde_json::from_value::<Proxy>(json!({
                "server": "localhost",
                "port": 443,
                "password": "pw",
                "quic": {"congestion": "brutal", (flat_key): "10 Mbps"}
            }))
            .is_err(),
            "{flat_key}"
        );
        assert!(
            serde_json::from_value::<Inbound>(json!({
                "users": [{"auth": "pw"}],
                "tls": {"certs": []},
                "quic": {"congestion": "brutal", (flat_key): "10 Mbps"}
            }))
            .is_err(),
            "{flat_key}"
        );
    }
    let (_dir, inbound, proxy) = configured(json!({"bbr-profile": "aggressive"}), false)?;
    inbound.check()?;
    assert!(Outbound::new(proxy).is_ok());
    Ok(())
}
