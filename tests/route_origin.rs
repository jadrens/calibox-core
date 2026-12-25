//! Rules on where a connection came from and on its protocol, through a running core.
mod common;

use anyhow::{Context, Result, ensure};
use std::{net::SocketAddr, time::Duration};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpStream, UdpSocket},
    process::Command,
    time::timeout,
};

async fn port() -> Result<u16> {
    Ok(common::reserve()?.local_addr()?.port())
}

async fn socks(proxy: SocketAddr, user: Option<&str>, target: SocketAddr) -> Result<TcpStream> {
    let mut stream = TcpStream::connect(proxy).await?;
    let mut reply = [0u8; 10];
    if let Some(user) = user {
        stream.write_all(&[5, 1, 2]).await?;
        stream.read_exact(&mut reply[..2]).await?;
        let mut auth = vec![1, user.len() as u8];
        auth.extend(user.as_bytes());
        auth.extend([1, b'p']);
        stream.write_all(&auth).await?;
    } else {
        stream.write_all(&[5, 1, 0]).await?;
    }
    stream.read_exact(&mut reply[..2]).await?;
    ensure!(reply[1] == 0, "authentication failed");
    let mut request = vec![5, 1, 0, 1, 127, 0, 0, 1];
    request.extend(target.port().to_be_bytes());
    stream.write_all(&request).await?;
    stream.read_exact(&mut reply).await?;
    Ok(stream)
}

/// The outbound of the only open connection.
async fn chain(api: SocketAddr) -> Result<String> {
    let mut stream = TcpStream::connect(api).await?;
    let request = "GET /connections HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n";
    stream.write_all(request.as_bytes()).await?;
    let mut text = String::new();
    stream.read_to_string(&mut text).await?;
    let (_, body) = text.split_once("\r\n\r\n").context("no body")?;
    let body: serde_json::Value = serde_json::from_str(body)?;
    let open = body["connections"]
        .as_array()
        .with_context(|| text.clone())?;
    ensure!(open.len() == 1, "{} connections", open.len());
    Ok(open[0]["chains"][0].as_str().unwrap().to_owned())
}

#[tokio::test]
async fn routes_by_origin_and_protocol() -> Result<()> {
    timeout(Duration::from_secs(30), exercise()).await?
}

async fn exercise() -> Result<()> {
    let (first, second, auth, api) = (port().await?, port().await?, port().await?, port().await?);
    let local = |port| SocketAddr::from(([127, 0, 0, 1], port));
    let echo = common::listen().await?;
    let target = echo.local_addr()?;
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = echo.accept().await {
            tokio::spawn(async move {
                let (mut rx, mut tx) = stream.split();
                tokio::io::copy(&mut rx, &mut tx).await
            });
        }
    });
    let udp = UdpSocket::bind("127.0.0.1:0").await?;
    let udp_target = udp.local_addr()?;
    tokio::spawn(async move {
        let mut buffer = [0; 2048];
        while let Ok((len, peer)) = udp.recv_from(&mut buffer).await {
            let _ = udp.send_to(&buffer[..len], peer).await;
        }
    });
    let dir = tempfile::tempdir()?;
    // SAFETY: getegid has no preconditions.
    #[cfg(target_os = "linux")]
    let gid = unsafe { libc::getegid() };
    #[cfg(not(target_os = "linux"))]
    let gid = 0;
    std::fs::write(
        dir.path().join("alice.yaml"),
        "payload:\n  - PROTOCOL,http,alice-http\n  - DOMAIN,none.test,other\n",
    )?;
    let names = ["ssh", "stun", "port", "alice-http", "gid", "other"];
    let outbounds: String = names
        .iter()
        .map(|name| format!("  - {{ name: {name}, type: direct }}\n"))
        .collect();
    let config = dir.path().join("config.yaml");
    std::fs::write(
        &config,
        format!(
            "api: {{ enable: true, listen: '{}' }}\n\
             dns: {{ enable: false }}\n\
             sniffer: {{ enable: true, timeout: 80 }}\n\
             inbounds:\n\
             \x20 - {{ name: many, type: socks5, listen: '127.0.0.1:{first}/{second}' }}\n\
             \x20 - {{ name: auth, type: socks5, listen: '127.0.0.1:{auth}', users: [{{ username: alice, password: p }}] }}\n\
             outbounds:\n{outbounds}\
             route:\n\
             \x20 - PROTOCOL,ssh,ssh\n\
             \x20 - PROTOCOL,stun,stun\n\
             \x20 - IN-PORT,{second},port\n\
             \x20 - SUB-RULE,(IN-USER,alice),alice\n\
             \x20 - GID,{gid},gid\n\
             \x20 - MATCH,other\n",
            local(api)
        ),
    )?;
    let _core = Command::new(env!("CARGO_BIN_EXE_calibox-core"))
        .arg("-c")
        .arg(&config)
        .kill_on_drop(true)
        .spawn()?;
    for _ in 0..100 {
        if TcpStream::connect(local(api)).await.is_ok() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    let gid_target = if cfg!(target_os = "linux") {
        "gid"
    } else {
        "other"
    };
    for (port, user, data, expected) in [
        (first, None, &b"SSH-2.0-test\r\n"[..], "ssh"),
        (first, None, b"plain text", gid_target),
        (second, None, b"plain text", "port"),
        (second, None, b"SSH-2.0-test\r\n", "ssh"),
        (auth, Some("alice"), b"GET / HTTP/1.1\r\n\r\n", "alice-http"),
        // Nothing in the file matches, so the next rule decides.
        (auth, Some("alice"), b"plain text", gid_target),
    ] {
        let mut stream = socks(local(port), user, target).await?;
        stream.write_all(data).await?;
        let mut reply = vec![0; data.len()];
        stream.read_exact(&mut reply).await?;
        assert_eq!(reply, data);
        assert_eq!(chain(local(api)).await?, expected, "{port} {data:?}");
        drop(stream);
        while chain(local(api)).await.is_ok() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }

    let mut control = TcpStream::connect(local(first)).await?;
    let mut reply = [0u8; 10];
    control.write_all(&[5, 1, 0]).await?;
    control.read_exact(&mut reply[..2]).await?;
    control.write_all(&[5, 3, 0, 1, 0, 0, 0, 0, 0, 0]).await?;
    control.read_exact(&mut reply).await?;
    let client = UdpSocket::bind("127.0.0.1:0").await?;
    let mut packet = vec![0, 0, 0, 1, 127, 0, 0, 1];
    packet.extend(udp_target.port().to_be_bytes());
    packet.extend([0, 1, 0, 0, 0x21, 0x12, 0xa4, 0x42]);
    packet.extend([9; 12]);
    let relay = local(u16::from_be_bytes([reply[8], reply[9]]));
    client.send_to(&packet, relay).await?;
    client.recv_from(&mut [0; 2048]).await?;
    assert_eq!(chain(local(api)).await?, "stun");
    Ok(())
}
