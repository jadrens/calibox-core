//! Cross-crate check through the actual CLI, DNS sockets, SOCKS5 and controller.
use anyhow::{Result, ensure};
use hickory_proto::{
    op::{Message, Query},
    rr::{Name, RData, RecordType},
};
use std::{
    net::{Ipv4Addr, SocketAddr},
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream, UdpSocket},
    process::Command,
    time::timeout,
};

// Serialize CLI launches while reserved ports are handed off to the child.
// A concurrent spawn can briefly inherit a reservation before exec closes it.
static STARTUP: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

async fn reserve() -> Result<TcpListener> {
    Ok(TcpListener::bind("127.0.0.1:0").await?)
}
// DNS needs both transports on the same port. A free TCP port can be busy on UDP.
async fn reserve_dns() -> Result<(TcpListener, UdpSocket)> {
    loop {
        let tcp = reserve().await?;
        match UdpSocket::bind(tcp.local_addr()?).await {
            Ok(udp) => return Ok((tcp, udp)),
            Err(error) if error.kind() == std::io::ErrorKind::AddrInUse => continue,
            Err(error) => return Err(error.into()),
        }
    }
}

async fn api(address: SocketAddr, method: &str, path: &str, body: &str) -> Result<String> {
    let mut conn = TcpStream::connect(address).await?;
    let request = format!(
        "{method} {path} HTTP/1.1\r\nHost: {address}\r\nContent-Type: application/json\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    );
    conn.write_all(request.as_bytes()).await?;
    let mut response = String::new();
    conn.read_to_string(&mut response).await?;
    ensure!(
        response.starts_with("HTTP/1.1 2"),
        "controller failed {response}"
    );
    Ok(response)
}
async fn query(dns: SocketAddr, tcp: bool) -> Result<Ipv4Addr> {
    let mut query = Message::new();
    query.set_id(123).add_query(Query::query(
        Name::from_ascii("one.example.test.")?,
        RecordType::A,
    ));
    let data = query.to_vec()?;
    let bytes = if tcp {
        let mut stream = TcpStream::connect(dns).await?;
        stream.write_u16(data.len() as u16).await?;
        stream.write_all(&data).await?;
        let mut buf = vec![0; stream.read_u16().await? as usize];
        stream.read_exact(&mut buf).await?;
        buf
    } else {
        let socket = UdpSocket::bind("127.0.0.1:0").await?;
        socket.send_to(&data, dns).await?;
        let mut buf = vec![0; 512];
        let n = socket.recv(&mut buf).await?;
        buf.truncate(n);
        buf
    };
    let response = Message::from_vec(&bytes)?;
    assert_eq!(response.id(), 123);
    let Some(RData::A(addr)) = response.answers()[0].data() else {
        anyhow::bail!("missing fake IP")
    };
    Ok(addr.0)
}
async fn connect(address: SocketAddr, ip: Ipv4Addr, port: u16, success: bool) -> Result<TcpStream> {
    let mut conn = TcpStream::connect(address).await?;
    conn.write_all(&[5, 1, 0]).await?;
    assert_eq!(conn.read_u16().await?, 0x0500);
    conn.write_all(&[5, 1, 0, 1]).await?;
    conn.write_all(&ip.octets()).await?;
    conn.write_u16(port).await?;
    let mut reply = [0; 10];
    conn.read_exact(&mut reply).await?;
    assert_eq!(reply[0], 5);
    assert_eq!(reply[1] == 0, success);
    Ok(conn)
}
async fn upstream(server: &TcpListener) -> Result<TcpStream> {
    let (mut socket, _) = server.accept().await?;
    let mut greeting = [0; 3];
    socket.read_exact(&mut greeting).await?;
    assert_eq!(greeting, [5, 1, 0]);
    socket.write_all(&[5, 0]).await?;
    let mut head = [0; 5];
    socket.read_exact(&mut head).await?;
    assert_eq!(&head[..4], &[5, 1, 0, 3]);
    let mut domain = vec![0; head[4] as usize];
    socket.read_exact(&mut domain).await?;
    assert_eq!(domain, b"one.example.test");
    assert_eq!(socket.read_u16().await?, 443);
    socket.write_all(&[5, 0, 0, 1, 127, 0, 0, 1, 0, 0]).await?;
    Ok(socket)
}
#[tokio::test]
async fn fake_ip_route_group_and_flush() -> Result<()> {
    timeout(Duration::from_secs(15), exercise()).await?
}
async fn exercise() -> Result<()> {
    let startup = STARTUP.lock().await;
    let (socks, api_listener) = (reserve().await?, reserve().await?);
    let (dns, dns_udp) = reserve_dns().await?;
    let (a, b) = (reserve().await?, reserve().await?);
    let (listener, resolver, controller) = (
        socks.local_addr()?,
        dns.local_addr()?,
        api_listener.local_addr()?,
    );
    let dir = tempfile::tempdir()?;
    let cfg = dir.path().join("config.yaml");
    let yaml = format!(
        r#"inbounds:
  - {{name: app, type: socks5, listen: '{listener}'}}
dns: {{listen: '{resolver}'}}
config:
  external-controller: '{controller}'
outbounds:
  - {{name: a, type: socks5, server: 127.0.0.1, port: {}}}
  - {{name: b, type: socks5, server: 127.0.0.1, port: {}}}
groups:
  - {{name: pick, type: select, proxies: [a,b]}}
route:
  - AND,((DOMAIN-SUFFIX,example.test),(IN-NAME,app),(DST-PORT,443),(NETWORK,TCP)),pick
  - MATCH,REJECT
"#,
        a.local_addr()?.port(),
        b.local_addr()?.port()
    );
    std::fs::write(&cfg, &yaml)?;
    drop((socks, dns, dns_udp, api_listener));
    let mut child = Command::new(env!("CARGO_BIN_EXE_calibox-core"))
        .arg("-c")
        .arg(&cfg)
        .kill_on_drop(true)
        .spawn()?;
    loop {
        ensure!(child.try_wait()?.is_none(), "startup failed");
        if TcpStream::connect(listener).await.is_ok() && TcpStream::connect(resolver).await.is_ok()
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(15)).await;
    }
    drop(startup);
    let response = api(controller, "GET", "/rules", "").await?;
    let (_, body) = response.split_once("\r\n\r\n").unwrap();
    let snapshot: serde_json::Value = serde_json::from_str(body)?;
    assert_eq!(snapshot["rules"][0]["proxy"], "pick");
    assert_eq!(snapshot["rules"][1]["proxy"], "REJECT");
    let ip = query(resolver, false).await?;
    assert_eq!(query(resolver, true).await?, ip);
    let (mut client, mut old) = tokio::try_join!(connect(listener, ip, 443, true), upstream(&a))?;
    api(controller, "PUT", "/proxies/pick", r#"{"name":"b"}"#).await?;
    let (mut second, mut new) = tokio::try_join!(connect(listener, ip, 443, true), upstream(&b))?;
    client.write_u8(10).await?;
    assert_eq!(old.read_u8().await?, 10);
    new.write_u8(42).await?;
    assert_eq!(second.read_u8().await?, 42);
    let connections = api(controller, "GET", "/connections", "").await?;
    let (_, body) = connections.split_once("\r\n\r\n").unwrap();
    let snapshot: serde_json::Value = serde_json::from_str(body)?;
    assert_eq!(snapshot["uploadTotal"], 1);
    assert_eq!(snapshot["downloadTotal"], 1);
    let active = snapshot["connections"].as_array().unwrap();
    assert_eq!(active.len(), 2);
    for connection in active {
        assert_eq!(connection["metadata"]["host"], "one.example.test");
        match connection["chains"][0].as_str() {
            Some("a") => assert_eq!(connection["upload"], 1),
            Some("b") => assert_eq!(connection["download"], 1),
            _ => panic!("unexpected outbound"),
        }
    }
    api(controller, "POST", "/cache/fakeip/flush", "").await?;
    connect(listener, ip, 443, false).await?;
    assert_ne!(query(resolver, false).await?, ip);
    child.kill().await?;
    for extra in [
        "proxy: {tun: {inbound: missing}}",
        "proxy: {system-proxy: {inbound: missing}}",
    ] {
        std::fs::write(&cfg, format!("{yaml}\n{extra}\n"))?;
        let _startup = STARTUP.lock().await;
        let result = Command::new(env!("CARGO_BIN_EXE_calibox-core"))
            .args(["--check", "-c"])
            .arg(&cfg)
            .output()
            .await?;
        assert!(!result.status.success());
        assert!(String::from_utf8(result.stderr)?.contains("unknown inbound"));
    }
    Ok(())
}

#[tokio::test]
async fn dns_switches_without_tun() -> Result<()> {
    for enable in [true, false] {
        for hijack in [false, true] {
            timeout(Duration::from_secs(8), check_dns_switches(enable, hijack)).await??;
        }
    }
    Ok(())
}

async fn check_dns_switches(enable: bool, hijack: bool) -> Result<()> {
    let startup = STARTUP.lock().await;
    let (socks, api_listener) = (reserve().await?, reserve().await?);
    let (dns, dns_udp) = reserve_dns().await?;
    let listener = socks.local_addr()?;
    let resolver = dns.local_addr()?;
    let controller = api_listener.local_addr()?;
    let dir = tempfile::tempdir()?;
    let cfg = dir.path().join("config.yaml");
    let yaml = format!(
        r#"inbounds:
  - {{name: local, type: socks5, listen: '{listener}'}}
dns:
  enable: {enable}
  mode: fake-ip
  dns-hijack: {hijack}
  proxy-server-nameserver: ['https://127.0.0.1:8443/private/dns-query']
  listen: '{resolver}'
  cache: {{database: leases.db}}
config:
  external-controller: '{controller}'
route:
  - MATCH,REJECT
"#
    );
    std::fs::write(&cfg, yaml)?;
    // Keep the configured TCP port busy when the DNS service is disabled.
    let _reserved = (!enable).then_some(dns);
    drop((socks, dns_udp, api_listener));
    let mut child = Command::new(env!("CARGO_BIN_EXE_calibox-core"))
        .arg("-c")
        .arg(&cfg)
        .kill_on_drop(true)
        .spawn()?;
    loop {
        ensure!(child.try_wait()?.is_none(), "startup failed");
        if TcpStream::connect(listener).await.is_ok()
            && (!enable || TcpStream::connect(resolver).await.is_ok())
        {
            break;
        }
        tokio::time::sleep(Duration::from_millis(15)).await;
    }
    drop(startup);
    let response = api(controller, "GET", "/configs", "").await?;
    let (_, body) = response.split_once("\r\n\r\n").unwrap();
    let snapshot: serde_json::Value = serde_json::from_str(body)?;
    assert!(snapshot.get("ipv6").is_none());
    assert_eq!(
        snapshot["dns"],
        serde_json::json!({
            "enable":enable, "mode":"fake-ip", "prefer":"default", "dns-hijack":hijack,
            "nameserver":[], "default-nameserver":[], "ipv6":true,
            "proxy-server-nameserver":["https://127.0.0.1:8443"],
            "hosts":{"enable":false,"use-system":false,"use-config":true},
            "cache":{"algorithm":"reject","capacity":65536,"sliding":true,"ttl":60,"retention":86400},
            "fake-ip": {"ipv4-range":["198.18.0.0/15"], "ipv6-range":["2001:2::/64"], "mode":"random"}
        })
    );
    assert_eq!(dir.path().join("leases.db").exists(), enable);
    if enable {
        assert_eq!(query(resolver, true).await?, query(resolver, false).await?);
    } else {
        UdpSocket::bind(resolver).await?;
    }
    let destination = Ipv4Addr::new(192, 0, 2, 1);
    connect(listener, destination, 853, false).await?;
    let mut stream = connect(listener, destination, 53, hijack).await?;
    if hijack {
        let proxy = calibox_outbound::build(&serde_json::from_value(serde_json::json!({
            "name":"test", "type":"socks5", "server":"127.0.0.1", "port":listener.port()
        }))?)?;
        let flow = calibox_transport::Flow {
            user: None,
            inbound: "test".into(),
            source: listener,
            host: destination.to_string(),
            port: 53,
        };
        for id in [7, 8] {
            let mut request = Message::new();
            request
                .set_id(id)
                .add_query(Query::query(Name::from_ascii("localhost.")?, RecordType::A));
            let bytes = request.to_vec()?;
            stream.write_u16(bytes.len().try_into()?).await?;
            stream.write_all(&bytes).await?;
            let mut reply = vec![0; stream.read_u16().await? as usize];
            stream.read_exact(&mut reply).await?;
            assert_eq!(proxy.exchange(flow.clone(), bytes).await?, reply);
            let answer = Message::from_vec(&reply)?;
            assert_eq!(answer.id(), id);
            let Some(RData::A(address)) = answer.answers().first().and_then(|record| record.data())
            else {
                anyhow::bail!("missing localhost answer")
            };
            if enable {
                assert!(matches!(address.octets(), [198, 18 | 19, _, _]));
            } else {
                assert!(address.is_loopback());
            }
        }
    }
    child.kill().await?;
    Ok(())
}

#[tokio::test]
async fn check_tun_stack_before_opening_device() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let cfg = dir.path().join("tun.yaml");
    for (stack, valid) in [
        ("", true),
        (", stack: smoltcp", true),
        (", stack: mixed", true),
        (", stack: system", true),
        (", stack: gvisor", false),
        (", stak: mixed", false),
        (", stack: system, addresses: []", false),
        (", auto-route: true, addresses: []", false),
        (", route-exclude-address: [172.31.0.0/16]", false),
        (
            ", auto-route: true, addresses: [172.19.0.1/32], route-exclude-address: [0.0.0.0/0]",
            false,
        ),
        (
            ", auto-route: true, addresses: [172.19.0.1/32], route-exclude-address: ['fd31::/64']",
            false,
        ),
        (
            ", auto-route: true, addresses: [172.19.0.1/32], route-exclude-address: [172.31.0.0/16]",
            true,
        ),
    ] {
        let yaml = format!(
            r#"inbounds: [{{name: app, type: socks5, listen: '127.0.0.1:17890'}}]
proxy: {{tun: {{inbound: app{stack}}}}}
route: ["MATCH,DIRECT"]
"#
        );
        std::fs::write(&cfg, yaml)?;
        let _startup = STARTUP.lock().await;
        let result = Command::new(env!("CARGO_BIN_EXE_calibox-core"))
            .args(["--check", "-c"])
            .arg(&cfg)
            .output()
            .await?;
        assert_eq!(result.status.success(), valid, "stack options {stack}");
    }
    Ok(())
}
