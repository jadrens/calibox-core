//! Cross-crate check through the actual CLI, DNS sockets, SOCKS5 and controller.
mod common;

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
    Ok(common::listen().await?)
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
    api_with_secret(address, method, path, body, None).await
}

async fn api_with_secret(
    address: SocketAddr,
    method: &str,
    path: &str,
    body: &str,
    secret: Option<&str>,
) -> Result<String> {
    let mut conn = TcpStream::connect(address).await?;
    let auth = secret
        .map(|s| format!("Authorization: Bearer {s}\r\n"))
        .unwrap_or_default();
    let request = format!(
        "{method} {path} HTTP/1.1\r\nHost: {address}\r\n{auth}Content-Type: application/json\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{body}",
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
api:
  enable: true
  listen: '{controller}'
outbounds:
  - {{name: a, type: socks5, server: 127.0.0.1, port: {}}}
  - {{name: b, type: socks5, server: 127.0.0.1, port: {}}}
groups:
  - {{name: pick, type: select, switch-behavior: keep-conn, proxies: [a,b]}}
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
  hijack-dns: {hijack}
  proxy-ns: ['https://127.0.0.1:8443/private/dns-query']
  listen: '{resolver}'
  cache: {{database: leases.db}}
api:
  enable: true
  listen: '{controller}'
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
            "ns":[], "base-ns":[], "ipv6":true,
            "proxy-ns":["https://127.0.0.1:8443"], "update-ns":[],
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
        let flow = calibox_transport::Flow::new(
            calibox_transport::Target::new(destination.to_string(), 53),
            calibox_transport::Origin::new("test", listener),
        );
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
        (
            ", file-descriptor: 3, stack: mixed, addresses: [172.19.0.1/30]",
            true,
        ),
        (
            ", file-descriptor: 3, stack: system, addresses: [172.19.0.1/30]",
            true,
        ),
        (", file-descriptor: 3, stack: mixed, addresses: []", false),
        (
            ", file-descriptor: 3, stack: mixed, auto-route: true",
            false,
        ),
    ] {
        // Tests run without privileges. An inherited device needs none.
        let policy = if stack.contains("file-descriptor") {
            "error"
        } else {
            "disable"
        };
        let yaml = format!(
            r#"config: {{on-unprivileged: {{tun: {policy}}}}}
inbounds: [{{name: app, type: socks5, listen: '127.0.0.1:17890'}}]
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
        let stderr = String::from_utf8(result.stderr)?;
        assert_eq!(
            result.status.success(),
            valid,
            "TUN options {stack}: {stderr}"
        );
        assert!(
            valid || !stderr.contains("CAP_NET_ADMIN"),
            "{stack}: {stderr}"
        );
    }
    Ok(())
}

#[tokio::test]
async fn builtin_direct_and_reject_always_exist_and_can_be_overridden() -> Result<()> {
    timeout(Duration::from_secs(20), async {
        // 1. Omitting `outbounds` keeps built-in DIRECT & REJECT working and exposed in /proxies.
        let dir = tempfile::tempdir()?;
        let (socks_addr, api_addr, echo_addr, mut child1, echo_upstream) = {
            let _startup = STARTUP.lock().await;
            let (socks, api_listener, echo_upstream) =
                (reserve().await?, reserve().await?, reserve().await?);
            let (socks_addr, api_addr, echo_addr) = (
                socks.local_addr()?,
                api_listener.local_addr()?,
                echo_upstream.local_addr()?,
            );
            let cfg1 = dir.path().join("default.yaml");
            std::fs::write(
                &cfg1,
                format!(
                    "inbounds:\n  - {{name: app, type: socks5, listen: '{socks_addr}'}}\ndns:\n  enable: false\napi:\n  enable: true\n  listen: '{api_addr}'\nroute:\n  - DOMAIN,drop.test,REJECT\n  - MATCH,DIRECT\n"
                ),
            )?;
            drop((socks, api_listener));
            let mut child1 = Command::new(env!("CARGO_BIN_EXE_calibox-core"))
                .arg("-c")
                .arg(&cfg1)
                .kill_on_drop(true)
                .spawn()?;
            loop {
                ensure!(child1.try_wait()?.is_none(), "child1 failed");
                if TcpStream::connect(socks_addr).await.is_ok()
                    && TcpStream::connect(api_addr).await.is_ok()
                {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(15)).await;
            }
            (socks_addr, api_addr, echo_addr, child1, echo_upstream)
        };
        let proxies1: serde_json::Value =
            serde_json::from_str(api(api_addr, "GET", "/proxies", "").await?.split("\r\n\r\n").nth(1).unwrap())?;
        assert_eq!(proxies1["proxies"]["DIRECT"]["type"], "Direct");
        assert_eq!(proxies1["proxies"]["REJECT"]["type"], "Reject");
        let global_all: Vec<&str> = proxies1["proxies"]["GLOBAL"]["all"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|v| v.as_str())
            .collect();
        assert_eq!(global_all.iter().filter(|&&n| n == "DIRECT").count(), 1);
        assert_eq!(global_all.iter().filter(|&&n| n == "REJECT").count(), 1);
        // MATCH,DIRECT connects directly to echo_upstream and echoes payload.
        let accept_task = tokio::spawn(async move {
            if let Ok((s, _)) = echo_upstream.accept().await {
                let (mut r, mut w) = s.into_split();
                let _ = tokio::io::copy(&mut r, &mut w).await;
            }
        });
        let mut stream = connect(socks_addr, Ipv4Addr::LOCALHOST, echo_addr.port(), true).await?;
        stream.write_all(b"direct-ok").await?;
        let mut buf = [0u8; 9];
        stream.read_exact(&mut buf).await?;
        assert_eq!(&buf, b"direct-ok");
        drop(stream);
        let _ = accept_task.await;
        child1.kill().await?;

        // 2. Overriding DIRECT -> socks5 proxy and REJECT -> direct routes traffic accordingly.
        let (socks2_addr, api2_addr, target_addr, mut child2, socks_backend, target_listener) = {
            let _startup = STARTUP.lock().await;
            let (socks2, api2, socks_backend, target_listener) = (
                reserve().await?,
                reserve().await?,
                reserve().await?,
                reserve().await?,
            );
            let (socks2_addr, api2_addr, backend_addr, target_addr) = (
                socks2.local_addr()?,
                api2.local_addr()?,
                socks_backend.local_addr()?,
                target_listener.local_addr()?,
            );
            let cfg2 = dir.path().join("override.yaml");
            std::fs::write(
                &cfg2,
                format!(
                    r#"inbounds:
  - {{name: app, type: socks5, listen: '{socks2_addr}'}}
dns:
  enable: false
api:
  enable: true
  listen: '{api2_addr}'
outbounds:
  - {{name: DIRECT, type: socks5, server: 127.0.0.1, port: {}}}
  - {{name: REJECT, type: direct}}
route:
  - DST-IP-CIDR,127.0.0.1/32,REJECT,no-resolve
  - MATCH,DIRECT
"#,
                    backend_addr.port()
                ),
            )?;
            drop((socks2, api2));
            let mut child2 = Command::new(env!("CARGO_BIN_EXE_calibox-core"))
                .arg("-c")
                .arg(&cfg2)
                .kill_on_drop(true)
                .spawn()?;
            loop {
                ensure!(child2.try_wait()?.is_none(), "child2 failed");
                if TcpStream::connect(socks2_addr).await.is_ok()
                    && TcpStream::connect(api2_addr).await.is_ok()
                {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(15)).await;
            }
            (
                socks2_addr,
                api2_addr,
                target_addr,
                child2,
                socks_backend,
                target_listener,
            )
        };
        let proxies2: serde_json::Value =
            serde_json::from_str(api(api2_addr, "GET", "/proxies", "").await?.split("\r\n\r\n").nth(1).unwrap())?;
        assert_eq!(proxies2["proxies"]["DIRECT"]["type"], "Socks5");
        assert_eq!(proxies2["proxies"]["REJECT"]["type"], "Direct");
        let global2: Vec<&str> = proxies2["proxies"]["GLOBAL"]["all"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|v| v.as_str())
            .collect();
        assert_eq!(global2.iter().filter(|&&n| n == "DIRECT").count(), 1);
        assert_eq!(global2.iter().filter(|&&n| n == "REJECT").count(), 1);

        // Connection routed to DIRECT actually dials the overriding SOCKS5 backend.
        let backend_task = tokio::spawn(async move {
            let s = upstream(&socks_backend).await?;
            let (mut r, mut w) = s.into_split();
            tokio::io::copy(&mut r, &mut w).await?;
            Result::<()>::Ok(())
        });
        let mut s_via_direct = TcpStream::connect(socks2_addr).await?;
        s_via_direct.write_all(&[5, 1, 0]).await?;
        assert_eq!(s_via_direct.read_u16().await?, 0x0500);
        let domain = b"one.example.test";
        s_via_direct.write_all(&[5, 1, 0, 3, domain.len() as u8]).await?;
        s_via_direct.write_all(domain).await?;
        s_via_direct.write_u16(443).await?;
        let mut rep = [0u8; 10];
        s_via_direct.read_exact(&mut rep).await?;
        assert_eq!(rep[1], 0);
        s_via_direct.write_all(b"overridden-direct").await?;
        let mut got = [0u8; 17];
        s_via_direct.read_exact(&mut got).await?;
        assert_eq!(&got, b"overridden-direct");
        drop(s_via_direct);
        backend_task.await??;

        // Connection routed to REJECT (overridden to type: direct) actually connects directly.
        let target_task = tokio::spawn(async move {
            if let Ok((s, _)) = target_listener.accept().await {
                let (mut r, mut w) = s.into_split();
                let _ = tokio::io::copy(&mut r, &mut w).await;
            }
        });
        let mut s_via_reject = connect(socks2_addr, Ipv4Addr::LOCALHOST, target_addr.port(), true).await?;
        s_via_reject.write_all(b"overridden-reject").await?;
        let mut got2 = [0u8; 17];
        s_via_reject.read_exact(&mut got2).await?;
        assert_eq!(&got2, b"overridden-reject");
        drop(s_via_reject);
        let _ = target_task.await;
        child2.kill().await?;
        Ok(())
    })
    .await?
}

/// Counts the debug events of a new connection on the terminal and in `/logs`.
#[cfg(target_os = "linux")]
#[tokio::test]
async fn log_levels_can_change_at_runtime() -> Result<()> {
    use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};
    use tokio::io::{AsyncBufReadExt, AsyncRead, BufReader};

    static TERMINAL: AtomicUsize = AtomicUsize::new(0);
    static LOGS: AtomicUsize = AtomicUsize::new(0);
    fn count(input: impl AsyncRead + Send + Unpin + 'static, counter: &'static AtomicUsize) {
        tokio::spawn(async move {
            let mut lines = BufReader::new(input).lines();
            while let Ok(Some(line)) = lines.next_line().await {
                if line.contains("client DIRECT TCP splice") {
                    counter.fetch_add(1, Relaxed);
                }
            }
        });
    }

    let startup = STARTUP.lock().await;
    let (socks, controller) = (reserve().await?, reserve().await?);
    let (proxy, api_address) = (socks.local_addr()?, controller.local_addr()?);
    let dir = tempfile::tempdir()?;
    let config = dir.path().join("config.yaml");
    std::fs::write(
        &config,
        format!(
            "config: {{log-level: info}}
api: {{enable: true, listen: '{api_address}', secret: 'test-secret'}}
dns: {{enable: false}}
inbounds: [{{name: local, type: socks5, listen: '{proxy}'}}]
route: ['MATCH,DIRECT']
"
        ),
    )?;
    drop((socks, controller));
    let mut child = Command::new(env!("CARGO_BIN_EXE_calibox-core"))
        .arg("-c")
        .arg(&config)
        .env_remove("RUST_LOG")
        .stdout(std::process::Stdio::piped())
        .kill_on_drop(true)
        .spawn()?;
    count(child.stdout.take().unwrap(), &TERMINAL);
    timeout(Duration::from_secs(5), async {
        while api_with_secret(api_address, "GET", "/configs", "", Some("test-secret"))
            .await
            .is_err()
        {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await?;
    drop(startup);

    let server = reserve().await?;
    let port = server.local_addr()?.port();
    // The new events on the terminal and in `/logs`.
    let events = async || {
        let before = (TERMINAL.load(Relaxed), LOGS.load(Relaxed));
        let mut client = connect(proxy, Ipv4Addr::LOCALHOST, port, true).await?;
        client.write_all(b"x").await?;
        server.accept().await?.0.read_u8().await?;
        tokio::time::sleep(Duration::from_millis(200)).await;
        anyhow::Ok((
            TERMINAL.load(Relaxed) - before.0,
            LOGS.load(Relaxed) - before.1,
        ))
    };
    let set_level = async |level: &str| {
        let body = format!(r#"{{"log-level":"{level}"}}"#);
        api_with_secret(api_address, "PATCH", "/configs", &body, Some("test-secret")).await
    };
    assert_eq!(events().await?, (0, 0));
    set_level("debug").await?;
    assert_eq!(events().await?, (1, 0));
    set_level("info").await?;
    assert_eq!(events().await?, (0, 0));

    let mut logs = TcpStream::connect(api_address).await?;
    logs.write_all(
        b"GET /logs?level=debug HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer test-secret\r\n\r\n",
    )
    .await?;
    logs.read_u8().await?;
    count(logs, &LOGS);
    assert_eq!(events().await?, (0, 1));
    set_level("debug").await?;
    assert_eq!(events().await?, (1, 1));
    Ok(())
}

#[tokio::test]
async fn api_disabled_does_not_bind_even_with_listen_configured() -> Result<()> {
    timeout(Duration::from_secs(10), async {
        let dir = tempfile::tempdir()?;
        let _startup = STARTUP.lock().await;
        let (socks, api_listener) = (reserve().await?, reserve().await?);
        let (socks_addr, api_addr) = (socks.local_addr()?, api_listener.local_addr()?);
        let cfg = dir.path().join("no_api.yaml");
        std::fs::write(
            &cfg,
            format!(
                "inbounds:\n  - {{name: app, type: socks5, listen: '{socks_addr}'}}\ndns:\n  enable: false\napi:\n  enable: false\n  listen: '{api_addr}'\nroute:\n  - MATCH,DIRECT\n"
            ),
        )?;
        drop((socks, api_listener));
        let mut child = Command::new(env!("CARGO_BIN_EXE_calibox-core"))
            .arg("-c")
            .arg(&cfg)
            .kill_on_drop(true)
            .spawn()?;
        loop {
            ensure!(child.try_wait()?.is_none(), "startup failed");
            if TcpStream::connect(socks_addr).await.is_ok() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(15)).await;
        }
        assert!(
            TcpStream::connect(api_addr).await.is_err(),
            "api.enable=false must not bind {api_addr}"
        );
        child.kill().await?;
        Ok(())
    })
    .await?
}

#[tokio::test]
async fn routes_by_inbound_user_and_user_id() -> Result<()> {
    timeout(Duration::from_secs(15), async {
        let dir = tempfile::tempdir()?;
        let (socks_addr, mut child, upstream_a, upstream_b) = {
            let _startup = STARTUP.lock().await;
            let (socks, up_a, up_b) = (reserve().await?, reserve().await?, reserve().await?);
            let (socks_addr, a_addr, b_addr) =
                (socks.local_addr()?, up_a.local_addr()?, up_b.local_addr()?);
            let cfg = dir.path().join("user_route.yaml");
            std::fs::write(
                &cfg,
                format!(
                    r#"dns:
  enable: false
users:
  - name: alice
    id: 7
    short-password: p1
inbounds:
  - name: app
    type: socks5
    listen: '{socks_addr}'
    users:
      - user: alice
      - username: bob
        password: p2
outbounds:
  - {{name: a, type: socks5, server: 127.0.0.1, port: {}}}
  - {{name: b, type: socks5, server: 127.0.0.1, port: {}}}
route:
  - IN-USER-ID,7,a
  - IN-USER,bob,b
  - MATCH,REJECT
"#,
                    a_addr.port(),
                    b_addr.port()
                ),
            )?;
            drop(socks);
            let mut child = Command::new(env!("CARGO_BIN_EXE_calibox-core"))
                .arg("-c")
                .arg(&cfg)
                .kill_on_drop(true)
                .spawn()?;
            loop {
                ensure!(child.try_wait()?.is_none(), "startup failed");
                if TcpStream::connect(socks_addr).await.is_ok() {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(15)).await;
            }
            (socks_addr, child, up_a, up_b)
        };

        let dial_auth = |username: &'static [u8], password: &'static [u8]| async move {
            let mut conn = TcpStream::connect(socks_addr).await?;
            conn.write_all(&[5, 1, 2]).await?;
            let mut method = [0u8; 2];
            conn.read_exact(&mut method).await?;
            assert_eq!(method, [5, 2]);
            let mut auth = Vec::with_capacity(3 + username.len() + password.len());
            auth.push(1);
            auth.push(username.len() as u8);
            auth.extend_from_slice(username);
            auth.push(password.len() as u8);
            auth.extend_from_slice(password);
            conn.write_all(&auth).await?;
            let mut status = [0u8; 2];
            conn.read_exact(&mut status).await?;
            assert_eq!(status, [1, 0]);
            let domain = b"one.example.test";
            conn.write_all(&[5, 1, 0, 3, domain.len() as u8]).await?;
            conn.write_all(domain).await?;
            conn.write_u16(443).await?;
            let mut rep = [0u8; 10];
            conn.read_exact(&mut rep).await?;
            assert_eq!(rep[1], 0);
            Result::<TcpStream>::Ok(conn)
        };

        let (mut c_alice, mut s_a) =
            tokio::try_join!(dial_auth(b"alice", b"p1"), upstream(&upstream_a))?;
        c_alice.write_all(b"from-alice").await?;
        let mut buf_a = [0u8; 10];
        s_a.read_exact(&mut buf_a).await?;
        assert_eq!(&buf_a, b"from-alice");

        let (mut c_bob, mut s_b) =
            tokio::try_join!(dial_auth(b"bob", b"p2"), upstream(&upstream_b))?;
        c_bob.write_all(b"from-bob").await?;
        let mut buf_b = [0u8; 8];
        s_b.read_exact(&mut buf_b).await?;
        assert_eq!(&buf_b, b"from-bob");

        child.kill().await?;
        Ok(())
    })
    .await?
}

#[tokio::test]
async fn automatic_updates_run_on_interval_and_reload_schedule_with_fixed_sources() -> Result<()> {
    use std::io::{Cursor, Write};
    use std::sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    };
    use zip::{CompressionMethod, ZipWriter, write::SimpleFileOptions};

    fn build_ui_zip(html: &[u8]) -> Vec<u8> {
        let mut cur = Cursor::new(Vec::new());
        {
            let mut zw = ZipWriter::new(&mut cur);
            zw.start_file(
                "index.html",
                SimpleFileOptions::default().compression_method(CompressionMethod::Deflated),
            )
            .unwrap();
            zw.write_all(html).unwrap();
            zw.finish().unwrap();
        }
        cur.into_inner()
    }

    timeout(Duration::from_secs(15), async {
        let dir = tempfile::tempdir()?;
        let payload = Arc::new(parking_lot::Mutex::new(build_ui_zip(b"<h1>auto-v1</h1>")));
        let hits = Arc::new(AtomicUsize::new(0));
        let update_srv = common::listen().await?;
        let update_addr = update_srv.local_addr()?;
        let srv_payload = payload.clone();
        let srv_hits = hits.clone();
        let srv_task = tokio::spawn(async move {
            while let Ok((mut sock, _)) = update_srv.accept().await {
                let body = srv_payload.lock().clone();
                srv_hits.fetch_add(1, Ordering::SeqCst);
                tokio::spawn(async move {
                    let mut req = [0u8; 1024];
                    let _ = sock.read(&mut req).await;
                    let head = format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        body.len()
                    );
                    let _ = sock.write_all(head.as_bytes()).await;
                    let _ = sock.write_all(&body).await;
                });
            }
        });

        let (socks_addr, api_addr, mut child) = {
            let _startup = STARTUP.lock().await;
            let (socks, api_listener) = (reserve().await?, reserve().await?);
            let (socks_addr, api_addr) = (socks.local_addr()?, api_listener.local_addr()?);
            let cfg_path = dir.path().join("auto_update.yaml");
            std::fs::write(
                &cfg_path,
                format!(
                    r#"config:
  data-dir: ./state
  updates:
    ui:
      url: 'http://{update_addr}/ui.zip'
      interval: 1s
api:
  enable: true
  listen: '{api_addr}'
  secret: test-secret
  ui: ./ui
inbounds:
  - {{name: app, type: socks5, listen: '{socks_addr}'}}
dns:
  enable: false
route:
  - MATCH,DIRECT
"#
                ),
            )?;
            drop((socks, api_listener));
            let mut child = Command::new(env!("CARGO_BIN_EXE_calibox-core"))
                .arg("-c")
                .arg(&cfg_path)
                .kill_on_drop(true)
                .spawn()?;
            loop {
                ensure!(child.try_wait()?.is_none(), "startup failed");
                if TcpStream::connect(socks_addr).await.is_ok()
                    && TcpStream::connect(api_addr).await.is_ok()
                {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(15)).await;
            }
            (socks_addr, api_addr, child)
        };

        let ui_index = dir.path().join("ui/index.html");
        // 1. Initial auto-update populates missing ./ui directory right after startup.
        loop {
            if std::fs::read(&ui_index).ok().as_deref() == Some(b"<h1>auto-v1</h1>") {
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        let ui_resp1 = api(api_addr, "GET", "/ui/", "").await?;
        assert!(ui_resp1.contains("<h1>auto-v1</h1>"), "got: {ui_resp1}");

        // 2. Periodic 1s interval automatically fetches updated UI v2 without manual POST /upgrade/ui.
        *payload.lock() = build_ui_zip(b"<h1>auto-v2</h1>");
        loop {
            if std::fs::read(&ui_index).ok().as_deref() == Some(b"<h1>auto-v2</h1>") {
                break;
            }
            tokio::time::sleep(Duration::from_millis(40)).await;
        }
        let ui_resp2 = api(api_addr, "GET", "/ui/", "").await?;
        assert!(ui_resp2.contains("<h1>auto-v2</h1>"), "got: {ui_resp2}");
        assert!(hits.load(Ordering::SeqCst) >= 2);

        // 3. Hot-reloading interval with identical update URLs succeeds,
        //    whereas changing an update URL at runtime is still rejected.
        let reload_ok_yaml = format!(
            "config:\n  data-dir: ./state\n  updates:\n    ui:\n      url: 'http://{update_addr}/ui.zip'\n      interval: 0\napi:\n  enable: true\n  listen: '{api_addr}'\n  secret: test-secret\n  ui: ./ui\ninbounds:\n  - {{name: app, type: socks5, listen: '{socks_addr}'}}\ndns:\n  enable: false\nroute:\n  - MATCH,DIRECT\n"
        );
        let ok_body = serde_json::json!({ "payload": reload_ok_yaml }).to_string();
        api_with_secret(api_addr, "PUT", "/configs", &ok_body, Some("test-secret")).await?;

        let reload_bad_url_yaml = format!(
            "config:\n  data-dir: ./state\n  updates:\n    ui:\n      url: 'http://{update_addr}/evil.zip'\n      interval: 0\napi:\n  enable: true\n  listen: '{api_addr}'\n  secret: test-secret\n  ui: ./ui\ninbounds:\n  - {{name: app, type: socks5, listen: '{socks_addr}'}}\ndns:\n  enable: false\nroute:\n  - MATCH,DIRECT\n"
        );
        let bad_body = serde_json::json!({ "payload": reload_bad_url_yaml }).to_string();
        let mut conn = TcpStream::connect(api_addr).await?;
        let req = format!(
            "PUT /configs HTTP/1.1\r\nHost: {api_addr}\r\nAuthorization: Bearer test-secret\r\nContent-Type: application/json\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{bad_body}",
            bad_body.len()
        );
        conn.write_all(req.as_bytes()).await?;
        let mut bad_resp = String::new();
        conn.read_to_string(&mut bad_resp).await?;
        assert!(
            bad_resp.starts_with("HTTP/1.1 400"),
            "expected 400 on URL mutation, got: {bad_resp}"
        );

        child.kill().await?;
        srv_task.abort();
        Ok(())
    })
    .await?
}
