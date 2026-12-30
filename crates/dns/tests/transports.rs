use std::{
    net::{Ipv4Addr, Ipv6Addr, SocketAddr},
    path::PathBuf,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
};

use anyhow::{Result, ensure};
use bytes::Bytes;
use calibox_dns::{Config, QueryNode, QueryRoute, Resolver};
use calibox_transport::{Flow, Handler, Stream, udp::Association};
use hickory_proto::{
    op::{Message, MessageType, OpCode, Query, ResponseCode},
    rr::{
        Name, RData, Record, RecordType,
        rdata::{A, AAAA, TXT},
    },
};
use http::{Request, Response, StatusCode, header};
use http_body_util::{BodyExt, Full};
use hyper::{body::Incoming, server::conn::http1, service::service_fn};
use hyper_util::rt::TokioIo;
use rustls::{
    ServerConfig,
    pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject},
};
use serde_json::json;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, UdpSocket},
};
use tokio_rustls::TlsAcceptor;

fn build_mock_response(req: &Message, force_servfail: bool, truncate_big: bool) -> Message {
    let mut resp = Message::new();
    resp.set_id(req.id())
        .set_message_type(MessageType::Response)
        .set_recursion_desired(req.recursion_desired())
        .set_recursion_available(true);
    let Some(q) = req.queries().first() else {
        resp.set_response_code(ResponseCode::FormErr);
        return resp;
    };
    resp.add_query(q.clone());
    if force_servfail {
        resp.set_response_code(ResponseCode::ServFail);
        return resp;
    }
    let name = q.name().to_ascii().to_ascii_lowercase();
    let trimmed = name.trim_end_matches('.');
    if truncate_big && trimmed == "big.example.test" {
        resp.set_truncated(true);
        return resp;
    }
    match q.query_type() {
        RecordType::A => {
            let ip = match trimmed {
                "dot.example.test" => Ipv4Addr::new(127, 0, 0, 1),
                "big.example.test" => Ipv4Addr::new(203, 0, 113, 99),
                "fakeleak.example.test" => Ipv4Addr::new(198, 18, 0, 42),
                _ => Ipv4Addr::new(203, 0, 113, 10),
            };
            resp.add_answer(Record::from_rdata(q.name().clone(), 60, RData::A(A(ip))));
        }
        RecordType::AAAA => {
            let ip: Ipv6Addr = "2001:db8::10".parse().unwrap();
            resp.add_answer(Record::from_rdata(
                q.name().clone(),
                60,
                RData::AAAA(AAAA(ip)),
            ));
        }
        RecordType::TXT => {
            resp.add_answer(Record::from_rdata(
                q.name().clone(),
                60,
                RData::TXT(TXT::new(vec!["hello-dns".into()])),
            ));
        }
        _ => {}
    }
    resp
}

fn self_signed_cert(domain: &str) -> Result<(String, String, PathBuf)> {
    let cert = rcgen::generate_simple_self_signed(vec![domain.to_owned()])?;
    let cert_pem = cert.cert.pem();
    let key_pem = cert.key_pair.serialize_pem();
    let ca_path = std::env::temp_dir().join(format!(
        "calibox-dns-test-ca-{}-{}.pem",
        std::process::id(),
        rand::random::<u64>()
    ));
    std::fs::write(&ca_path, &cert_pem)?;
    Ok((cert_pem, key_pem, ca_path))
}

fn server_tls_config(cert_pem: &str, key_pem: &str, alpn: Vec<Vec<u8>>) -> Result<ServerConfig> {
    let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(cert_pem.as_bytes())
        .collect::<std::result::Result<_, _>>()?;
    let key = PrivateKeyDer::from_pem_slice(key_pem.as_bytes())?;
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut cfg = ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()?
        .with_no_client_auth()
        .with_single_cert(certs, key)?;
    cfg.alpn_protocols = alpn;
    Ok(cfg)
}

fn make_wire_query(name: &str, kind: RecordType, id: u16) -> Result<Vec<u8>> {
    let mut msg = Message::new();
    msg.set_id(id)
        .set_message_type(MessageType::Query)
        .set_op_code(OpCode::Query)
        .set_recursion_desired(true)
        .add_query(Query::query(Name::from_ascii(name)?, kind));
    Ok(msg.to_vec()?)
}

fn resolver_with(ns: Vec<String>, base_ns: Vec<String>, ipv6: bool) -> Result<Resolver> {
    let cfg: Config = serde_json::from_value(json!({
        "ipv6": ipv6,
        "fake-ip-filter": ["+.example.test"],
        "ns": ns,
        "base-ns": base_ns,
    }))?;
    Resolver::new(cfg, "")
}

/// An outbound that reaches every host at 127.0.0.1.
struct Outbound {
    udp: bool,
    targets: std::sync::Mutex<Vec<String>>,
}

#[async_trait::async_trait]
impl Handler for Outbound {
    async fn connect(&self, flow: Flow) -> Result<Stream> {
        self.targets
            .lock()
            .unwrap()
            .push(format!("tcp {}", flow.target.host));
        let stream = tokio::net::TcpStream::connect(("127.0.0.1", flow.target.port)).await?;
        Ok(Box::new(stream))
    }

    async fn associate(&self, flow: Flow) -> Result<Option<Association>> {
        if !self.udp {
            return Ok(None);
        }
        self.targets
            .lock()
            .unwrap()
            .push(format!("udp {}", flow.target.host));
        let socket = UdpSocket::bind("127.0.0.1:0").await?;
        socket.connect(("127.0.0.1", flow.target.port)).await?;
        Ok(Some(Box::new(calibox_transport::udp::Connected(socket))))
    }
}

/// Queries `ns` through an outbound and returns how the outbound was used. The host of `ns`
/// must be `dns.invalid`, which only the outbound can reach.
async fn through_outbound(ns: String, udp: bool) -> Result<Vec<String>> {
    let resolver = resolver_with(vec![ns], vec!["127.0.0.1:9".into()], false)?;
    let outbound = Arc::new(Outbound {
        udp,
        targets: Default::default(),
    });
    let handler = outbound.clone();
    resolver.set_route(Box::new(move |_, _| {
        Ok(QueryRoute::Node(QueryNode {
            name: "exit".into(),
            handler: handler.clone(),
            remote_dns: true,
        }))
    }));
    for (id, name) in [(1, "one.example.test."), (2, "two.example.test.")] {
        let raw = resolver
            .exchange(make_wire_query(name, RecordType::A, id)?)
            .await?;
        let answer = Message::from_vec(&raw)?;
        assert_eq!(answer.id(), id);
        assert_eq!(
            answer.answers()[0].data().unwrap().to_string(),
            "203.0.113.10"
        );
    }
    let addrs = resolver.direct_addresses("three.example.test", 80).await?;
    assert_eq!(addrs, ["203.0.113.10:80".parse()?]);
    let targets = outbound.targets.lock().unwrap().clone();
    Ok(targets)
}

#[tokio::test]
async fn a_closed_udp_port_fails_at_once() -> Result<()> {
    let closed = UdpSocket::bind("127.0.0.1:0").await?.local_addr()?;
    let resolver = resolver_with(vec![closed.to_string()], vec![], false)?;
    let started = std::time::Instant::now();
    assert!(
        resolver
            .direct_addresses("app.example.test", 80)
            .await
            .is_err()
    );
    assert!(started.elapsed() < std::time::Duration::from_secs(1));
    Ok(())
}

#[tokio::test]
async fn udp_through_an_outbound_uses_tcp_if_udp_is_unavailable() -> Result<()> {
    let (tcp, udp) = bind_dns_pair().await?;
    let port = udp.local_addr()?.port();
    let udp_server = tokio::spawn(async move {
        while let Ok((req, peer)) = receive_query(&udp).await {
            let wire = build_mock_response(&req, false, false).to_vec().unwrap();
            let _ = udp.send_to(&wire, peer).await;
        }
    });
    let tcp_server = tokio::spawn(async move {
        while let Ok((mut stream, _)) = tcp.accept().await {
            let len = stream.read_u16().await.unwrap();
            let mut buf = vec![0; len.into()];
            stream.read_exact(&mut buf).await.unwrap();
            let req = Message::from_vec(&buf).unwrap();
            let wire = build_mock_response(&req, false, false).to_vec().unwrap();
            stream.write_u16(wire.len() as u16).await.unwrap();
            stream.write_all(&wire).await.unwrap();
        }
    });
    let ns = format!("udp://dns.invalid:{port}");
    assert_eq!(
        through_outbound(ns.clone(), true).await?,
        ["udp dns.invalid"; 3]
    );
    assert_eq!(through_outbound(ns, false).await?, ["tcp dns.invalid"; 3]);
    udp_server.abort();
    tcp_server.abort();
    Ok(())
}

async fn receive_query(socket: &UdpSocket) -> Result<(Message, SocketAddr)> {
    let mut buf = [0; 4096];
    let (n, peer) = tokio::time::timeout(
        std::time::Duration::from_secs(2),
        socket.recv_from(&mut buf),
    )
    .await??;
    Ok((Message::from_vec(&buf[..n])?, peer))
}

#[tokio::test]
async fn mixed_system_txt_respects_client_udp_budget_and_filters_glue() -> Result<()> {
    let socket = UdpSocket::bind("127.0.0.1:0").await?;
    let resolver = resolver_with(
        vec!["system".into(), socket.local_addr()?.to_string()],
        vec![],
        false,
    )?;
    let server = tokio::spawn(async move {
        loop {
            let (req, peer) = receive_query(&socket).await?;
            let mut resp = build_mock_response(&req, false, false);
            let name = req.queries()[0].name().clone();
            resp.add_answer(Record::from_rdata(
                name.clone(),
                60,
                RData::TXT(TXT::new(vec!["x".repeat(200); 3])),
            ));
            resp.add_additional(Record::from_rdata(
                name.clone(),
                60,
                RData::A(A("198.18.0.10".parse()?)),
            ));
            resp.add_additional(Record::from_rdata(
                name.clone(),
                60,
                RData::AAAA(AAAA("2001:db8::1".parse()?)),
            ));
            resp.add_additional(Record::from_rdata(
                name,
                60,
                RData::A(A("192.0.2.1".parse()?)),
            ));
            socket.send_to(&resp.to_vec()?, peer).await?;
        }
        #[allow(unreachable_code)]
        Ok::<_, anyhow::Error>(())
    });
    let query = make_wire_query("large.example.test.", RecordType::TXT, 42)?;
    let small = resolver.exchange_udp(query.clone()).await?;
    assert!(small.len() <= 512);
    let truncated = Message::from_vec(&small)?;
    assert!(truncated.truncated());
    assert_eq!(truncated.id(), 42);
    let mut edns_query = Message::from_vec(&query)?;
    assert_eq!(truncated.queries(), edns_query.queries());
    edns_query
        .extensions_mut()
        .get_or_insert_default()
        .set_max_payload(1232);
    for full in [
        resolver.exchange_udp(edns_query.to_vec()?).await?,
        resolver.exchange(query).await?,
    ] {
        assert!((513..=1232).contains(&full.len()));
        let response = Message::from_vec(&full)?;
        assert!(!response.truncated());
        assert_eq!(response.answers().len(), 2);
        assert_eq!(response.additionals().len(), 1);
        assert_eq!(
            response.additionals()[0].data().unwrap().to_string(),
            "192.0.2.1"
        );
    }
    server.abort();
    Ok(())
}

#[tokio::test]
async fn direct_observes_zero_ttl_and_flush_during_bootstrap() -> Result<()> {
    let bootstrap = UdpSocket::bind("127.0.0.1:0").await?;
    let upstream = UdpSocket::bind("127.0.0.1:0").await?;
    let resolver = resolver_with(
        vec![format!(
            "udp://dot.example.test:{}",
            upstream.local_addr()?.port()
        )],
        vec![bootstrap.local_addr()?.to_string()],
        false,
    )?;
    for round in 0..2 {
        let client = resolver.clone();
        let lookup =
            tokio::spawn(async move { client.direct_addresses("app.example.test", 443).await });
        let (req, peer) = receive_query(&bootstrap).await?;
        if round == 0 {
            resolver.flush_dns();
        }
        bootstrap
            .send_to(&build_mock_response(&req, false, false).to_vec()?, peer)
            .await?;
        let (req, peer) = receive_query(&upstream).await?;
        let mut resp = build_mock_response(&req, false, false);
        resp.answers_mut()[0].set_ttl(0);
        upstream.send_to(&resp.to_vec()?, peer).await?;
        assert_eq!(lookup.await??, ["203.0.113.10:443".parse::<SocketAddr>()?]);
    }
    // The second query began after the flush. Only its zero TTL prevents reuse.
    let lookup =
        tokio::spawn(async move { resolver.direct_addresses("app.example.test", 443).await });
    let (req, peer) = receive_query(&upstream).await?;
    upstream
        .send_to(&build_mock_response(&req, false, false).to_vec()?, peer)
        .await?;
    assert_eq!(lookup.await??.len(), 1);
    Ok(())
}

/// Answers every query with `ip` and counts them.
async fn counting_server(ip: &str) -> Result<(SocketAddr, Arc<std::sync::atomic::AtomicUsize>)> {
    let socket = UdpSocket::bind("127.0.0.1:0").await?;
    let addr = socket.local_addr()?;
    let count = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let (seen, ip) = (count.clone(), ip.parse()?);
    tokio::spawn(async move {
        let mut buf = [0; 4096];
        while let Ok((n, peer)) = socket.recv_from(&mut buf).await {
            let req = Message::from_vec(&buf[..n]).unwrap();
            seen.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            let mut resp = Message::new();
            let query = req.queries()[0].clone();
            resp.set_id(req.id())
                .set_message_type(MessageType::Response)
                .add_answer(Record::from_rdata(
                    query.name().clone(),
                    60,
                    RData::A(A(ip)),
                ))
                .add_query(query);
            socket.send_to(&resp.to_vec().unwrap(), peer).await.unwrap();
        }
    });
    Ok((addr, count))
}

#[tokio::test]
async fn other_nameservers_default_to_ns() -> Result<()> {
    let count = |c: &std::sync::atomic::AtomicUsize| c.load(std::sync::atomic::Ordering::SeqCst);
    // `ns` resolves everything to loopback, so it also yields the address of `named`.
    let (ns, ns_hits) = counting_server("127.0.0.1").await?;
    let (named, named_hits) = counting_server("203.0.113.7").await?;
    let named_ns = format!("udp://dns.example.test:{}", named.port());
    let resolver = |value: serde_json::Value| -> Result<Resolver> {
        Resolver::new(serde_json::from_value(value)?, "")
    };

    // base-ns: the hostname in proxy-ns is looked up with ns.
    let r = resolver(json!({"ipv6": false, "ns": [ns.to_string()], "proxy-ns": [named_ns]}))?;
    let addrs = r.proxy_server_addresses("node.example.test", 443).await?;
    assert_eq!(addrs, ["203.0.113.7:443".parse::<SocketAddr>()?]);
    assert_eq!((count(&ns_hits), count(&named_hits)), (1, 1));
    // update-ns
    let addrs = r.update_addresses("update.example.test", 443).await?;
    assert_eq!(addrs, ["127.0.0.1:443".parse::<SocketAddr>()?]);
    assert_eq!((count(&ns_hits), count(&named_hits)), (2, 1));

    // proxy-ns
    let r = resolver(json!({"ipv6": false, "ns": [ns.to_string()]}))?;
    let addrs = r.proxy_server_addresses("node.example.test", 443).await?;
    assert_eq!(addrs, ["127.0.0.1:443".parse::<SocketAddr>()?]);
    assert_eq!(count(&ns_hits), 3);

    // An explicit base-ns resolves hostnames of upstreams only; it does not replace an empty ns.
    let r = resolver(json!({"ipv6": false, "base-ns": [ns.to_string()]}))?;
    r.proxy_server_addresses("localhost", 443).await?;
    r.update_addresses("localhost", 443).await?;
    assert_eq!(count(&ns_hits), 3);
    Ok(())
}

#[tokio::test]
async fn local_uses_the_system_resolver() -> Result<()> {
    for name in ["local", "LOCAL", "system"] {
        let r = resolver_with(vec![name.into()], vec![], false)?;
        let addrs = r.direct_addresses("localhost", 80).await?;
        assert_eq!(addrs, ["127.0.0.1:80".parse::<SocketAddr>()?]);
    }
    Ok(())
}

#[test]
fn config_validation_rejects_invalid_upstreams() -> Result<()> {
    for bad in [
        "",
        "ftp://1.1.1.1",
        "1.1.1.1:0",
        "udp://1.1.1.1:0",
        "tcp://1.1.1.1/path",
        "tls://1.1.1.1:853/path",
        "udp://1.1.1.1:53?sni=a.test",
        "tls://1.1.1.1:853?unknown=1",
        "tls://1.1.1.1:853?disable-cert-verify=maybe",
        "tls://1.1.1.1:853?ca-file=/nonexistent/calibox-ca-missing.pem",
        "https://user:pass@1.1.1.1/dns-query",
        "not-a-valid-ip-or-url",
    ] {
        assert!(
            resolver_with(vec![bad.into()], vec![], true).is_err(),
            "expected failure for ns {bad:?}"
        );
    }
    // base-ns rejects domain names to prevent bootstrap recursion.
    for bad_bootstrap in [
        "udp://dns.example.test:53",
        "tls://dns.example.test:853",
        "https://dns.example.test/dns-query",
        "quic://dns.example.test:853",
    ] {
        assert!(
            resolver_with(vec![], vec![bad_bootstrap.into()], true).is_err(),
            "expected failure for base-ns {bad_bootstrap:?}"
        );
    }
    // Valid formats parse cleanly.
    let ok_list = vec![
        "local".into(),
        "system".into(),
        "1.1.1.1".into(),
        "1.1.1.1:5353".into(),
        "[2606:4700:4700::1111]".into(),
        "[2606:4700:4700::1111]:5353".into(),
        "udp://8.8.8.8:53".into(),
        "tcp://8.8.8.8:53".into(),
        "tls://1.1.1.1:853?sni=cloudflare-dns.com".into(),
        "https://dns.google/dns-query".into(),
        "http://127.0.0.1:8080/dns-query".into(),
        "quic://dns.adguard-dns.com:853".into(),
    ];
    let ok_bootstrap = vec![
        "local".into(),
        "system".into(),
        "223.5.5.5".into(),
        "tcp://1.1.1.1:53".into(),
        "tls://1.1.1.1:853?sni=cloudflare-dns.com".into(),
    ];
    let _ = resolver_with(ok_list, ok_bootstrap, true)?;
    Ok(())
}

async fn bind_dns_pair() -> Result<(TcpListener, UdpSocket)> {
    for _ in 0..32 {
        let tcp = TcpListener::bind("127.0.0.1:0").await?;
        match UdpSocket::bind(tcp.local_addr()?).await {
            Ok(udp) => return Ok((tcp, udp)),
            Err(error) if error.kind() == std::io::ErrorKind::AddrInUse => continue,
            Err(error) => return Err(error.into()),
        }
    }
    anyhow::bail!("no loopback port available for both TCP and UDP")
}

#[tokio::test]
async fn udp_and_truncated_tcp_fallback() -> Result<()> {
    let (tcp, udp) = bind_dns_pair().await?;
    let udp = Arc::new(udp);
    let addr = udp.local_addr()?;

    let udp_srv = tokio::spawn({
        let udp = udp.clone();
        async move {
            let mut buf = [0u8; 4096];
            while let Ok((n, peer)) = udp.recv_from(&mut buf).await {
                if let Ok(req) = Message::from_vec(&buf[..n]) {
                    let resp = build_mock_response(&req, false, true);
                    if let Ok(wire) = resp.to_vec() {
                        let _ = udp.send_to(&wire, peer).await;
                    }
                }
            }
        }
    });
    let tcp_srv = tokio::spawn(async move {
        while let Ok((mut s, _)) = tcp.accept().await {
            tokio::spawn(async move {
                let Ok(len) = s.read_u16().await else { return };
                let mut buf = vec![0u8; len as usize];
                if s.read_exact(&mut buf).await.is_err() {
                    return;
                }
                if let Ok(req) = Message::from_vec(&buf) {
                    let resp = build_mock_response(&req, false, false);
                    if let Ok(wire) = resp.to_vec() {
                        let _ = s.write_u16(wire.len() as u16).await;
                        let _ = s.write_all(&wire).await;
                    }
                }
            });
        }
    });

    // Test bare IP:port format as UDP upstream.
    let resolver = resolver_with(vec![addr.to_string()], vec![], true)?;
    let addrs = resolver.direct_addresses("app.example.test", 443).await?;
    ensure!(addrs.contains(&"203.0.113.10:443".parse()?));
    ensure!(addrs.contains(&"[2001:db8::10]:443".parse()?));

    // Truncated UDP answer automatically retries over TCP.
    let raw = resolver
        .exchange(make_wire_query("big.example.test.", RecordType::A, 0x1234)?)
        .await?;
    let resp = Message::from_vec(&raw)?;
    assert_eq!(resp.id(), 0x1234);
    assert!(!resp.truncated());
    assert_eq!(
        resp.answers()[0].data().unwrap().to_string(),
        "203.0.113.99"
    );

    // Non-A/AAAA record (TXT) forwards cleanly to upstream.
    let txt_json = resolver.query("app.example.test", "TXT").await?;
    assert_eq!(txt_json["Answer"][0]["data"], "hello-dns");

    udp_srv.abort();
    tcp_srv.abort();
    Ok(())
}

#[tokio::test]
async fn dns_over_tcp_roundtrip() -> Result<()> {
    let tcp = TcpListener::bind("127.0.0.1:0").await?;
    let addr = tcp.local_addr()?;
    let srv = tokio::spawn(async move {
        while let Ok((mut s, _)) = tcp.accept().await {
            tokio::spawn(async move {
                let Ok(len) = s.read_u16().await else { return };
                let mut buf = vec![0u8; len as usize];
                if s.read_exact(&mut buf).await.is_err() {
                    return;
                }
                if let Ok(req) = Message::from_vec(&buf) {
                    let resp = build_mock_response(&req, false, false);
                    if let Ok(wire) = resp.to_vec() {
                        let _ = s.write_u16(wire.len() as u16).await;
                        let _ = s.write_all(&wire).await;
                    }
                }
            });
        }
    });

    let resolver = resolver_with(vec![format!("tcp://{addr}")], vec![], false)?;
    let addrs = resolver.direct_addresses("app.example.test", 80).await?;
    assert_eq!(addrs, vec!["203.0.113.10:80".parse::<SocketAddr>()?]);

    // ipv6: false returns empty NOERROR for AAAA.
    let raw = resolver
        .exchange(make_wire_query(
            "app.example.test.",
            RecordType::AAAA,
            0x2222,
        )?)
        .await?;
    let resp = Message::from_vec(&raw)?;
    assert_eq!(resp.response_code(), ResponseCode::NoError);
    assert!(resp.answers().is_empty());

    let used = through_outbound(format!("tcp://dns.invalid:{}", addr.port()), false).await?;
    assert!(!used.is_empty() && used.iter().all(|t| t == "tcp dns.invalid"));

    srv.abort();
    Ok(())
}

#[tokio::test]
async fn dot_roundtrip_with_ca_and_skip_verify() -> Result<()> {
    let (cert_pem, key_pem, ca_path) = self_signed_cert("dns.example.test")?;
    let tls_cfg = server_tls_config(&cert_pem, &key_pem, vec![b"dot".to_vec()])?;
    let acceptor = TlsAcceptor::from(Arc::new(tls_cfg));
    let tcp = TcpListener::bind("127.0.0.1:0").await?;
    let addr = tcp.local_addr()?;

    let srv = tokio::spawn(async move {
        while let Ok((s, _)) = tcp.accept().await {
            let acceptor = acceptor.clone();
            tokio::spawn(async move {
                let Ok(mut tls) = acceptor.accept(s).await else {
                    return;
                };
                let Ok(len) = tls.read_u16().await else {
                    return;
                };
                let mut buf = vec![0u8; len as usize];
                if tls.read_exact(&mut buf).await.is_err() {
                    return;
                }
                if let Ok(req) = Message::from_vec(&buf) {
                    let resp = build_mock_response(&req, false, false);
                    if let Ok(wire) = resp.to_vec() {
                        let _ = tls.write_u16(wire.len() as u16).await;
                        let _ = tls.write_all(&wire).await;
                        let _ = tls.flush().await;
                    }
                }
            });
        }
    });

    // Verified with custom CA.
    let with_ca = resolver_with(
        vec![format!(
            "tls://{addr}?sni=dns.example.test&ca-file={}",
            ca_path.display()
        )],
        vec![],
        true,
    )?;
    let addrs = with_ca.direct_addresses("app.example.test", 443).await?;
    ensure!(addrs.contains(&"203.0.113.10:443".parse()?));

    // Verified with disable-cert-verify=true.
    let skip_verify = resolver_with(
        vec![format!(
            "tls://{addr}?sni=dns.example.test&disable-cert-verify=true"
        )],
        vec![],
        true,
    )?;
    let raw = skip_verify
        .exchange(make_wire_query("app.example.test.", RecordType::A, 0x3333)?)
        .await?;
    let resp = Message::from_vec(&raw)?;
    assert_eq!(resp.id(), 0x3333);
    assert_eq!(
        resp.answers()[0].data().unwrap().to_string(),
        "203.0.113.10"
    );

    // Without CA or disable-cert-verify, self-signed cert must be rejected.
    let strict = resolver_with(
        vec![format!("tls://{addr}?sni=dns.example.test")],
        vec![],
        true,
    )?;
    assert!(
        strict
            .direct_addresses("app.example.test", 443)
            .await
            .is_err()
    );

    let used = through_outbound(
        format!(
            "tls://dns.invalid:{}?sni=dns.example.test&ca-file={}",
            addr.port(),
            ca_path.display()
        ),
        false,
    )
    .await?;
    assert!(!used.is_empty() && used.iter().all(|t| t == "tcp dns.invalid"));

    srv.abort();
    let _ = std::fs::remove_file(&ca_path);
    Ok(())
}

#[tokio::test]
async fn doh_https_and_http_roundtrip() -> Result<()> {
    let (cert_pem, key_pem, ca_path) = self_signed_cert("doh.example.test")?;
    let tls_cfg = server_tls_config(&cert_pem, &key_pem, vec![b"http/1.1".to_vec()])?;
    let acceptor = TlsAcceptor::from(Arc::new(tls_cfg));
    let https_tcp = TcpListener::bind("127.0.0.1:0").await?;
    let https_addr = https_tcp.local_addr()?;
    let http_tcp = TcpListener::bind("127.0.0.1:0").await?;
    let http_addr = http_tcp.local_addr()?;

    async fn handle_doh(
        req: Request<Incoming>,
    ) -> std::result::Result<Response<Full<Bytes>>, hyper::Error> {
        let ct_ok = req
            .headers()
            .get(header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            == Some("application/dns-message");
        let path_ok = req.uri().path() == "/custom-dns" || req.uri().path() == "/dns-query";
        if !ct_ok || !path_ok {
            return Ok(Response::builder()
                .status(StatusCode::BAD_REQUEST)
                .body(Full::new(Bytes::new()))
                .unwrap());
        }
        let body = req.into_body().collect().await?.to_bytes();
        let dns_req = Message::from_vec(&body).unwrap();
        // RFC 8484 §4.1: DoH client sets DNS message ID to 0.
        assert_eq!(dns_req.id(), 0);
        let resp = build_mock_response(&dns_req, false, false);
        let wire = resp.to_vec().unwrap();
        Ok(Response::builder()
            .status(StatusCode::OK)
            .header(header::CONTENT_TYPE, "application/dns-message")
            .body(Full::new(Bytes::from(wire)))
            .unwrap())
    }

    let https_srv = tokio::spawn(async move {
        while let Ok((s, _)) = https_tcp.accept().await {
            let acceptor = acceptor.clone();
            tokio::spawn(async move {
                let Ok(tls) = acceptor.accept(s).await else {
                    return;
                };
                let _ = http1::Builder::new()
                    .serve_connection(TokioIo::new(tls), service_fn(handle_doh))
                    .await;
            });
        }
    });
    let http_srv = tokio::spawn(async move {
        while let Ok((s, _)) = http_tcp.accept().await {
            tokio::spawn(async move {
                let _ = http1::Builder::new()
                    .serve_connection(TokioIo::new(s), service_fn(handle_doh))
                    .await;
            });
        }
    });

    // HTTPS DoH with custom path + CA verification.
    let doh_https = resolver_with(
        vec![format!(
            "https://{https_addr}/custom-dns?sni=doh.example.test&ca-file={}",
            ca_path.display()
        )],
        vec![],
        true,
    )?;
    let raw = doh_https
        .exchange(make_wire_query("app.example.test.", RecordType::A, 0x4444)?)
        .await?;
    let resp = Message::from_vec(&raw)?;
    assert_eq!(resp.id(), 0x4444);
    assert_eq!(
        resp.answers()[0].data().unwrap().to_string(),
        "203.0.113.10"
    );

    // Plaintext HTTP DoH with default /dns-query path.
    let doh_http = resolver_with(vec![format!("http://{http_addr}")], vec![], true)?;
    let addrs = doh_http.direct_addresses("app.example.test", 80).await?;
    ensure!(addrs.contains(&"203.0.113.10:80".parse()?));

    // The outbound connection is reused for all three queries.
    let used = through_outbound(
        format!(
            "https://dns.invalid:{}/custom-dns?sni=doh.example.test&ca-file={}",
            https_addr.port(),
            ca_path.display()
        ),
        false,
    )
    .await?;
    assert_eq!(used, ["tcp dns.invalid"]);

    https_srv.abort();
    http_srv.abort();
    let _ = std::fs::remove_file(&ca_path);
    Ok(())
}

#[tokio::test]
async fn doq_roundtrip() -> Result<()> {
    let (cert_pem, key_pem, ca_path) = self_signed_cert("doq.example.test")?;
    let tls_cfg = server_tls_config(&cert_pem, &key_pem, vec![b"doq".to_vec()])?;
    let quic_crypto = quinn::crypto::rustls::QuicServerConfig::try_from(tls_cfg)?;
    let server_cfg = quinn::ServerConfig::with_crypto(Arc::new(quic_crypto));
    let endpoint = quinn::Endpoint::server(server_cfg, "127.0.0.1:0".parse()?)?;
    let addr = endpoint.local_addr()?;

    let srv = tokio::spawn(async move {
        while let Some(incoming) = endpoint.accept().await {
            tokio::spawn(async move {
                let Ok(conn) = incoming.await else { return };
                while let Ok((mut send, mut recv)) = conn.accept_bi().await {
                    let mut len_buf = [0u8; 2];
                    if recv.read_exact(&mut len_buf).await.is_err() {
                        break;
                    }
                    let len = u16::from_be_bytes(len_buf) as usize;
                    let mut buf = vec![0u8; len];
                    if recv.read_exact(&mut buf).await.is_err() {
                        break;
                    }
                    let req = Message::from_vec(&buf).unwrap();
                    // RFC 9250 §4.2.1: DoQ client sets DNS message ID to 0.
                    assert_eq!(req.id(), 0);
                    let resp = build_mock_response(&req, false, false);
                    let wire = resp.to_vec().unwrap();
                    let _ = send.write_all(&(wire.len() as u16).to_be_bytes()).await;
                    let _ = send.write_all(&wire).await;
                    let _ = send.finish();
                }
            });
        }
    });

    let resolver = resolver_with(
        vec![format!(
            "quic://{addr}?sni=doq.example.test&ca-file={}",
            ca_path.display()
        )],
        vec![],
        true,
    )?;
    let raw = resolver
        .exchange(make_wire_query("app.example.test.", RecordType::A, 0x5555)?)
        .await?;
    let resp = Message::from_vec(&raw)?;
    assert_eq!(resp.id(), 0x5555);
    assert_eq!(
        resp.answers()[0].data().unwrap().to_string(),
        "203.0.113.10"
    );

    // The outbound connection is reused for all three queries.
    let used = through_outbound(
        format!(
            "quic://dns.invalid:{}?sni=doq.example.test&ca-file={}",
            addr.port(),
            ca_path.display()
        ),
        true,
    )
    .await?;
    assert_eq!(used, ["udp dns.invalid"]);

    srv.abort();
    let _ = std::fs::remove_file(&ca_path);
    Ok(())
}

#[tokio::test]
async fn bootstrap_default_nameserver_and_failover() -> Result<()> {
    // 1. UDP bootstrap server resolves dot.example.test -> 127.0.0.1.
    let boot_udp = Arc::new(UdpSocket::bind("127.0.0.1:0").await?);
    let boot_addr = boot_udp.local_addr()?;
    let boot_srv = tokio::spawn({
        let boot_udp = boot_udp.clone();
        async move {
            let mut buf = [0u8; 4096];
            while let Ok((n, peer)) = boot_udp.recv_from(&mut buf).await {
                if let Ok(req) = Message::from_vec(&buf[..n]) {
                    let resp = build_mock_response(&req, false, false);
                    if let Ok(wire) = resp.to_vec() {
                        let _ = boot_udp.send_to(&wire, peer).await;
                    }
                }
            }
        }
    });

    // 2. Broken TCP server always returns SERVFAIL.
    let bad_tcp = TcpListener::bind("127.0.0.1:0").await?;
    let bad_addr = bad_tcp.local_addr()?;
    let bad_srv = tokio::spawn(async move {
        while let Ok((mut s, _)) = bad_tcp.accept().await {
            tokio::spawn(async move {
                let Ok(len) = s.read_u16().await else { return };
                let mut buf = vec![0u8; len as usize];
                if s.read_exact(&mut buf).await.is_err() {
                    return;
                }
                if let Ok(req) = Message::from_vec(&buf) {
                    let resp = build_mock_response(&req, true, false);
                    if let Ok(wire) = resp.to_vec() {
                        let _ = s.write_u16(wire.len() as u16).await;
                        let _ = s.write_all(&wire).await;
                    }
                }
            });
        }
    });

    // 3. Healthy DoT server with cert for dot.example.test.
    let (cert_pem, key_pem, ca_path) = self_signed_cert("dot.example.test")?;
    let tls_cfg = server_tls_config(&cert_pem, &key_pem, vec![b"dot".to_vec()])?;
    let acceptor = TlsAcceptor::from(Arc::new(tls_cfg));
    let dot_tcp = TcpListener::bind("127.0.0.1:0").await?;
    let dot_port = dot_tcp.local_addr()?.port();
    let dot_srv = tokio::spawn(async move {
        while let Ok((s, _)) = dot_tcp.accept().await {
            let acceptor = acceptor.clone();
            tokio::spawn(async move {
                let Ok(mut tls) = acceptor.accept(s).await else {
                    return;
                };
                let Ok(len) = tls.read_u16().await else {
                    return;
                };
                let mut buf = vec![0u8; len as usize];
                if tls.read_exact(&mut buf).await.is_err() {
                    return;
                }
                if let Ok(req) = Message::from_vec(&buf) {
                    let resp = build_mock_response(&req, false, false);
                    if let Ok(wire) = resp.to_vec() {
                        let _ = tls.write_u16(wire.len() as u16).await;
                        let _ = tls.write_all(&wire).await;
                        let _ = tls.flush().await;
                    }
                }
            });
        }
    });

    let resolver = resolver_with(
        vec![
            format!("tcp://{bad_addr}"),
            format!(
                "tls://dot.example.test:{dot_port}?ca-file={}",
                ca_path.display()
            ),
        ],
        vec![format!("udp://{boot_addr}")],
        true,
    )?;

    // Failover skips SERVFAIL TCP and uses bootstrapped DoT.
    let addrs = resolver.direct_addresses("app.example.test", 443).await?;
    ensure!(addrs.contains(&"203.0.113.10:443".parse()?));

    // Upstream returning an IP inside Fake-IP range (198.18.0.42) is sanitized out.
    let raw = resolver
        .exchange(make_wire_query(
            "fakeleak.example.test.",
            RecordType::A,
            0x6666,
        )?)
        .await?;
    let resp = Message::from_vec(&raw)?;
    assert!(resp.answers().is_empty());

    boot_srv.abort();
    bad_srv.abort();
    dot_srv.abort();
    let _ = std::fs::remove_file(&ca_path);
    Ok(())
}

#[tokio::test]
async fn fake_ip_suppresses_non_address_queries_without_upstream_leak() -> Result<()> {
    let upstream = Arc::new(UdpSocket::bind("127.0.0.1:0").await?);
    let upstream_addr = upstream.local_addr()?;
    let forwarded = Arc::new(std::sync::Mutex::new(Vec::<(String, RecordType)>::new()));
    let srv = tokio::spawn({
        let upstream = upstream.clone();
        let forwarded = forwarded.clone();
        async move {
            let mut buf = [0u8; 4096];
            while let Ok((n, peer)) = upstream.recv_from(&mut buf).await {
                if let Ok(req) = Message::from_vec(&buf[..n])
                    && let Some(q) = req.queries().first()
                {
                    forwarded
                        .lock()
                        .unwrap()
                        .push((q.name().to_ascii(), q.query_type()));
                    let resp = build_mock_response(&req, false, false);
                    if let Ok(wire) = resp.to_vec() {
                        let _ = upstream.send_to(&wire, peer).await;
                    }
                }
            }
        }
    });

    let resolver = resolver_with(vec![format!("udp://{upstream_addr}")], vec![], true)?;

    for kind in [RecordType::HTTPS, RecordType::SVCB, RecordType::TXT] {
        let raw = resolver
            .exchange(make_wire_query("leak.blocked.test.", kind, 0x1001)?)
            .await?;
        let resp = Message::from_vec(&raw)?;
        assert_eq!(resp.response_code(), ResponseCode::NoError);
        assert!(resp.answers().is_empty());
    }
    assert!(
        forwarded.lock().unwrap().is_empty(),
        "Fake-IP non-address queries must never touch upstream ns"
    );

    let txt_raw = resolver
        .exchange(make_wire_query(
            "large.example.test.",
            RecordType::TXT,
            0x1002,
        )?)
        .await?;
    let txt_resp = Message::from_vec(&txt_raw)?;
    assert_eq!(txt_resp.answers().len(), 1);
    assert_eq!(forwarded.lock().unwrap().len(), 1);

    srv.abort();
    Ok(())
}

#[tokio::test]
async fn update_addresses_uses_update_ns_independently() -> Result<()> {
    async fn spawn_fixed_udp(ip: Ipv4Addr) -> Result<(SocketAddr, tokio::task::JoinHandle<()>)> {
        let sock = UdpSocket::bind("127.0.0.1:0").await?;
        let addr = sock.local_addr()?;
        let handle = tokio::spawn(async move {
            let mut buf = [0u8; 4096];
            while let Ok((n, peer)) = sock.recv_from(&mut buf).await {
                if let Ok(req) = Message::from_vec(&buf[..n]) {
                    let mut resp = Message::new();
                    resp.set_id(req.id())
                        .set_message_type(MessageType::Response)
                        .set_recursion_desired(req.recursion_desired())
                        .set_recursion_available(true);
                    if let Some(q) = req.queries().first() {
                        resp.add_query(q.clone());
                        if q.query_type() == RecordType::A {
                            resp.add_answer(Record::from_rdata(
                                q.name().clone(),
                                60,
                                RData::A(A(ip)),
                            ));
                        }
                    }
                    if let Ok(wire) = resp.to_vec() {
                        let _ = sock.send_to(&wire, peer).await;
                    }
                }
            }
        });
        Ok((addr, handle))
    }

    let (ns_addr, ns_srv) = spawn_fixed_udp(Ipv4Addr::new(203, 0, 113, 1)).await?;
    let (proxy_addr, proxy_srv) = spawn_fixed_udp(Ipv4Addr::new(203, 0, 113, 2)).await?;
    let (update_addr, update_srv) = spawn_fixed_udp(Ipv4Addr::new(203, 0, 113, 3)).await?;

    let cfg: Config = serde_json::from_value(json!({
        "ipv6": false,
        "ns": [format!("udp://{ns_addr}")],
        "proxy-ns": [format!("udp://{proxy_addr}")],
        "update-ns": [format!("udp://{update_addr}")],
    }))?;
    let resolver = Resolver::new(cfg, "")?;

    assert_eq!(
        resolver.direct_addresses("check.example.test", 443).await?,
        ["203.0.113.1:443".parse::<SocketAddr>()?]
    );
    assert_eq!(
        resolver
            .proxy_server_addresses("check.example.test", 443)
            .await?,
        ["203.0.113.2:443".parse::<SocketAddr>()?]
    );
    assert_eq!(
        resolver.update_addresses("check.example.test", 443).await?,
        ["203.0.113.3:443".parse::<SocketAddr>()?]
    );

    ns_srv.abort();
    proxy_srv.abort();
    update_srv.abort();
    Ok(())
}

/// A UDP server that waits, then answers every query with these records.
async fn answering(delay_ms: u64, records: Vec<RData>) -> Result<(String, Arc<AtomicUsize>)> {
    let socket = Arc::new(UdpSocket::bind("127.0.0.1:0").await?);
    let addr = socket.local_addr()?.to_string();
    let hits = Arc::new(AtomicUsize::new(0));
    let seen = hits.clone();
    tokio::spawn(async move {
        let mut buf = [0; 4096];
        while let Ok((n, peer)) = socket.recv_from(&mut buf).await {
            seen.fetch_add(1, Ordering::SeqCst);
            let req = Message::from_vec(&buf[..n]).unwrap();
            let query = req.queries()[0].clone();
            let mut resp = Message::new();
            resp.set_id(req.id())
                .set_message_type(MessageType::Response);
            for data in &records {
                resp.add_answer(Record::from_rdata(query.name().clone(), 60, data.clone()));
            }
            resp.add_query(query);
            let (socket, wire) = (socket.clone(), resp.to_vec().unwrap());
            tokio::spawn(async move {
                tokio::time::sleep(std::time::Duration::from_millis(delay_ms)).await;
                let _ = socket.send_to(&wire, peer).await;
            });
        }
    });
    Ok((addr, hits))
}

fn a(ip: &str) -> RData {
    RData::A(A(ip.parse().unwrap()))
}

/// A server that answers every query with `REFUSED`.
async fn refusing() -> Result<String> {
    let socket = UdpSocket::bind("127.0.0.1:0").await?;
    let server = format!("udp://{}", socket.local_addr()?);
    tokio::spawn(async move {
        let mut buf = [0; 4096];
        while let Ok((n, peer)) = socket.recv_from(&mut buf).await {
            // The header flags: a response, with code 5.
            buf[2] |= 0x80;
            buf[3] = 5;
            let _ = socket.send_to(&buf[..n], peer).await;
        }
    });
    Ok(server)
}

/// Stands in for the route rules of the engine: `<name>,<start of the address>`.
fn stub_filter(_: calibox_dns::RuleScope, rules: &[String]) -> Result<calibox_dns::RuleMatcher> {
    let rules = rules.to_vec();
    Ok(Arc::new(move |host, ip| {
        rules.iter().position(|rule| {
            rule.split_once(',').is_some_and(|(name, start)| {
                name == host && ip.is_some_and(|ip| ip.to_string().starts_with(start))
            })
        })
    }))
}

async fn lookup(config: serde_json::Value) -> Result<String> {
    let mut config = config;
    config["ipv6"] = json!(false);
    let resolver = Resolver::new_with_perf(
        serde_json::from_value(config)?,
        "",
        None,
        calibox_dns::DnsPerf::default(),
        &stub_filter,
    )?;
    let addrs = resolver.direct_addresses("app.example.test", 443).await?;
    Ok(addrs
        .iter()
        .map(|a| a.ip().to_string())
        .collect::<Vec<_>>()
        .join(","))
}

#[tokio::test]
async fn fallback_asks_in_order_and_race_asks_all() -> Result<()> {
    let count = |hits: &AtomicUsize| hits.swap(0, Ordering::SeqCst);
    let (first, first_hits) = answering(50, vec![a("192.0.2.1")]).await?;
    let (second, second_hits) = answering(0, vec![a("192.0.2.2")]).await?;
    let ns = json!([first, second]);

    assert_eq!(lookup(json!({ "ns": ns })).await?, "192.0.2.2");
    assert_eq!((count(&first_hits), count(&second_hits)), (1, 1));

    let config = json!({ "ns": ns, "ns-concurrency-policy": "fallback" });
    assert_eq!(lookup(config).await?, "192.0.2.1");
    assert_eq!((count(&first_hits), count(&second_hits)), (1, 0));

    // The first server is slower than the timeout.
    let (slow, _) = answering(3000, vec![a("192.0.2.3")]).await?;
    let started = std::time::Instant::now();
    let config = json!({ "ns": [slow, second], "ns-concurrency-policy": "fallback",
        "ns-fallback-timeout": 200 });
    assert_eq!(lookup(config).await?, "192.0.2.2");
    let elapsed = started.elapsed().as_millis();
    assert!((200..1500).contains(&elapsed), "{elapsed}");

    // The timeout does not cut off the only or the last server.
    let (late, _) = answering(400, vec![a("192.0.2.4")]).await?;
    let config = json!({ "ns": [late], "ns-concurrency-policy": "fallback",
        "ns-fallback-timeout": 100 });
    assert_eq!(lookup(config).await?, "192.0.2.4");
    Ok(())
}

#[tokio::test]
async fn fallback_reaches_the_last_server_for_clients() -> Result<()> {
    let (dead, _) = answering(60_000, vec![]).await?;
    let (good, _) = answering(0, vec![a("192.0.2.1")]).await?;
    let resolver = Resolver::new(
        serde_json::from_value(json!({ "enable": false, "ipv6": false,
            "ns": [dead, dead, dead, good], "ns-concurrency-policy": "fallback",
            "ns-fallback-timeout": 4000 }))?,
        "",
    )?;
    let raw = resolver
        .exchange(make_wire_query("app.example.test.", RecordType::A, 7)?)
        .await?;
    assert_eq!(
        Message::from_vec(&raw)?.response_code(),
        ResponseCode::NoError
    );
    Ok(())
}

#[tokio::test]
async fn a_dead_base_server_does_not_use_up_the_fallback_timeout() -> Result<()> {
    let (dead, _) = answering(60_000, vec![]).await?;
    let (base, _) = answering(0, vec![a("127.0.0.1")]).await?;
    let (first, _) = answering(0, vec![a("192.0.2.1")]).await?;
    let (second, _) = answering(0, vec![a("192.0.2.2")]).await?;
    let port = first.rsplit(':').next().unwrap();
    let config = json!({ "ns": [format!("udp://dns.example.test:{port}"), second],
        "base-ns": [dead, base], "ns-concurrency-policy": "fallback", "ns-fallback-timeout": 200 });
    assert_eq!(lookup(config).await?, "192.0.2.1");
    Ok(())
}

#[tokio::test]
async fn dns_filter_rejects_answers() -> Result<()> {
    let filter = "app.example.test.,203.";
    for bad in [
        vec![a("203.0.113.7")],
        vec![a("192.0.2.9"), a("203.0.113.7")],
    ] {
        let (bad, _) = answering(0, bad).await?;
        let (good, _) = answering(100, vec![a("192.0.2.1")]).await?;
        for policy in ["race", "fallback"] {
            let config = json!({ "ns": [bad, good], "ns-concurrency-policy": policy,
                "dns-filter": [filter] });
            assert_eq!(lookup(config).await?, "192.0.2.1", "{policy}");
        }
        assert!(
            lookup(json!({ "ns": [bad], "dns-filter": [filter] }))
                .await
                .is_err()
        );
        let other = "other.example.test.,203.";
        assert!(
            lookup(json!({ "ns": [bad], "dns-filter": [other] }))
                .await
                .is_ok()
        );
    }
    Ok(())
}

#[tokio::test]
async fn dns_filter_covers_the_system_resolver() -> Result<()> {
    for ns in [json!([]), json!(["local"])] {
        let r = Resolver::new_with_perf(
            serde_json::from_value(json!({ "enable": false, "ipv6": false, "ns": ns,
                "dns-filter": ["localhost,127.", "localhost.,127.,refused"] }))?,
            "",
            None,
            calibox_dns::DnsPerf::default(),
            &stub_filter,
        )?;
        assert!(r.direct_addresses("localhost", 80).await.is_err());
        let raw = r
            .exchange(make_wire_query("localhost.", RecordType::A, 7)?)
            .await?;
        let resp = Message::from_vec(&raw)?;
        assert_eq!(resp.response_code(), ResponseCode::Refused);
        assert!(resp.answers().is_empty());
    }
    Ok(())
}

#[tokio::test]
async fn dns_filter_sets_the_response_code_if_no_answer_is_valid() -> Result<()> {
    let (a203, hits) = answering(100, vec![a("203.0.113.7")]).await?;
    let (a198, _) = answering(0, vec![a("198.51.100.7")]).await?;
    let (both, _) = answering(0, vec![a("203.0.113.7"), a("198.51.100.7")]).await?;
    let (good, _) = answering(50, vec![a("192.0.2.1")]).await?;
    let dead = "tcp://127.0.0.1:1".to_owned();
    let refused = refusing().await?;
    let code = async |ns: &[&String], policy: &str, rules: &[&str]| -> Result<ResponseCode> {
        let resolver = Resolver::new_with_perf(
            serde_json::from_value(json!({ "enable": false, "ipv6": false, "ns": ns,
                "ns-concurrency-policy": policy, "dns-filter": rules }))?,
            "",
            None,
            calibox_dns::DnsPerf::default(),
            &stub_filter,
        )?;
        // Two clients share one lookup, and both get the code.
        let ask = async |id| -> Result<ResponseCode> {
            let raw = resolver
                .exchange(make_wire_query("app.example.test.", RecordType::A, id)?)
                .await?;
            let resp = Message::from_vec(&raw)?;
            assert_eq!((resp.id(), resp.queries().len()), (id, 1));
            Ok(resp.response_code())
        };
        let (first, second) = tokio::join!(ask(1), ask(2));
        let first = first?;
        assert_eq!(first, second?);
        Ok(first)
    };
    for (suffix, expected) in [
        ("", ResponseCode::NXDomain),
        (",NXDOMAIN", ResponseCode::NXDomain),
        (",REFUSED", ResponseCode::Refused),
        (",NOTIMP", ResponseCode::NotImp),
        (",SERVFAIL", ResponseCode::ServFail),
        (", formerr", ResponseCode::FormErr),
    ] {
        let rule = format!("app.example.test.,203.{suffix}");
        hits.store(0, Ordering::SeqCst);
        assert_eq!(
            code(&[&a203], "race", &[&rule]).await?,
            expected,
            "{suffix}"
        );
        assert_eq!(hits.load(Ordering::SeqCst), 1);
    }
    let rules = [
        "app.example.test.,198.,REFUSED",
        "app.example.test.,203.,NOTIMP",
    ];
    for policy in ["race", "fallback"] {
        // The first matching rule of the list counts, whichever server answers first.
        assert_eq!(
            code(&[&a203, &a198], policy, &rules).await?,
            ResponseCode::Refused
        );
        assert_eq!(
            code(&[&a198, &a203], policy, &rules).await?,
            ResponseCode::Refused
        );
        assert_eq!(code(&[&both], policy, &rules).await?, ResponseCode::Refused);
        assert_eq!(
            code(&[&a203, &good], policy, &rules).await?,
            ResponseCode::NoError
        );
        // A server that failed might have had a valid answer.
        assert_eq!(
            code(&[&a203, &dead], policy, &rules).await?,
            ResponseCode::ServFail
        );
        assert_eq!(
            code(&[&dead, &a203], policy, &rules).await?,
            ResponseCode::ServFail
        );
        assert_eq!(
            code(&[&a203, &refused], policy, &rules).await?,
            ResponseCode::ServFail
        );
        assert_eq!(
            code(&[&refused, &a203], policy, &rules).await?,
            ResponseCode::ServFail
        );
        assert_eq!(
            code(&[&refused], policy, &rules).await?,
            ResponseCode::Refused
        );
    }
    Ok(())
}

#[test]
fn policy_is_validated() {
    for bad in [
        json!({ "ns-concurrency-policy": "parallel" }),
        json!({ "ns-fallback-timeout": 0 }),
        json!({ "ns-fallback-timeout": 5001 }),
    ] {
        let built = serde_json::from_value(bad.clone())
            .map_err(anyhow::Error::from)
            .and_then(|config| Resolver::new(config, "").map(|_| ()));
        assert!(built.is_err(), "{bad}");
    }
}

#[derive(Clone, Copy)]
enum MockMode {
    Dead,
    Answer(Ipv4Addr, std::time::Duration),
    Code(ResponseCode),
}

async fn controllable_udp_server(
    tag: &'static str,
    initial: MockMode,
    seen: Arc<std::sync::Mutex<Vec<&'static str>>>,
) -> Result<(String, Arc<std::sync::Mutex<MockMode>>)> {
    let socket = Arc::new(UdpSocket::bind("127.0.0.1:0").await?);
    let addr = format!("udp://{}", socket.local_addr()?);
    let mode = Arc::new(std::sync::Mutex::new(initial));
    let mode_bg = mode.clone();
    tokio::spawn(async move {
        let mut buf = [0u8; 4096];
        while let Ok((n, peer)) = socket.recv_from(&mut buf).await {
            seen.lock().unwrap().push(tag);
            let Ok(req) = Message::from_vec(&buf[..n]) else {
                continue;
            };
            let current = *mode_bg.lock().unwrap();
            match current {
                MockMode::Dead => continue,
                MockMode::Code(code) => {
                    let mut resp = Message::new();
                    resp.set_id(req.id())
                        .set_message_type(MessageType::Response)
                        .set_response_code(code);
                    if let Some(q) = req.queries().first() {
                        resp.add_query(q.clone());
                    }
                    if let Ok(wire) = resp.to_vec() {
                        let _ = socket.send_to(&wire, peer).await;
                    }
                }
                MockMode::Answer(ip, delay) => {
                    let mut resp = Message::new();
                    resp.set_id(req.id())
                        .set_message_type(MessageType::Response);
                    if let Some(q) = req.queries().first() {
                        resp.add_query(q.clone());
                        if q.query_type() == RecordType::A {
                            resp.add_answer(Record::from_rdata(
                                q.name().clone(),
                                60,
                                RData::A(A(ip)),
                            ));
                        }
                    }
                    let Ok(wire) = resp.to_vec() else {
                        continue;
                    };
                    if delay.is_zero() {
                        let _ = socket.send_to(&wire, peer).await;
                    } else {
                        let sock = socket.clone();
                        tokio::spawn(async move {
                            tokio::time::sleep(delay).await;
                            let _ = sock.send_to(&wire, peer).await;
                        });
                    }
                }
            }
        }
    });
    Ok((addr, mode))
}

#[tokio::test(start_paused = true)]
async fn fallback_demotes_unresponsive_server_and_recovers_after_staggered_probe() -> Result<()> {
    use std::time::Duration;

    let seen = Arc::new(std::sync::Mutex::new(Vec::<&'static str>::new()));
    let take_seen = || std::mem::take(&mut *seen.lock().unwrap());

    let ip1 = Ipv4Addr::new(192, 0, 2, 1);
    let ip2 = Ipv4Addr::new(192, 0, 2, 2);
    let filtered_ip = Ipv4Addr::new(203, 0, 113, 9);
    let (s1, m1) =
        controllable_udp_server("s1", MockMode::Answer(ip1, Duration::ZERO), seen.clone()).await?;
    let (s2, m2) =
        controllable_udp_server("s2", MockMode::Answer(ip2, Duration::ZERO), seen.clone()).await?;

    let filter: calibox_dns::CompileRules<'_> = &|_, rules| {
        let rules = rules.to_vec();
        Ok(Arc::new(move |_, ip| {
            rules
                .iter()
                .position(|r| ip.is_some_and(|addr| addr.to_string().starts_with(r)))
        }))
    };
    let resolver = Resolver::new_with_perf(
        serde_json::from_value(json!({
            "mode": "redir-host",
            "ipv6": false,
            "ns": [s1, s2],
            "ns-concurrency-policy": "fallback",
            "ns-fallback-timeout": 2000,
            "dns-filter": ["203.0.113."]
        }))?,
        "",
        None,
        calibox_dns::DnsPerf::default(),
        filter,
    )?;

    let mut seq = 0u32;
    let mut ask = async || -> Result<(ResponseCode, Option<String>, Duration)> {
        seq += 1;
        let name = format!("q{seq}.example.test.");
        let wire = make_wire_query(&name, RecordType::A, seq as u16)?;
        let started = tokio::time::Instant::now();
        let raw = resolver.exchange_udp(wire).await?;
        let elapsed = started.elapsed();
        let msg = Message::from_vec(&raw)?;
        let ans = msg
            .answers()
            .first()
            .and_then(|r| r.data())
            .map(ToString::to_string);
        Ok((msg.response_code(), ans, elapsed))
    };

    // Normal path: s1 answers, s2 never receives the query even if s1 takes 500 ms (< 2000 ms).
    let (code, ans, elapsed) = ask().await?;
    assert_eq!(
        (code, ans.as_deref()),
        (ResponseCode::NoError, Some("192.0.2.1"))
    );
    assert!(elapsed < Duration::from_millis(50), "{elapsed:?}");
    assert_eq!(take_seen(), ["s1"]);

    *m1.lock().unwrap() = MockMode::Answer(ip1, Duration::from_millis(500));
    let (code, ans, elapsed) = ask().await?;
    assert_eq!(
        (code, ans.as_deref()),
        (ResponseCode::NoError, Some("192.0.2.1"))
    );
    assert!(
        (Duration::from_millis(500)..Duration::from_millis(600)).contains(&elapsed),
        "{elapsed:?}"
    );
    assert_eq!(take_seen(), ["s1"]);

    // Single occasional packet loss (1 timeout) must not change server order.
    *m1.lock().unwrap() = MockMode::Dead;
    let (code, ans, elapsed) = ask().await?;
    assert_eq!(
        (code, ans.as_deref()),
        (ResponseCode::NoError, Some("192.0.2.2"))
    );
    assert!(elapsed >= Duration::from_millis(2000), "{elapsed:?}");
    assert_eq!(take_seen(), ["s1", "s2"]);

    *m1.lock().unwrap() = MockMode::Answer(ip1, Duration::ZERO);
    let (code, ans, elapsed) = ask().await?;
    assert_eq!(
        (code, ans.as_deref()),
        (ResponseCode::NoError, Some("192.0.2.1"))
    );
    assert!(elapsed < Duration::from_millis(50), "{elapsed:?}");
    assert_eq!(take_seen(), ["s1"]);

    // SERVFAIL, REFUSED, and dns-filter rejections mean s1 is alive and must not change order.
    for mode in [
        MockMode::Code(ResponseCode::ServFail),
        MockMode::Code(ResponseCode::Refused),
        MockMode::Answer(filtered_ip, Duration::ZERO),
    ] {
        *m1.lock().unwrap() = mode;
        for _ in 0..4 {
            let (code, ans, elapsed) = ask().await?;
            assert_eq!(
                (code, ans.as_deref()),
                (ResponseCode::NoError, Some("192.0.2.2"))
            );
            assert!(elapsed < Duration::from_millis(50), "{elapsed:?}");
            assert_eq!(take_seen(), ["s1", "s2"]);
        }
    }
    *m1.lock().unwrap() = MockMode::Answer(ip1, Duration::ZERO);
    let (_, ans, _) = ask().await?;
    assert_eq!(ans.as_deref(), Some("192.0.2.1"));
    assert_eq!(take_seen(), ["s1"]);

    // Consecutive timeouts demote s1 behind s2 so subsequent queries no longer wait.
    *m1.lock().unwrap() = MockMode::Dead;
    for _ in 0..2 {
        let (code, ans, elapsed) = ask().await?;
        assert_eq!(
            (code, ans.as_deref()),
            (ResponseCode::NoError, Some("192.0.2.2"))
        );
        assert!(elapsed >= Duration::from_millis(2000), "{elapsed:?}");
        assert_eq!(take_seen(), ["s1", "s2"]);
    }
    for _ in 0..4 {
        let (code, ans, elapsed) = ask().await?;
        assert_eq!(
            (code, ans.as_deref()),
            (ResponseCode::NoError, Some("192.0.2.2"))
        );
        assert!(elapsed < Duration::from_millis(50), "{elapsed:?}");
        assert_eq!(take_seen(), ["s2"]);
    }

    // After cooldown, s1 is probed once with a real query staggered with s2 (without waiting 2s).
    tokio::time::advance(Duration::from_secs(30)).await;
    let (code, ans, elapsed) = ask().await?;
    assert_eq!(
        (code, ans.as_deref()),
        (ResponseCode::NoError, Some("192.0.2.2"))
    );
    assert!(
        elapsed < Duration::from_millis(250),
        "staggered probe waited too long: {elapsed:?}"
    );
    let probed_seen = take_seen();
    assert!(
        probed_seen.contains(&"s1") && probed_seen.contains(&"s2"),
        "{probed_seen:?}"
    );

    // Immediately after a failed probe, s1 is cooling down again.
    let (_, ans, elapsed) = ask().await?;
    assert_eq!(ans.as_deref(), Some("192.0.2.2"));
    assert!(elapsed < Duration::from_millis(50), "{elapsed:?}");
    assert_eq!(take_seen(), ["s2"]);

    // After another cooldown, s1 recovers and original order is immediately restored.
    tokio::time::advance(Duration::from_secs(30)).await;
    *m1.lock().unwrap() = MockMode::Answer(ip1, Duration::ZERO);
    let (code, ans, elapsed) = ask().await?;
    assert_eq!(
        (code, ans.as_deref()),
        (ResponseCode::NoError, Some("192.0.2.1"))
    );
    assert!(elapsed < Duration::from_millis(50), "{elapsed:?}");
    assert_eq!(take_seen(), ["s1"]);

    let (code, ans, elapsed) = ask().await?;
    assert_eq!(
        (code, ans.as_deref()),
        (ResponseCode::NoError, Some("192.0.2.1"))
    );
    assert!(elapsed < Duration::from_millis(50), "{elapsed:?}");
    assert_eq!(take_seen(), ["s1"]);

    // When all servers are unavailable, queries still try all servers in original order.
    *m1.lock().unwrap() = MockMode::Dead;
    *m2.lock().unwrap() = MockMode::Dead;
    for _ in 0..2 {
        let (code, _, _) = ask().await?;
        assert_eq!(code, ResponseCode::ServFail);
        assert_eq!(take_seen(), ["s1", "s2"]);
    }
    let (code, _, elapsed) = ask().await?;
    assert_eq!(code, ResponseCode::ServFail);
    assert!(elapsed >= Duration::from_secs(7), "{elapsed:?}");
    assert_eq!(take_seen(), ["s1", "s2"]);

    // Even while both are demoted, s1 coming back immediately succeeds in original order.
    *m1.lock().unwrap() = MockMode::Answer(ip1, Duration::ZERO);
    *m2.lock().unwrap() = MockMode::Answer(ip2, Duration::ZERO);
    let (code, ans, elapsed) = ask().await?;
    assert_eq!(
        (code, ans.as_deref()),
        (ResponseCode::NoError, Some("192.0.2.1"))
    );
    assert!(elapsed < Duration::from_millis(50), "{elapsed:?}");
    assert_eq!(take_seen(), ["s1"]);

    // Background staggered probe recovery: s1 recovers with 120 ms RTT (> 50 ms head start).
    *m1.lock().unwrap() = MockMode::Dead;
    for _ in 0..2 {
        let _ = ask().await?;
        let _ = take_seen();
    }
    tokio::time::advance(Duration::from_secs(30)).await;
    *m1.lock().unwrap() = MockMode::Answer(ip1, Duration::from_millis(120));
    let (code, ans, elapsed) = ask().await?;
    assert_eq!(
        (code, ans.as_deref()),
        (ResponseCode::NoError, Some("192.0.2.2"))
    );
    assert!(elapsed < Duration::from_millis(100), "{elapsed:?}");
    let _ = take_seen();
    tokio::time::sleep(Duration::from_millis(100)).await;
    *m1.lock().unwrap() = MockMode::Answer(ip1, Duration::ZERO);
    let (code, ans, _) = ask().await?;
    assert_eq!(
        (code, ans.as_deref()),
        (ResponseCode::NoError, Some("192.0.2.1"))
    );
    assert_eq!(take_seen(), ["s1"]);

    Ok(())
}

#[tokio::test(start_paused = true)]
async fn fallback_tracks_health_across_lists_routes_and_connection_failures() -> Result<()> {
    use std::time::Duration;

    // 1. TCP connection/EOF failure demotes the broken server behind the healthy one.
    let drop_tcp = TcpListener::bind("127.0.0.1:0").await?;
    let drop_addr = drop_tcp.local_addr()?;
    let tcp_accepts = Arc::new(AtomicUsize::new(0));
    let tcp_accepts_bg = tcp_accepts.clone();
    let drop_srv = tokio::spawn(async move {
        while let Ok((stream, _)) = drop_tcp.accept().await {
            tcp_accepts_bg.fetch_add(1, Ordering::SeqCst);
            drop(stream);
        }
    });

    let seen = Arc::new(std::sync::Mutex::new(Vec::<&'static str>::new()));
    let (good_udp, _) = controllable_udp_server(
        "good",
        MockMode::Answer(Ipv4Addr::new(192, 0, 2, 10), Duration::ZERO),
        seen.clone(),
    )
    .await?;
    let (dead_base, _) = controllable_udp_server("dead_base", MockMode::Dead, seen.clone()).await?;
    let (good_base, _) = controllable_udp_server(
        "good_base",
        MockMode::Answer(Ipv4Addr::new(127, 0, 0, 1), Duration::ZERO),
        seen.clone(),
    )
    .await?;
    let (dead_proxy, _) =
        controllable_udp_server("dead_proxy", MockMode::Dead, seen.clone()).await?;
    let (dead_update, _) =
        controllable_udp_server("dead_update", MockMode::Dead, seen.clone()).await?;

    let good_port = good_udp.rsplit(':').next().unwrap();
    let make_resolver = || -> Result<Resolver> {
        Resolver::new(
            serde_json::from_value(json!({
                "mode": "redir-host",
                "ipv6": false,
                "ns": [
                    format!("tcp://{drop_addr}"),
                    "ts://tailnet",
                    format!("udp://dns.example.test:{good_port}")
                ],
                "base-ns": [dead_base, good_base],
                "proxy-ns": [dead_proxy, good_udp],
                "update-ns": [dead_update, good_udp],
                "ns-concurrency-policy": "fallback",
                "ns-fallback-timeout": 2000
            }))?,
            "",
        )
    };

    struct TailnetDns;
    #[async_trait::async_trait]
    impl Handler for TailnetDns {
        async fn connect(&self, _: Flow) -> Result<Stream> {
            anyhow::bail!("unused")
        }
        async fn query_dns(&self, query: Vec<u8>, _: bool, _: bool) -> Result<Option<Vec<u8>>> {
            let req = Message::from_vec(&query)?;
            let name = req.queries()[0].name().to_ascii();
            if !name.ends_with("ts.net.") {
                return Ok(None);
            }
            let mut resp = Message::new();
            resp.set_id(req.id())
                .set_message_type(MessageType::Response)
                .add_query(req.queries()[0].clone())
                .add_answer(Record::from_rdata(
                    req.queries()[0].name().clone(),
                    60,
                    RData::A(A(Ipv4Addr::new(100, 64, 0, 1))),
                ));
            Ok(Some(resp.to_vec()?))
        }
    }

    let resolver = make_resolver()?;
    resolver.set_outbounds(Box::new(|_| Ok(Arc::new(TailnetDns))));

    // First two ns lookups hit drop_tcp (2 connection failures) and bootstrap through base-ns.
    for i in 1..=2u16 {
        resolver.flush_dns();
        let started = tokio::time::Instant::now();
        let raw = resolver
            .exchange_udp(make_wire_query(
                &format!("h{i}.example.test."),
                RecordType::A,
                i,
            )?)
            .await?;
        let msg = Message::from_vec(&raw)?;
        assert_eq!(msg.response_code(), ResponseCode::NoError);
        assert!(started.elapsed() >= Duration::from_millis(2000));
    }
    assert_eq!(tcp_accepts.load(Ordering::SeqCst), 2);

    // 3rd lookup: both drop_tcp (in ns) and dead_base (in base-ns) are demoted -> zero wait!
    resolver.flush_dns();
    let started = tokio::time::Instant::now();
    let raw = resolver
        .exchange_udp(make_wire_query("h3.example.test.", RecordType::A, 3)?)
        .await?;
    assert_eq!(
        Message::from_vec(&raw)?.response_code(),
        ResponseCode::NoError
    );
    assert!(started.elapsed() < Duration::from_millis(50));
    assert_eq!(tcp_accepts.load(Ordering::SeqCst), 2);

    // ts:// fixed priority is preserved regardless of ns demotion state.
    let raw = resolver
        .exchange_udp(make_wire_query("box.ts.net.", RecordType::A, 99)?)
        .await?;
    let msg = Message::from_vec(&raw)?;
    assert_eq!(msg.answers()[0].data().unwrap().to_string(), "100.64.0.1");

    // proxy-ns and update-ns also demote unresponsive primaries independently.
    for i in 1..=2 {
        let _ = resolver
            .proxy_server_addresses(&format!("p{i}.example.test"), 443)
            .await?;
        let _ = resolver
            .update_addresses(&format!("u{i}.example.test"), 443)
            .await?;
    }
    let started = tokio::time::Instant::now();
    let _ = resolver
        .proxy_server_addresses("p3.example.test", 443)
        .await?;
    let _ = resolver.update_addresses("u3.example.test", 443).await?;
    assert!(started.elapsed() < Duration::from_millis(50));

    // dns-route outbound isolation: s_route_1 works directly, but fails through `broken-proxy`.
    let route_seen = Arc::new(std::sync::Mutex::new(Vec::<&'static str>::new()));
    let (r1, _) = controllable_udp_server(
        "r1",
        MockMode::Answer(Ipv4Addr::new(198, 51, 100, 1), Duration::ZERO),
        route_seen.clone(),
    )
    .await?;
    let (r2, _) = controllable_udp_server(
        "r2",
        MockMode::Answer(Ipv4Addr::new(198, 51, 100, 2), Duration::ZERO),
        route_seen.clone(),
    )
    .await?;
    let r1_port: u16 = r1.rsplit(':').next().unwrap().parse()?;

    struct SelectiveOutbound {
        blocked_port: u16,
    }
    #[async_trait::async_trait]
    impl Handler for SelectiveOutbound {
        async fn connect(&self, flow: Flow) -> Result<Stream> {
            if flow.target.port == self.blocked_port {
                anyhow::bail!("proxy cannot reach r1");
            }
            let s = tokio::net::TcpStream::connect(("127.0.0.1", flow.target.port)).await?;
            Ok(Box::new(s))
        }
        async fn associate(&self, flow: Flow) -> Result<Option<Association>> {
            if flow.target.port == self.blocked_port {
                anyhow::bail!("proxy cannot reach r1 over udp");
            }
            let sock = UdpSocket::bind("127.0.0.1:0").await?;
            sock.connect(("127.0.0.1", flow.target.port)).await?;
            Ok(Some(Box::new(calibox_transport::udp::Connected(sock))))
        }
    }

    let routed = Resolver::new(
        serde_json::from_value(json!({
            "mode": "redir-host",
            "ipv6": false,
            "ns": [r1, r2],
            "ns-concurrency-policy": "fallback",
            "ns-fallback-timeout": 2000
        }))?,
        "",
    )?;
    let proxy_handler: Arc<dyn Handler> = Arc::new(SelectiveOutbound {
        blocked_port: r1_port,
    });
    routed.set_route(Box::new(move |domain, _| {
        if domain.ends_with("proxied.test.") || domain.ends_with("proxied.test") {
            Ok(QueryRoute::Node(QueryNode {
                name: "selective".into(),
                handler: proxy_handler.clone(),
                remote_dns: false,
            }))
        } else {
            Ok(QueryRoute::Direct)
        }
    }));

    for i in 1..=2u16 {
        let raw = routed
            .exchange_udp(make_wire_query(
                &format!("x{i}.proxied.test."),
                RecordType::A,
                i,
            )?)
            .await?;
        let msg = Message::from_vec(&raw)?;
        assert_eq!(msg.answers()[0].data().unwrap().to_string(), "198.51.100.2");
    }
    route_seen.lock().unwrap().clear();

    // Subsequent proxied query skips r1 directly to r2, while direct query still uses r1 first!
    let raw = routed
        .exchange_udp(make_wire_query("x3.proxied.test.", RecordType::A, 3)?)
        .await?;
    assert_eq!(
        Message::from_vec(&raw)?.answers()[0]
            .data()
            .unwrap()
            .to_string(),
        "198.51.100.2"
    );
    assert_eq!(std::mem::take(&mut *route_seen.lock().unwrap()), ["r2"]);

    let raw = routed
        .exchange_udp(make_wire_query("d1.direct.test.", RecordType::A, 4)?)
        .await?;
    assert_eq!(
        Message::from_vec(&raw)?.answers()[0]
            .data()
            .unwrap()
            .to_string(),
        "198.51.100.1"
    );
    assert_eq!(std::mem::take(&mut *route_seen.lock().unwrap()), ["r1"]);

    // Reload (creating a new Resolver) starts with clean server health state.
    let reloaded = make_resolver()?;
    reloaded.set_outbounds(Box::new(|_| Ok(Arc::new(TailnetDns))));
    reloaded.flush_dns();
    let _ = reloaded
        .exchange_udp(make_wire_query(
            "after-reload.example.test.",
            RecordType::A,
            10,
        )?)
        .await?;
    assert_eq!(tcp_accepts.load(Ordering::SeqCst), 3);

    drop_srv.abort();
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn a_network_change_restores_the_server_order() -> Result<()> {
    let seen = Arc::new(std::sync::Mutex::new(Vec::<&'static str>::new()));
    let answer = |last| MockMode::Answer(Ipv4Addr::new(192, 0, 2, last), Default::default());
    let (first, mode) = controllable_udp_server("first", MockMode::Dead, seen.clone()).await?;
    let (second, _) = controllable_udp_server("second", answer(2), seen.clone()).await?;
    let resolver = Resolver::new(
        serde_json::from_value(json!({
            "mode": "redir-host",
            "ipv6": false,
            "ns": [first, second],
            "ns-concurrency-policy": "fallback",
        }))?,
        "",
    )?;
    let ask = async |id: u16| -> Result<Vec<&'static str>> {
        let wire = make_wire_query(&format!("q{id}.example.test."), RecordType::A, id)?;
        resolver.exchange_udp(wire).await?;
        Ok(std::mem::take(&mut *seen.lock().unwrap()))
    };
    for id in 0..2 {
        assert_eq!(ask(id).await?, ["first", "second"]);
    }
    *mode.lock().unwrap() = answer(1);
    assert_eq!(ask(2).await?, ["second"]);
    resolver.on_network_changed();
    assert_eq!(ask(3).await?, ["first"]);
    Ok(())
}
