use crate::{
    config::{SampleOptions, sample_with},
    http_target::HttpTargetConfig,
};
use anyhow::Result;
use bytes::Bytes;
use calibox_transport::{Flow, Handler, Origin, Stream, Target};
use http_body_util::{BodyExt, Empty};
use hyper_util::rt::{TokioExecutor, TokioIo};
use rustls::{ClientConfig, RootCertStore, pki_types::ServerName};
use std::{
    net::SocketAddr,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    time::timeout,
};
use tokio_rustls::TlsConnector;

struct EchoHandler;

#[async_trait::async_trait]
impl Handler for EchoHandler {
    async fn connect(&self, _flow: Flow) -> Result<Stream> {
        let (a, mut b) = tokio::io::duplex(16384);
        tokio::spawn(async move {
            let mut buf = [0u8; 4096];
            while let Ok(n) = b.read(&mut buf).await {
                if n == 0 || b.write_all(&buf[..n]).await.is_err() {
                    break;
                }
            }
        });
        Ok(Box::new(a))
    }
}

/// An HTTP/1.1 site that answers with the request line and `Host` it got.
async fn site() -> Result<(SocketAddr, Arc<AtomicUsize>)> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let hits = Arc::new(AtomicUsize::new(0));
    let counter = hits.clone();
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            counter.fetch_add(1, Ordering::SeqCst);
            tokio::spawn(async move {
                let mut head = Vec::new();
                let mut byte = [0u8; 1];
                while !head.ends_with(b"\r\n\r\n") && head.len() < 8192 {
                    if sock.read_exact(&mut byte).await.is_err() {
                        return;
                    }
                    head.push(byte[0]);
                }
                let head = String::from_utf8_lossy(&head).into_owned();
                let line = head.lines().next().unwrap_or_default().to_owned();
                let host = head
                    .lines()
                    .find_map(|l| l.strip_prefix("host: ").or(l.strip_prefix("Host: ")))
                    .unwrap_or_default()
                    .to_owned();
                let body = format!("{line}|{host}");
                let response = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = sock.write_all(response.as_bytes()).await;
            });
        }
    });
    Ok((addr, hits))
}

struct Cert {
    pem: String,
    der: rustls::pki_types::CertificateDer<'static>,
    _dir: tempfile::TempDir,
    cert_file: std::path::PathBuf,
    key_file: std::path::PathBuf,
}

fn cert() -> Result<Cert> {
    let rcgen::CertifiedKey { cert, key_pair } =
        rcgen::generate_simple_self_signed(vec!["cover.example".to_owned()])?;
    let dir = tempfile::tempdir()?;
    let cert_file = dir.path().join("cover.crt");
    let key_file = dir.path().join("cover.key");
    std::fs::write(&cert_file, cert.pem())?;
    std::fs::write(&key_file, key_pair.serialize_pem())?;
    Ok(Cert {
        pem: cert.pem(),
        der: cert.der().clone(),
        _dir: dir,
        cert_file,
        key_file,
    })
}

fn http_target(dest: SocketAddr, cert: &Cert, host: Option<&str>) -> HttpTargetConfig {
    HttpTargetConfig {
        dest: Some(dest.to_string()),
        host: host.map(Into::into),
        cert_file: Some(cert.cert_file.clone()),
        key_file: Some(cert.key_file.clone()),
        ..Default::default()
    }
}

async fn start(http: HttpTargetConfig) -> Result<(crate::Outbound, SocketAddr)> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let (outbound, server) = sample_with(
        addr.port(),
        "",
        SampleOptions {
            http_target: Some(http),
            ..Default::default()
        },
    )?;
    tokio::spawn(server.serve(listener, "vless-in".into(), Arc::new(EchoHandler)));
    Ok((outbound, addr))
}

async fn tls_connect(
    addr: SocketAddr,
    cert: &Cert,
    alpn: &[&[u8]],
) -> Result<tokio_rustls::client::TlsStream<TcpStream>> {
    let mut roots = RootCertStore::empty();
    roots.add(cert.der.clone())?;
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut config = ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()?
        .with_root_certificates(roots)
        .with_no_client_auth();
    config.alpn_protocols = alpn.iter().map(|p| p.to_vec()).collect();
    let tcp = TcpStream::connect(addr).await?;
    let name = ServerName::try_from("cover.example")?;
    Ok(TlsConnector::from(Arc::new(config))
        .connect(name, tcp)
        .await?)
}

async fn read_to_end(mut io: impl AsyncRead + Unpin) -> Result<String> {
    let mut out = Vec::new();
    timeout(Duration::from_secs(5), io.read_to_end(&mut out)).await??;
    Ok(String::from_utf8(out)?)
}

async fn http1_get(mut io: impl AsyncRead + AsyncWrite + Unpin, host: &str) -> Result<String> {
    let request = format!("GET /probe?x=1 HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n");
    io.write_all(request.as_bytes()).await?;
    read_to_end(io).await
}

#[tokio::test]
async fn strangers_get_own_certificate_and_http_site_over_http1() -> Result<()> {
    let (site, hits) = site().await?;
    let cert = cert()?;
    let (_outbound, addr) = start(http_target(site, &cert, Some("site.example"))).await?;

    let tls = tls_connect(addr, &cert, &[b"http/1.1"]).await?;
    assert_eq!(tls.get_ref().1.alpn_protocol(), Some(&b"http/1.1"[..]));
    let response = http1_get(tls, "cover.example").await?;
    assert!(response.starts_with("HTTP/1.1 200"), "{response}");
    assert!(
        response.ends_with("GET /probe?x=1 HTTP/1.1|site.example"),
        "{response}"
    );
    assert_eq!(hits.load(Ordering::SeqCst), 1);
    Ok(())
}

#[tokio::test]
async fn strangers_over_h2_reach_an_http1_site_with_their_host() -> Result<()> {
    let (site, _) = site().await?;
    let cert = cert()?;
    let (_outbound, addr) = start(http_target(site, &cert, None)).await?;

    let tls = tls_connect(addr, &cert, &[b"h2", b"http/1.1"]).await?;
    assert_eq!(tls.get_ref().1.alpn_protocol(), Some(&b"h2"[..]));
    let (mut sender, connection) =
        hyper::client::conn::http2::handshake(TokioExecutor::new(), TokioIo::new(tls)).await?;
    tokio::spawn(connection);
    let request = http::Request::get("https://cover.example/h2?y=2").body(Empty::<Bytes>::new())?;
    let response = timeout(Duration::from_secs(5), sender.send_request(request)).await??;
    assert_eq!(response.status(), 200);
    let body = response.into_body().collect().await?.to_bytes();
    assert_eq!(&body[..], b"GET /h2?y=2 HTTP/1.1|cover.example");
    Ok(())
}

#[tokio::test]
async fn plaintext_http_goes_to_the_site_and_dead_site_is_bad_gateway() -> Result<()> {
    let (site, _) = site().await?;
    let cert = cert()?;
    let (_outbound, addr) = start(http_target(site, &cert, Some("site.example"))).await?;
    let response = http1_get(TcpStream::connect(addr).await?, "cover.example").await?;
    assert!(response.ends_with("|site.example"), "{response}");

    // A port that nothing listens on.
    let dead = TcpListener::bind("127.0.0.1:0").await?.local_addr()?;
    let (_outbound, addr) = start(http_target(dead, &cert, None)).await?;
    let tls = tls_connect(addr, &cert, &[b"http/1.1"]).await?;
    let response = http1_get(tls, "cover.example").await?;
    assert!(response.starts_with("HTTP/1.1 502"), "{response}");
    Ok(())
}

#[tokio::test]
async fn reality_clients_still_authenticate_with_http_target() -> Result<()> {
    let (site, hits) = site().await?;
    let cert = cert()?;
    let mut http = http_target(site, &cert, None);
    // Inline PEM works as well as files.
    http.cert_file = None;
    http.cert = Some(cert.pem.lines().map(str::to_owned).collect());
    let (outbound, _addr) = start(http).await?;

    for i in 0..2 {
        let mut stream = outbound
            .connect(Flow::new(
                Target::new("example.com", 80),
                Origin::new("test", "127.0.0.1:12345".parse()?),
            ))
            .await?;
        let msg = format!("through reality {i}");
        stream.write_all(msg.as_bytes()).await?;
        let mut got = vec![0u8; msg.len()];
        timeout(Duration::from_secs(5), stream.read_exact(&mut got)).await??;
        assert_eq!(got, msg.as_bytes());
    }
    assert_eq!(hits.load(Ordering::SeqCst), 0, "ours never reach the site");
    Ok(())
}

#[tokio::test]
async fn template_comes_from_own_certificate() -> Result<()> {
    let cert = cert()?;
    let site: SocketAddr = "127.0.0.1:9".parse()?;
    let (_, server) = sample_with(
        443,
        "",
        SampleOptions {
            http_target: Some(http_target(site, &cert, None)),
            ..Default::default()
        },
    )?;
    let local: SocketAddr = "127.0.0.1:443".parse()?;
    let records = server
        .probe_target_template_for_test("cover.example", local, local)
        .await?;
    assert_eq!(records[0][0], 22, "ServerHello first");
    assert_eq!(
        &records[1][..],
        &[20, 3, 3, 0, 1, 1],
        "then ChangeCipherSpec"
    );
    let encrypted: usize = records[2..].iter().map(|r| r.len()).sum();
    assert!(records[2..].iter().all(|r| r[0] == 23));
    // The certificate alone is several hundred bytes.
    assert!(encrypted > cert.der.len(), "{encrypted}");
    Ok(())
}

#[test]
fn target_and_http_target_are_exclusive() -> Result<()> {
    let cert = cert()?;
    let site: SocketAddr = "127.0.0.1:8080".parse()?;
    let both = sample_with(
        443,
        "127.0.0.1:443",
        SampleOptions {
            http_target: Some(http_target(site, &cert, None)),
            ..Default::default()
        },
    );
    let error = both.err().expect("both must fail").to_string();
    assert!(error.contains("mutually exclusive"), "{error}");

    let neither = sample_with(443, "", SampleOptions::default());
    let error = neither.err().expect("neither must fail").to_string();
    assert!(error.contains("ext.http-target"), "{error}");

    let mut no_dest = http_target(site, &cert, None);
    no_dest.dest = None;
    let opts = SampleOptions {
        http_target: Some(no_dest),
        ..Default::default()
    };
    assert!(sample_with(443, "", opts).is_err());

    let mut bad_alpn = http_target(site, &cert, None);
    bad_alpn.alpn = Some(vec!["h3".into()]);
    let opts = SampleOptions {
        http_target: Some(bad_alpn),
        ..Default::default()
    };
    assert!(sample_with(443, "", opts).is_err());
    Ok(())
}
