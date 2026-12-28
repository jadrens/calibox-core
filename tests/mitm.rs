//! End-to-end loopback integration tests for local HTTPS MITM decryption,
//! HTTP/HTTPS packet capture, URL/Header/Body rewrites, and WebAPI endpoints.
#![cfg(target_os = "linux")]

mod common;

use anyhow::{Context, Result, ensure};
use flate2::{Compression, write::GzEncoder};
use rustls::{
    ClientConfig, RootCertStore, ServerConfig,
    pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName, pem::PemObject},
};
use serde_json::Value;
use std::{
    io::Write as _,
    net::SocketAddr,
    process::Stdio,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
    process::Command,
    time::timeout,
};
use tokio_rustls::{TlsAcceptor, TlsConnector};

const WAIT: Duration = Duration::from_secs(10);

struct HttpRawResponse {
    status: u16,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

impl HttpRawResponse {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }
}

fn parse_http_response(raw: &[u8]) -> Result<HttpRawResponse> {
    let sep = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .context("missing HTTP header terminator")?;
    let head = std::str::from_utf8(&raw[..sep])?;
    let mut lines = head.split("\r\n");
    let status_line = lines.next().context("empty HTTP response")?;
    let status: u16 = status_line
        .split_whitespace()
        .nth(1)
        .context("missing status code")?
        .parse()?;
    let mut headers = Vec::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            headers.push((k.trim().to_string(), v.trim().to_string()));
        }
    }
    Ok(HttpRawResponse {
        status,
        headers,
        body: raw[sep + 4..].to_vec(),
    })
}

async fn api_request(
    address: SocketAddr,
    method: &str,
    path: &str,
    body: Option<&str>,
) -> Result<HttpRawResponse> {
    let mut conn = TcpStream::connect(address).await?;
    let req = if let Some(b) = body {
        format!(
            "{method} {path} HTTP/1.1\r\nHost: {address}\r\nAuthorization: Bearer test-secret\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{b}",
            b.len()
        )
    } else {
        format!(
            "{method} {path} HTTP/1.1\r\nHost: {address}\r\nAuthorization: Bearer test-secret\r\nConnection: close\r\n\r\n"
        )
    };
    conn.write_all(req.as_bytes()).await?;
    let mut raw = Vec::new();
    timeout(WAIT, conn.read_to_end(&mut raw)).await??;
    parse_http_response(&raw)
}

async fn socks5_https_get(
    socks_addr: SocketAddr,
    host: &str,
    port: u16,
    path: &str,
    trusted_ca_der: &[u8],
) -> Result<(HttpRawResponse, Vec<u8>)> {
    let mut stream = TcpStream::connect(socks_addr).await?;
    // SOCKS5 greeting: version 5, 1 auth method (no auth)
    stream.write_all(&[0x05, 0x01, 0x00]).await?;
    let mut resp = [0u8; 2];
    stream.read_exact(&mut resp).await?;
    ensure!(resp == [0x05, 0x00], "unexpected socks5 greeting {resp:?}");

    // SOCKS5 CONNECT with domain name
    let host_bytes = host.as_bytes();
    let mut req = Vec::with_capacity(7 + host_bytes.len());
    req.extend_from_slice(&[0x05, 0x01, 0x00, 0x03, host_bytes.len() as u8]);
    req.extend_from_slice(host_bytes);
    req.extend_from_slice(&port.to_be_bytes());
    stream.write_all(&req).await?;

    let mut hdr = [0u8; 4];
    stream.read_exact(&mut hdr).await?;
    ensure!(hdr[1] == 0x00, "socks5 connect failed: {hdr:?}");
    match hdr[3] {
        0x01 => {
            let mut skip = [0u8; 6];
            stream.read_exact(&mut skip).await?;
        }
        0x03 => {
            let mut len = [0u8; 1];
            stream.read_exact(&mut len).await?;
            let mut skip = vec![0u8; len[0] as usize + 2];
            stream.read_exact(&mut skip).await?;
        }
        0x04 => {
            let mut skip = [0u8; 18];
            stream.read_exact(&mut skip).await?;
        }
        other => anyhow::bail!("unexpected socks5 atyp {other}"),
    }

    let mut roots = RootCertStore::empty();
    roots.add(CertificateDer::from(trusted_ca_der.to_vec()))?;
    let client_cfg = ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()?
    .with_root_certificates(roots)
    .with_no_client_auth();
    let connector = TlsConnector::from(Arc::new(client_cfg));
    let server_name = ServerName::try_from(host.to_string())?;
    let mut tls = timeout(WAIT, connector.connect(server_name, stream)).await??;

    let peer_leaf_der = tls
        .get_ref()
        .1
        .peer_certificates()
        .and_then(|c| c.first())
        .map(|c| c.as_ref().to_vec())
        .context("missing peer certificate")?;

    let http_req = format!("GET {path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n");
    tls.write_all(http_req.as_bytes()).await?;
    tls.flush().await?;

    let mut raw = Vec::new();
    let _ = timeout(WAIT, tls.read_to_end(&mut raw)).await?;
    let parsed = parse_http_response(&raw)?;
    Ok((parsed, peer_leaf_der))
}

async fn spawn_tls_upstream() -> Result<(SocketAddr, Vec<u8>, Arc<AtomicUsize>)> {
    let cert = rcgen::generate_simple_self_signed(vec![
        "mitm.test".to_string(),
        "passthrough.test".to_string(),
    ])?;
    let cert_der = cert.cert.der().to_vec();
    let key_der = cert.key_pair.serialize_der();

    let server_cfg = ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()?
    .with_no_client_auth()
    .with_single_cert(
        vec![CertificateDer::from(cert_der.clone())],
        PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key_der)),
    )?;
    let acceptor = TlsAcceptor::from(Arc::new(server_cfg));
    let listener = common::listen().await?;
    let addr = listener.local_addr()?;
    let hits = Arc::new(AtomicUsize::new(0));
    let hits_bg = Arc::clone(&hits);

    tokio::spawn(async move {
        loop {
            let Ok((tcp, _)) = listener.accept().await else {
                break;
            };
            let acceptor = acceptor.clone();
            let hits = Arc::clone(&hits_bg);
            tokio::spawn(async move {
                let Ok(mut tls) = acceptor.accept(tcp).await else {
                    return;
                };
                let mut buf = vec![0u8; 8192];
                let Ok(n) = tls.read(&mut buf).await else {
                    return;
                };
                if n == 0 {
                    return;
                }
                hits.fetch_add(1, Ordering::SeqCst);
                let req_str = String::from_utf8_lossy(&buf[..n]);
                let mut lines = req_str.split("\r\n");
                let first = lines.next().unwrap_or("");
                let path = first.split_whitespace().nth(1).unwrap_or("/");
                let mut x_debug = String::new();
                for line in lines {
                    if let Some((k, v)) = line.split_once(':')
                        && k.trim().eq_ignore_ascii_case("x-debug")
                    {
                        x_debug = v.trim().to_string();
                    }
                }

                let response: Vec<u8> = match path {
                    "/passthrough" => {
                        let body = b"ok-passthrough";
                        format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                            body.len()
                        )
                        .into_bytes()
                        .into_iter()
                        .chain(body.iter().copied())
                        .collect()
                    }
                    "/echo" => {
                        let body = format!(r#"{{"path":"/echo","x_debug":"{x_debug}"}}"#);
                        format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nX-Server-Tag: original\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                            body.len()
                        )
                        .into_bytes()
                    }
                    "/gzip" => {
                        let plain = br#"{"vip":false,"plan":"free"}"#;
                        let mut enc = GzEncoder::new(Vec::new(), Compression::default());
                        let _ = enc.write_all(plain);
                        let gz = enc.finish().unwrap_or_default();
                        let mut out = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Encoding: gzip\r\nX-Server-Tag: original\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                            gz.len()
                        )
                        .into_bytes();
                        out.extend_from_slice(&gz);
                        out
                    }
                    _ => b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\nConnection: close\r\n\r\nunexpected"
                        .to_vec(),
                };
                let _ = tls.write_all(&response).await;
                let _ = tls.shutdown().await;
            });
        }
    });

    Ok((addr, cert_der, hits))
}

#[tokio::test]
async fn mitm_https_capture_rewrite_and_webapi_e2e() -> Result<()> {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();

    let (upstream_addr, upstream_cert_der, upstream_hits) = spawn_tls_upstream().await?;

    let socks = common::reserve()?;
    let api_listener = common::reserve()?;
    let dns_listener = common::reserve()?;
    let socks_addr = socks.local_addr()?;
    let controller = api_listener.local_addr()?;
    let dns_addr = dns_listener.local_addr()?;
    drop((socks, api_listener, dns_listener));

    let dir = tempfile::tempdir()?;
    let config_path = dir.path().join("config.yaml");
    std::fs::write(
        &config_path,
        format!(
            r#"
config:
  data-dir: '{data_dir}'
  mode: rule
api:
  enable: true
  listen: '{controller}'
  secret: test-secret
dns:
  enable: true
  listen: '{dns_addr}'
  ipv6: false
  hosts:
    enable: true
    use-system: false
    use-config: true
    entries:
      mitm.test: 127.0.0.1
      passthrough.test: 127.0.0.1
inbounds:
  - name: local
    type: socks5
    listen: '{socks_addr}'
mitm:
  enable: true
  hosts: ['mitm.test', '*.mitm.test']
  excluded-hosts: ['passthrough.test']
  disable-cert-verify: true
  rewrite-rules:
    - '^https?://mitm\.test/ads/.* - reject-dict'
    - '^https?://mitm\.test/old/(.*) https://mitm.test/new/$1 302'
    - 'http-request ^https?://mitm\.test/echo header-add X-Debug CaliboxTest'
    - 'http-response ^https?://mitm\.test/gzip header-replace X-Server-Tag rewritten-tag'
    - 'http-response ^https?://mitm\.test/gzip "vip":false "vip":true'
capture:
  enable: true
  max-entries: 100
  max-body-size: 65536
route:
  - MATCH,DIRECT
"#,
            data_dir = dir.path().display(),
        ),
    )?;

    let mut _child = Command::new(env!("CARGO_BIN_EXE_calibox-core"))
        .arg("-c")
        .arg(&config_path)
        .env("NO_COLOR", "1")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .kill_on_drop(true)
        .spawn()?;

    let mut ready = false;
    for _ in 0..100 {
        if api_request(controller, "GET", "/capture/status", None)
            .await
            .is_ok_and(|r| r.status == 200)
        {
            ready = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    ensure!(ready, "calibox-core API did not become ready in time");

    // 0. Verify /mitm/ca.crt and /capture/status
    let ca_resp = api_request(controller, "GET", "/mitm/ca.crt", None).await?;
    ensure!(
        ca_resp.status == 200,
        "GET /mitm/ca.crt failed: {}",
        ca_resp.status
    );
    ensure!(
        ca_resp
            .header("content-type")
            .unwrap_or("")
            .contains("application/x-x509-ca-cert"),
        "unexpected content-type for ca.crt: {:?}",
        ca_resp.header("content-type")
    );
    let ca_pem = std::str::from_utf8(&ca_resp.body)?;
    ensure!(ca_pem.contains("BEGIN CERTIFICATE"), "invalid CA PEM");
    let mitm_ca_der = CertificateDer::from_pem_slice(ca_pem.as_bytes())?.to_vec();

    let status_resp = api_request(controller, "GET", "/capture/status", None).await?;
    let status_json: Value = serde_json::from_slice(&status_resp.body)?;
    ensure!(status_json["capture_enabled"] == true);
    ensure!(status_json["mitm_enabled"] == true);
    ensure!(status_json["ca_ready"] == true);
    ensure!(
        status_json["ca_fingerprint"]
            .as_str()
            .is_some_and(|s| s.len() == 64)
    );
    ensure!(status_json["hosts_count"] == 2);
    ensure!(status_json["rules_count"] == 5);
    ensure!(status_json["captured_count"] == 0);
    ensure!(status_json["max_entries"] == 100);

    // 1. Non-MITM HTTPS host passes through untouched (original server cert seen by client)
    let (pt_resp, pt_leaf) = socks5_https_get(
        socks_addr,
        "passthrough.test",
        upstream_addr.port(),
        "/passthrough",
        &upstream_cert_der,
    )
    .await
    .context("step 1 passthrough.test")?;
    ensure!(pt_resp.status == 200);
    ensure!(pt_resp.body == b"ok-passthrough");
    ensure!(
        pt_leaf == upstream_cert_der,
        "passthrough host must present original upstream cert"
    );
    // Wait briefly for passthrough capture record to flush.
    let mut pt_reqs = Vec::new();
    for _ in 0..20 {
        let list_after_pt: Value = serde_json::from_slice(
            &api_request(controller, "GET", "/capture/requests?protocol=tls", None)
                .await?
                .body,
        )?;
        pt_reqs = list_after_pt["requests"]
            .as_array()
            .cloned()
            .unwrap_or_default();
        if !pt_reqs.is_empty() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    ensure!(
        pt_reqs.len() == 1,
        "passthrough TLS should be captured as protocol=tls, got {}",
        pt_reqs.len()
    );
    ensure!(pt_reqs[0]["protocol"] == "tls");
    ensure!(pt_reqs[0]["mitm"] == false);
    ensure!(pt_reqs[0]["host"] == "passthrough.test");
    let pt_id = pt_reqs[0]["id"].as_u64().unwrap();
    let pt_detail: Value = serde_json::from_slice(
        &api_request(
            controller,
            "GET",
            &format!("/capture/requests/{pt_id}"),
            None,
        )
        .await?
        .body,
    )?;
    ensure!(
        pt_detail["metadata"]["sni"] == "passthrough.test",
        "expected TLS SNI metadata, got {:?}",
        pt_detail["metadata"]
    );
    let pt_frames: Value = serde_json::from_slice(
        &api_request(
            controller,
            "GET",
            &format!("/capture/requests/{pt_id}/frames?offset=0&limit=10"),
            None,
        )
        .await?
        .body,
    )?;
    ensure!(
        pt_frames["total"].as_u64().unwrap_or(0) >= 1,
        "expected captured TLS handshake frames, got {:?}",
        pt_frames
    );

    // 2. MITM HTTPS host decrypted with CA-signed leaf cert, captured, and readable via WebAPI
    let (echo_resp, mitm_leaf) = socks5_https_get(
        socks_addr,
        "mitm.test",
        upstream_addr.port(),
        "/echo",
        &mitm_ca_der,
    )
    .await
    .context("step 2 mitm.test /echo")?;
    ensure!(echo_resp.status == 200);
    ensure!(
        mitm_leaf != upstream_cert_der,
        "MITM host must present dynamically signed leaf cert, not upstream cert"
    );
    let echo_body = std::str::from_utf8(&echo_resp.body)?;
    ensure!(
        echo_body.contains(r#""x_debug":"CaliboxTest""#),
        "request header-add did not reach upstream: {echo_body}"
    );

    let list_json: Value = serde_json::from_slice(
        &api_request(controller, "GET", "/capture/requests?host=mitm.test", None)
            .await?
            .body,
    )?;
    let reqs = list_json["requests"].as_array().unwrap();
    ensure!(
        reqs.len() == 1,
        "expected 1 captured request, got {}",
        reqs.len()
    );
    ensure!(reqs[0]["mitm"] == true);
    ensure!(reqs[0]["rewritten"] == true);
    ensure!(reqs[0]["status"] == 200);
    let first_id = reqs[0]["id"].as_u64().unwrap();

    let detail_resp = api_request(
        controller,
        "GET",
        &format!("/capture/requests/{first_id}"),
        None,
    )
    .await?;
    ensure!(detail_resp.status == 200);
    let detail_json: Value = serde_json::from_slice(&detail_resp.body)?;
    ensure!(detail_json["response_body_encoding"] == "utf8");
    ensure!(
        detail_json["response_body"]
            .as_str()
            .unwrap_or("")
            .contains("CaliboxTest")
    );

    // 3. URL reject-dict and 302 redirect short-circuit without hitting upstream
    let hits_before = upstream_hits.load(Ordering::SeqCst);
    let (rej_resp, _) = socks5_https_get(
        socks_addr,
        "mitm.test",
        upstream_addr.port(),
        "/ads/banner",
        &mitm_ca_der,
    )
    .await?;
    ensure!(rej_resp.status == 200);
    ensure!(rej_resp.body == b"{}");
    ensure!(
        rej_resp
            .header("content-type")
            .unwrap_or("")
            .contains("application/json")
    );

    let (redir_resp, _) = socks5_https_get(
        socks_addr,
        "mitm.test",
        upstream_addr.port(),
        "/old/42",
        &mitm_ca_der,
    )
    .await?;
    ensure!(redir_resp.status == 302);
    ensure!(
        redir_resp.header("location") == Some("https://mitm.test/new/42"),
        "unexpected redirect location: {:?}",
        redir_resp.header("location")
    );
    ensure!(
        upstream_hits.load(Ordering::SeqCst) == hits_before,
        "reject-dict and 302 redirect must short-circuit without dialing upstream"
    );

    // 4. Response header rewrite + gzip Response Body regex rewrite
    let (gz_resp, _) = socks5_https_get(
        socks_addr,
        "mitm.test",
        upstream_addr.port(),
        "/gzip",
        &mitm_ca_der,
    )
    .await?;
    ensure!(gz_resp.status == 200);
    ensure!(
        gz_resp.header("x-server-tag") == Some("rewritten-tag"),
        "response header-replace failed: {:?}",
        gz_resp.header("x-server-tag")
    );
    ensure!(
        gz_resp.header("content-encoding").is_none(),
        "stale Content-Encoding must be stripped after gzip body rewrite"
    );
    let gz_body = std::str::from_utf8(&gz_resp.body)?;
    ensure!(
        gz_body == r#"{"vip":true,"plan":"free"}"#,
        "gzip response body rewrite failed: {gz_body}"
    );

    // 5. Live capture toggle (PATCH /capture/status) and clear (DELETE /capture/requests)
    let toggle_off = api_request(
        controller,
        "PATCH",
        "/capture/status",
        Some(r#"{"capture_enabled":false}"#),
    )
    .await?;
    ensure!(toggle_off.status == 200);
    let toggle_off_json: Value = serde_json::from_slice(&toggle_off.body)?;
    ensure!(toggle_off_json["capture_enabled"] == false);

    let del_resp = api_request(controller, "DELETE", "/capture/requests", None).await?;
    ensure!(del_resp.status == 204);

    // Request while capture is disabled should still succeed, but NOT be recorded
    let (after_off_resp, _) = socks5_https_get(
        socks_addr,
        "mitm.test",
        upstream_addr.port(),
        "/echo",
        &mitm_ca_der,
    )
    .await?;
    ensure!(after_off_resp.status == 200);
    let list_off: Value = serde_json::from_slice(
        &api_request(controller, "GET", "/capture/requests", None)
            .await?
            .body,
    )?;
    ensure!(
        list_off["requests"].as_array().unwrap().is_empty(),
        "capture should remain empty while disabled"
    );

    // Re-enable capture and verify recording resumes
    let toggle_on = api_request(
        controller,
        "PATCH",
        "/capture/status",
        Some(r#"{"capture_enabled":true}"#),
    )
    .await?;
    ensure!(toggle_on.status == 200);
    let _ = socks5_https_get(
        socks_addr,
        "mitm.test",
        upstream_addr.port(),
        "/echo",
        &mitm_ca_der,
    )
    .await?;
    let list_on: Value = serde_json::from_slice(
        &api_request(controller, "GET", "/capture/requests", None)
            .await?
            .body,
    )?;
    ensure!(
        list_on["requests"].as_array().unwrap().len() == 1,
        "capture should record again after re-enabling"
    );

    Ok(())
}

async fn http_connect_https_get(
    http_proxy_addr: SocketAddr,
    host: &str,
    port: u16,
    path: &str,
    trusted_ca_der: &[u8],
) -> Result<(HttpRawResponse, Vec<u8>)> {
    let mut stream = TcpStream::connect(http_proxy_addr).await?;
    let connect_req = format!("CONNECT {host}:{port} HTTP/1.1\r\nHost: {host}:{port}\r\n\r\n");
    stream.write_all(connect_req.as_bytes()).await?;
    let mut resp_buf = Vec::new();
    let mut tmp = [0u8; 1024];
    loop {
        let n = timeout(WAIT, stream.read(&mut tmp)).await??;
        ensure!(n > 0, "EOF before CONNECT response");
        resp_buf.extend_from_slice(&tmp[..n]);
        if resp_buf.windows(4).any(|w| w == b"\r\n\r\n") {
            break;
        }
    }
    let head = std::str::from_utf8(&resp_buf)?;
    ensure!(head.starts_with("HTTP/1.1 200"), "CONNECT failed: {head}");

    let mut roots = RootCertStore::empty();
    roots.add(CertificateDer::from(trusted_ca_der.to_vec()))?;
    let client_cfg = ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()?
    .with_root_certificates(roots)
    .with_no_client_auth();
    let connector = TlsConnector::from(Arc::new(client_cfg));
    let server_name = ServerName::try_from(host.to_string())?;
    let mut tls = timeout(WAIT, connector.connect(server_name, stream)).await??;

    let peer_leaf_der = tls
        .get_ref()
        .1
        .peer_certificates()
        .and_then(|c| c.first())
        .map(|c| c.as_ref().to_vec())
        .context("missing peer certificate")?;

    let http_req = format!("GET {path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n");
    tls.write_all(http_req.as_bytes()).await?;
    tls.flush().await?;

    let mut raw = Vec::new();
    let _ = timeout(WAIT, tls.read_to_end(&mut raw)).await?;
    let parsed = parse_http_response(&raw)?;
    Ok((parsed, peer_leaf_der))
}

#[tokio::test]
async fn mitm_open_tcp_http_proxy_server_speaks_first_and_hot_reload() -> Result<()> {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();

    let (upstream_addr, upstream_cert_der, _) = spawn_tls_upstream().await?;

    // Server-speaks-first mock server (like SSH/SMTP): sends banner immediately before reading.
    let banner_listener = common::listen().await?;
    let banner_addr = banner_listener.local_addr()?;
    tokio::spawn(async move {
        loop {
            let Ok((mut s, _)) = banner_listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let _ = s.write_all(b"SSH-2.0-CaliboxTest\r\n").await;
                let mut buf = [0u8; 64];
                if let Ok(n) = s.read(&mut buf).await
                    && n > 0
                {
                    let _ = s.write_all(&buf[..n]).await;
                }
                let _ = s.shutdown().await;
            });
        }
    });

    let mixed_listener = common::reserve()?;
    let api_listener = common::reserve()?;
    let dns_listener = common::reserve()?;
    let mixed_addr = mixed_listener.local_addr()?;
    let controller = api_listener.local_addr()?;
    let dns_addr = dns_listener.local_addr()?;
    drop((mixed_listener, api_listener, dns_listener));

    let dir = tempfile::tempdir()?;
    let config_path = dir.path().join("config.yaml");
    let make_yaml = |hosts: &str| {
        format!(
            r#"
config:
  data-dir: '{data_dir}'
  mode: rule
api:
  enable: true
  listen: '{controller}'
  secret: test-secret
dns:
  enable: true
  listen: '{dns_addr}'
  ipv6: false
  hosts:
    enable: true
    use-system: false
    use-config: true
    entries:
      mitm.test: 127.0.0.1
      passthrough.test: 127.0.0.1
inbounds:
  - name: local
    type: mixed
    listen: '{mixed_addr}'
mitm:
  enable: true
  hosts: [{hosts}]
  disable-cert-verify: true
  rewrite-rules:
    - 'http-request ^https?://mitm\.test/echo header-add X-Debug ViaOpenTcp'
capture:
  enable: true
  max-entries: 100
  max-body-size: 65536
route:
  - MATCH,DIRECT
"#,
            data_dir = dir.path().display(),
        )
    };
    std::fs::write(&config_path, make_yaml("'mitm.test'"))?;

    let mut _child = Command::new(env!("CARGO_BIN_EXE_calibox-core"))
        .arg("-c")
        .arg(&config_path)
        .env("NO_COLOR", "1")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .kill_on_drop(true)
        .spawn()?;

    let mut ready = false;
    for _ in 0..100 {
        if api_request(controller, "GET", "/capture/status", None)
            .await
            .is_ok_and(|r| r.status == 200)
        {
            ready = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    ensure!(ready, "calibox-core API did not become ready in time");

    let ca_resp = api_request(controller, "GET", "/mitm/ca.crt", None).await?;
    ensure!(ca_resp.status == 200);
    ensure!(
        ca_resp.header("x-content-type-options") == Some("nosniff"),
        "missing nosniff header on /mitm/ca.crt"
    );
    let mitm_ca_der = CertificateDer::from_pem_slice(&ca_resp.body)?.to_vec();

    // 1. HTTP CONNECT inbound (routes through open_tcp, same path as Smoltcp TUN / Android VpnService)
    let (resp, leaf) = http_connect_https_get(
        mixed_addr,
        "mitm.test",
        upstream_addr.port(),
        "/echo",
        &mitm_ca_der,
    )
    .await
    .context("HTTP CONNECT MITM via open_tcp")?;
    ensure!(resp.status == 200);
    ensure!(
        leaf != upstream_cert_der,
        "HTTP CONNECT must present MITM leaf cert"
    );
    let body = std::str::from_utf8(&resp.body)?;
    ensure!(
        body.contains(r#""x_debug":"ViaOpenTcp""#),
        "rewrite rule must apply on open_tcp path: {body}"
    );

    let list_json: Value = serde_json::from_slice(
        &api_request(controller, "GET", "/capture/requests?host=mitm.test", None)
            .await?
            .body,
    )?;
    ensure!(
        list_json["requests"].as_array().unwrap().len() == 1,
        "open_tcp MITM request must be captured"
    );

    // 2. Server-speaks-first protocol (SSH banner) over SOCKS5 while MITM + capture are active
    let started = std::time::Instant::now();
    let mut s = TcpStream::connect(mixed_addr).await?;
    s.write_all(&[0x05, 0x01, 0x00]).await?;
    let mut greet = [0u8; 2];
    s.read_exact(&mut greet).await?;
    ensure!(greet == [0x05, 0x00]);
    let mut req = vec![0x05, 0x01, 0x00, 0x01, 127, 0, 0, 1];
    req.extend_from_slice(&banner_addr.port().to_be_bytes());
    s.write_all(&req).await?;
    let mut hdr = [0u8; 10];
    s.read_exact(&mut hdr).await?;
    ensure!(hdr[1] == 0x00);

    let mut banner = [0u8; 21];
    timeout(Duration::from_secs(2), s.read_exact(&mut banner))
        .await
        .context("server-speaks-first banner timed out")??;
    ensure!(&banner == b"SSH-2.0-CaliboxTest\r\n");
    ensure!(
        started.elapsed() < Duration::from_millis(1200),
        "server-speaks-first protocol stalled too long: {:?}",
        started.elapsed()
    );
    s.write_all(b"CLIENT-HELLO").await?;
    let mut echoed = [0u8; 12];
    timeout(Duration::from_secs(2), s.read_exact(&mut echoed)).await??;
    ensure!(&echoed == b"CLIENT-HELLO");

    // 3. Hot-reload via PUT /configs updates MITM hosts cleanly (add passthrough.test to MITM)
    let reload_payload = serde_json::json!({
        "payload": make_yaml("'mitm.test', 'passthrough.test'")
    })
    .to_string();
    let reload_resp = api_request(controller, "PUT", "/configs", Some(&reload_payload)).await?;
    ensure!(
        reload_resp.status == 204,
        "PUT /configs failed with status {}",
        reload_resp.status
    );

    // Wait briefly for reloaded API/inbounds to accept connections.
    let mut reloaded = false;
    for _ in 0..40 {
        if let Ok(r) = api_request(controller, "GET", "/capture/status", None).await
            && r.status == 200
            && serde_json::from_slice::<Value>(&r.body)
                .ok()
                .and_then(|v| v["hosts_count"].as_u64())
                == Some(2)
        {
            reloaded = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    ensure!(
        reloaded,
        "hot-reloaded MITM hosts_count did not update to 2"
    );

    // Now passthrough.test is MITM-intercepted after hot-reload!
    let (pt_after_reload, pt_leaf) = socks5_https_get(
        mixed_addr,
        "passthrough.test",
        upstream_addr.port(),
        "/passthrough",
        &mitm_ca_der,
    )
    .await?;
    ensure!(pt_after_reload.status == 200);
    ensure!(pt_after_reload.body == b"ok-passthrough");
    ensure!(
        pt_leaf != upstream_cert_der,
        "passthrough.test must be MITM-intercepted after hot-reload"
    );

    Ok(())
}

#[tokio::test]
async fn dynamic_mitm_ca_capture_frames_and_route_slots_e2e() -> Result<()> {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();

    let (upstream_addr, _upstream_cert_der, _) = spawn_tls_upstream().await?;

    // Server-speaks-first SSH mock for SSH protocol capture & frames test.
    let ssh_listener = common::listen().await?;
    let ssh_addr = ssh_listener.local_addr()?;
    tokio::spawn(async move {
        loop {
            let Ok((mut s, _)) = ssh_listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let _ = s.write_all(b"SSH-2.0-CaliboxServer\r\n").await;
                let mut buf = [0u8; 64];
                if let Ok(n) = s.read(&mut buf).await
                    && n > 0
                {
                    let _ = s.write_all(&buf[..n]).await;
                }
                let _ = s.shutdown().await;
            });
        }
    });

    let socks_listener = common::reserve()?;
    let api_listener = common::reserve()?;
    let dns_listener = common::reserve()?;
    let socks_addr = socks_listener.local_addr()?;
    let controller = api_listener.local_addr()?;
    let dns_addr = dns_listener.local_addr()?;
    drop((socks_listener, api_listener, dns_listener));

    let dir = tempfile::tempdir()?;
    let config_path = dir.path().join("config.yaml");
    std::fs::write(
        &config_path,
        format!(
            r#"
config:
  data-dir: '{data_dir}'
  mode: rule
api:
  enable: true
  listen: '{controller}'
  secret: test-secret
dns:
  enable: true
  listen: '{dns_addr}'
  ipv6: false
  hosts:
    enable: true
    use-system: false
    use-config: true
    entries:
      mitm.test: 127.0.0.1
      first.test: 127.0.0.1
      passthrough.test: 127.0.0.1
inbounds:
  - name: local
    type: socks5
    listen: '{socks_addr}'
mitm:
  enable: true
  hosts: ['mitm.test']
  disable-cert-verify: true
capture:
  enable: true
  max-entries: 100
  max-body-size: 65536
route:
  - DOMAIN,first.test,DIRECT
  - SLOT,mid
  - DOMAIN,passthrough.test,REJECT
  - MATCH,DIRECT
"#,
            data_dir = dir.path().display(),
        ),
    )?;

    let mut _child = Command::new(env!("CARGO_BIN_EXE_calibox-core"))
        .arg("-c")
        .arg(&config_path)
        .env("NO_COLOR", "1")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .kill_on_drop(true)
        .spawn()?;

    let mut ready = false;
    for _ in 0..100 {
        if api_request(controller, "GET", "/capture/status", None)
            .await
            .is_ok_and(|r| r.status == 200)
        {
            ready = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    ensure!(ready, "calibox-core API did not become ready in time");

    // 1. Verify cert.db CA metadata and runtime rotation (POST /mitm/ca/regenerate)
    let ca_info_before: Value =
        serde_json::from_slice(&api_request(controller, "GET", "/mitm/ca", None).await?.body)?;
    ensure!(ca_info_before["source"] == "cert.db");
    ensure!(ca_info_before["ready"] == true);
    let fp_before = ca_info_before["fingerprint"].as_str().unwrap().to_string();
    ensure!(fp_before.len() == 64);

    let regen_resp = api_request(controller, "POST", "/mitm/ca/regenerate", None).await?;
    ensure!(
        regen_resp.status == 200,
        "CA regenerate failed: {}",
        regen_resp.status
    );
    let ca_info_after: Value = serde_json::from_slice(&regen_resp.body)?;
    ensure!(ca_info_after["source"] == "cert.db");
    let fp_after = ca_info_after["fingerprint"].as_str().unwrap().to_string();
    ensure!(
        fp_after != fp_before,
        "CA fingerprint must rotate on regenerate"
    );

    let ca_pem_resp = api_request(controller, "GET", "/mitm/ca.crt", None).await?;
    let mitm_ca_der = CertificateDer::from_pem_slice(&ca_pem_resp.body)?.to_vec();

    // 2. Dynamic MITM hosts (GET/PUT /mitm/hosts) & rules (POST /mitm/rules) hot-apply + rewrite_diff
    let hosts_resp: Value = serde_json::from_slice(
        &api_request(controller, "GET", "/mitm/hosts", None)
            .await?
            .body,
    )?;
    ensure!(hosts_resp["static_hosts"] == serde_json::json!(["mitm.test"]));

    let put_hosts = api_request(
        controller,
        "PUT",
        "/mitm/hosts",
        Some(r#"{"hosts":["first.test"],"excluded_hosts":[]}"#),
    )
    .await?;
    ensure!(put_hosts.status == 200);

    let add_rule = api_request(
        controller,
        "POST",
        "/mitm/rules",
        Some(
            r#"{"name":"add-header","rule":"http-request ^https?://mitm\\.test/echo header-add X-Debug DynamicRule","enabled":true,"priority":10}"#,
        ),
    )
    .await?;
    ensure!(
        add_rule.status == 201,
        "POST /mitm/rules failed: {}",
        add_rule.status
    );
    let created_rule: Value = serde_json::from_slice(&add_rule.body)?;
    let rule_id = created_rule["id"].as_i64().unwrap();

    let (echo_resp, _) = socks5_https_get(
        socks_addr,
        "mitm.test",
        upstream_addr.port(),
        "/echo",
        &mitm_ca_der,
    )
    .await?;
    ensure!(echo_resp.status == 200);
    let echo_body = std::str::from_utf8(&echo_resp.body)?;
    ensure!(
        echo_body.contains(r#""x_debug":"DynamicRule""#),
        "dynamic MITM rule did not apply: {echo_body}"
    );

    // Verify rewrite_diff is recorded in GET /capture/requests/{id}
    let mitm_reqs: Value = serde_json::from_slice(
        &api_request(controller, "GET", "/capture/requests?host=mitm.test", None)
            .await?
            .body,
    )?;
    let req_id = mitm_reqs["requests"][0]["id"].as_u64().unwrap();
    let detail: Value = serde_json::from_slice(
        &api_request(
            controller,
            "GET",
            &format!("/capture/requests/{req_id}"),
            None,
        )
        .await?
        .body,
    )?;
    ensure!(
        detail["rewrite_diff"].is_object(),
        "expected rewrite_diff in capture detail, got {:?}",
        detail
    );

    // Disable dynamic MITM rule via PATCH /mitm/rules/{id} and delete via DELETE
    let patch_rule = api_request(
        controller,
        "PATCH",
        &format!("/mitm/rules/{rule_id}"),
        Some(r#"{"enabled":false}"#),
    )
    .await?;
    ensure!(patch_rule.status == 200);
    let del_rule = api_request(
        controller,
        "DELETE",
        &format!("/mitm/rules/{rule_id}"),
        None,
    )
    .await?;
    ensure!(del_rule.status == 204);

    // 3. Dynamic Route Rules + Named SLOT,mid injection
    let slots_resp: Value = serde_json::from_slice(
        &api_request(controller, "GET", "/route/slots", None)
            .await?
            .body,
    )?;
    ensure!(
        slots_resp["slots"] == serde_json::json!(["default", "mid", "bottom"]),
        "unexpected route slots: {:?}",
        slots_resp
    );

    // Initially, passthrough.test hits static `DOMAIN,passthrough.test,REJECT`.
    let rejected = socks5_https_get(
        socks_addr,
        "passthrough.test",
        upstream_addr.port(),
        "/passthrough",
        &mitm_ca_der,
    )
    .await;
    ensure!(
        rejected.is_err(),
        "passthrough.test should initially be REJECTed"
    );

    // Reject unknown slot with 400.
    let bad_slot = api_request(
        controller,
        "POST",
        "/route/rules",
        Some(r#"{"rule":"DOMAIN,passthrough.test,DIRECT","slot":"nonexistent"}"#),
    )
    .await?;
    ensure!(
        bad_slot.status == 400,
        "unknown slot must return 400, got {}",
        bad_slot.status
    );

    // Insert dynamic rule in SLOT,mid (which runs before static `DOMAIN,passthrough.test,REJECT`).
    let add_route = api_request(
        controller,
        "POST",
        "/route/rules",
        Some(r#"{"rule":"DOMAIN,passthrough.test,DIRECT","slot":"mid","priority":5,"note":"allow temp"}"#),
    )
    .await?;
    ensure!(
        add_route.status == 201,
        "POST /route/rules failed: {}",
        add_route.status
    );
    let route_rule_id = serde_json::from_slice::<Value>(&add_route.body)?["id"]
        .as_i64()
        .unwrap();

    // Now passthrough.test should succeed via DIRECT!
    let (allowed_resp, _) = socks5_https_get(
        socks_addr,
        "passthrough.test",
        upstream_addr.port(),
        "/passthrough",
        &_upstream_cert_der,
    )
    .await
    .context("passthrough.test after SLOT,mid override")?;
    ensure!(allowed_resp.status == 200);
    ensure!(allowed_resp.body == b"ok-passthrough");

    // Delete dynamic route rule -> passthrough.test is REJECTed again.
    let del_route = api_request(
        controller,
        "DELETE",
        &format!("/route/rules/{route_rule_id}"),
        None,
    )
    .await?;
    ensure!(del_route.status == 204);
    let rejected_again = socks5_https_get(
        socks_addr,
        "passthrough.test",
        upstream_addr.port(),
        "/passthrough",
        &_upstream_cert_der,
    )
    .await;
    ensure!(
        rejected_again.is_err(),
        "passthrough.test should be REJECTed after rule removal"
    );

    // 4. SSH server-speaks-first protocol capture & frame pagination
    let mut s = TcpStream::connect(socks_addr).await?;
    s.write_all(&[0x05, 0x01, 0x00]).await?;
    let mut greet = [0u8; 2];
    s.read_exact(&mut greet).await?;
    let mut req = vec![0x05, 0x01, 0x00, 0x01, 127, 0, 0, 1];
    req.extend_from_slice(&ssh_addr.port().to_be_bytes());
    s.write_all(&req).await?;
    let mut hdr = [0u8; 10];
    s.read_exact(&mut hdr).await?;
    let mut banner = [0u8; 23];
    timeout(Duration::from_secs(2), s.read_exact(&mut banner)).await??;
    ensure!(&banner == b"SSH-2.0-CaliboxServer\r\n");
    s.write_all(b"SSH-2.0-Client\r\n").await?;
    let mut echoed = [0u8; 16];
    timeout(Duration::from_secs(2), s.read_exact(&mut echoed)).await??;
    drop(s);

    let mut ssh_reqs = Vec::new();
    for _ in 0..20 {
        let list_ssh: Value = serde_json::from_slice(
            &api_request(controller, "GET", "/capture/requests?protocol=ssh", None)
                .await?
                .body,
        )?;
        ssh_reqs = list_ssh["requests"].as_array().cloned().unwrap_or_default();
        if !ssh_reqs.is_empty() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    ensure!(
        ssh_reqs.len() == 1,
        "expected 1 captured SSH exchange, got {}",
        ssh_reqs.len()
    );
    let ssh_id = ssh_reqs[0]["id"].as_u64().unwrap();
    let ssh_detail: Value = serde_json::from_slice(
        &api_request(
            controller,
            "GET",
            &format!("/capture/requests/{ssh_id}"),
            None,
        )
        .await?
        .body,
    )?;
    ensure!(
        ssh_detail["metadata"]["server_banner"]
            .as_str()
            .unwrap_or("")
            .starts_with("SSH-2.0-CaliboxServer"),
        "expected SSH server_banner metadata, got {:?}",
        ssh_detail["metadata"]
    );
    let ssh_frames_page: Value = serde_json::from_slice(
        &api_request(
            controller,
            "GET",
            &format!("/capture/requests/{ssh_id}/frames?offset=0&limit=1"),
            None,
        )
        .await?
        .body,
    )?;
    ensure!(ssh_frames_page["total"].as_u64().unwrap_or(0) >= 2);
    ensure!(ssh_frames_page["frames"].as_array().unwrap().len() == 1);

    // Verify all 4 SQLite databases exist under data_dir
    for db in ["cert.db", "capture.db", "mitm.db", "route.db"] {
        ensure!(
            dir.path().join(db).exists(),
            "expected SQLite DB {db} in data_dir"
        );
    }

    Ok(())
}
