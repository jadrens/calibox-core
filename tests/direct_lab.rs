use anyhow::{Result, ensure};
use reqwest::Client;
use rustls::{
    ClientConfig, RootCertStore, ServerConfig,
    pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName},
};
use serde_json::Value;
use std::{net::SocketAddr, sync::Arc, time::Duration};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    process::Command,
    time::timeout,
};
use tokio_rustls::{TlsAcceptor, TlsConnector};

const WAIT: Duration = Duration::from_secs(5);

async fn wait_for_api(addr: SocketAddr) -> Result<()> {
    let deadline = tokio::time::Instant::now() + WAIT;
    loop {
        if TcpStream::connect(addr).await.is_ok() {
            return Ok(());
        }
        ensure!(
            tokio::time::Instant::now() < deadline,
            "timed out waiting for api at {addr}"
        );
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
}

async fn socks5_connect(proxy: SocketAddr, target_ip: &str, target_port: u16) -> Result<TcpStream> {
    let mut s = TcpStream::connect(proxy).await?;
    s.write_all(&[0x05, 0x01, 0x00]).await?;
    let mut auth = [0u8; 2];
    s.read_exact(&mut auth).await?;
    ensure!(auth == [0x05, 0x00], "unexpected socks5 auth {auth:?}");

    let ip: std::net::Ipv4Addr = target_ip.parse()?;
    let mut req = vec![0x05, 0x01, 0x00, 0x01];
    req.extend_from_slice(&ip.octets());
    req.extend_from_slice(&target_port.to_be_bytes());
    s.write_all(&req).await?;

    let mut resp = [0u8; 10];
    s.read_exact(&mut resp).await?;
    ensure!(resp[0] == 0x05 && resp[1] == 0x00, "socks5 connect failed {resp:?}");
    Ok(s)
}

async fn spawn_tls_server_and_observer(
    hostname: &str,
) -> Result<(
    SocketAddr,
    Arc<ClientConfig>,
    tokio::task::JoinHandle<Result<()>>,
    tokio::task::JoinHandle<Vec<u8>>,
)> {
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let cert = rcgen::generate_simple_self_signed(vec![hostname.to_owned()])?;
    let cert_der = CertificateDer::from(cert.cert.der().to_vec());
    let key_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(cert.key_pair.serialize_der()));

    let mut roots = RootCertStore::empty();
    roots.add(cert_der.clone())?;

    let server_cfg = ServerConfig::builder_with_provider(provider.clone())
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_no_client_auth()
        .with_single_cert(vec![cert_der], key_der)?;
    let client_cfg = Arc::new(
        ClientConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])?
            .with_root_certificates(roots)
            .with_no_client_auth(),
    );

    let tls_listener = TcpListener::bind("127.0.0.1:0").await?;
    let tls_addr = tls_listener.local_addr()?;
    let acceptor = TlsAcceptor::from(Arc::new(server_cfg));
    let server_task = tokio::spawn(async move {
        let (tcp, _) = tls_listener.accept().await?;
        let mut tls = acceptor.accept(tcp).await?;
        let mut buf = [0u8; 4];
        tls.read_exact(&mut buf).await?;
        ensure!(&buf == b"ping", "unexpected payload {buf:?}");
        tls.write_all(b"pong").await?;
        tls.shutdown().await?;
        Ok(())
    });

    let observer_listener = TcpListener::bind("127.0.0.1:0").await?;
    let observer_addr = observer_listener.local_addr()?;
    let observer_task = tokio::spawn(async move {
        let (mut inbound, _) = observer_listener.accept().await.unwrap();
        let mut upstream = TcpStream::connect(tls_addr).await.unwrap();
        let mut captured = Vec::new();
        let (mut ir, mut iw) = inbound.split();
        let (mut ur, mut uw) = upstream.split();
        let c2s = async {
            let mut buf = [0u8; 4096];
            loop {
                let n = ir.read(&mut buf).await?;
                if n == 0 {
                    break;
                }
                if captured.len() < 4096 {
                    let take = n.min(4096 - captured.len());
                    captured.extend_from_slice(&buf[..take]);
                }
                uw.write_all(&buf[..n]).await?;
            }
            uw.shutdown().await
        };
        let s2c = tokio::io::copy(&mut ur, &mut iw);
        let _ = tokio::join!(c2s, s2c);
        captured
    });

    Ok((observer_addr, client_cfg, server_task, observer_task))
}

#[tokio::test]
async fn direct_lab_splits_tls_clienthello_and_exposes_api_type() -> Result<()> {
    let socks_l = TcpListener::bind("127.0.0.1:0").await?;
    let api_l = TcpListener::bind("127.0.0.1:0").await?;
    let socks_addr = socks_l.local_addr()?;
    let api_addr = api_l.local_addr()?;
    drop((socks_l, api_l));

    let (observer_addr, client_cfg, server_task, observer_task) =
        spawn_tls_server_and_observer("lab.example.com").await?;

    let dir = tempfile::tempdir()?;
    let config_path = dir.path().join("config.yaml");
    std::fs::write(
        &config_path,
        format!(
            r#"
api:
  enable: true
  listen: {api_addr}
dns:
  enable: false
inbounds:
  - name: local
    type: socks5
    listen: {socks_addr}
outbounds:
  - name: LAB
    type: direct-lab
    tls-record-clienthello-split:
      enable: true
      position: sni-mid
      heterogeneous-version: true
route:
  - MATCH,LAB
"#
        ),
    )?;

    let mut child = Command::new(env!("CARGO_BIN_EXE_calibox-core"))
        .arg("-c")
        .arg(&config_path)
        .kill_on_drop(true)
        .spawn()?;

    let test_res: Result<()> = timeout(WAIT, async {
        wait_for_api(api_addr).await?;

        let client = Client::new();
        let proxies_bytes = client
            .get(format!("http://{api_addr}/proxies"))
            .send()
            .await?
            .bytes()
            .await?;
        let proxies: Value = serde_json::from_slice(&proxies_bytes)?;
        assert_eq!(proxies["proxies"]["LAB"]["type"], "DirectLab");
        assert_eq!(proxies["proxies"]["LAB"]["udp"], true);

        let tcp = socks5_connect(socks_addr, "127.0.0.1", observer_addr.port()).await?;
        let connector = TlsConnector::from(client_cfg);
        let mut tls = connector
            .connect(ServerName::try_from("lab.example.com").unwrap(), tcp)
            .await?;
        tls.write_all(b"ping").await?;
        tls.flush().await?;
        let mut reply = [0u8; 4];
        tls.read_exact(&mut reply).await?;
        assert_eq!(&reply, b"pong");
        tls.shutdown().await?;

        server_task.await??;
        let captured = observer_task.await?;
        let mut pos = 0;
        let mut hs_records = Vec::new();
        while pos + 5 <= captured.len() && captured[pos] == 0x16 {
            let ver = [captured[pos + 1], captured[pos + 2]];
            let len = u16::from_be_bytes([captured[pos + 3], captured[pos + 4]]) as usize;
            if pos + 5 + len > captured.len() {
                break;
            }
            hs_records.push((ver, len));
            pos += 5 + len;
        }
        ensure!(
            hs_records.len() >= 2,
            "expected split TLS ClientHello records on wire, got {hs_records:?}"
        );
        assert_eq!(hs_records[0].0, [0x03, 0x03]);
        assert_eq!(hs_records[1].0, [0x03, 0x01]);
        Ok(())
    })
    .await?;

    let _ = child.kill().await;
    test_res
}

#[tokio::test]
async fn direct_lab_works_as_dialer_proxy_for_socks5_outbound() -> Result<()> {
    let socks_in_l = TcpListener::bind("127.0.0.1:0").await?;
    let upstream_socks_l = TcpListener::bind("127.0.0.1:0").await?;
    let target_l = TcpListener::bind("127.0.0.1:0").await?;
    let api_l = TcpListener::bind("127.0.0.1:0").await?;

    let socks_in_addr = socks_in_l.local_addr()?;
    let upstream_socks_addr = upstream_socks_l.local_addr()?;
    let target_addr = target_l.local_addr()?;
    let api_addr = api_l.local_addr()?;
    drop((socks_in_l, upstream_socks_l, api_l));

    // Minimal echo target.
    let target_task = tokio::spawn(async move {
        let (mut s, _) = target_l.accept().await?;
        let mut buf = [0u8; 5];
        s.read_exact(&mut buf).await?;
        s.write_all(&buf).await?;
        Ok::<(), anyhow::Error>(())
    });

    // Upstream SOCKS5 server started via calibox-core.
    let dir = tempfile::tempdir()?;
    let upstream_cfg = dir.path().join("upstream.yaml");
    std::fs::write(
        &upstream_cfg,
        format!(
            r#"
api:
  enable: false
dns:
  enable: false
inbounds:
  - name: up_in
    type: socks5
    listen: {upstream_socks_addr}
route:
  - MATCH,DIRECT
"#
        ),
    )?;
    let mut upstream_child = Command::new(env!("CARGO_BIN_EXE_calibox-core"))
        .arg("-c")
        .arg(&upstream_cfg)
        .kill_on_drop(true)
        .spawn()?;

    let client_cfg = dir.path().join("client.yaml");
    std::fs::write(
        &client_cfg,
        format!(
            r#"
api:
  enable: true
  listen: {api_addr}
dns:
  enable: false
inbounds:
  - name: local
    type: socks5
    listen: {socks_in_addr}
outbounds:
  - name: LAB
    type: direct-lab
    tls-record-clienthello-split:
      enable: true
      position: sub-header
  - name: HOP
    type: socks5
    server: 127.0.0.1
    port: {}
    dialer-proxy: LAB
route:
  - MATCH,HOP
"#,
            upstream_socks_addr.port()
        ),
    )?;
    let mut client_child = Command::new(env!("CARGO_BIN_EXE_calibox-core"))
        .arg("-c")
        .arg(&client_cfg)
        .kill_on_drop(true)
        .spawn()?;

    let test_res: Result<()> = timeout(WAIT, async {
        wait_for_api(api_addr).await?;
        wait_for_api(upstream_socks_addr).await?;

        let mut stream = socks5_connect(socks_in_addr, "127.0.0.1", target_addr.port()).await?;
        stream.write_all(b"hello").await?;
        let mut echoed = [0u8; 5];
        stream.read_exact(&mut echoed).await?;
        assert_eq!(&echoed, b"hello");
        target_task.await??;
        Ok(())
    })
    .await?;

    let _ = client_child.kill().await;
    let _ = upstream_child.kill().await;
    test_res
}

#[tokio::test]
async fn direct_lab_rejects_invalid_configs_on_check() -> Result<()> {
    let dir = tempfile::tempdir()?;

    let bad_dialer = dir.path().join("bad_dialer.yaml");
    std::fs::write(
        &bad_dialer,
        r#"
inbounds:
  - name: local
    type: socks5
    listen: '127.0.0.1:18080'
outbounds:
  - name: LAB
    type: direct-lab
    dialer-proxy: DIRECT
route:
  - MATCH,LAB
"#,
    )?;
    let status = Command::new(env!("CARGO_BIN_EXE_calibox-core"))
        .args(["--check", "-c"])
        .arg(&bad_dialer)
        .status()
        .await?;
    ensure!(!status.success(), "expected dialer-proxy on direct-lab to fail");

    let bad_pos = dir.path().join("bad_pos.yaml");
    std::fs::write(
        &bad_pos,
        r#"
inbounds:
  - name: local
    type: socks5
    listen: '127.0.0.1:18080'
outbounds:
  - name: LAB
    type: direct-lab
    tls-record-clienthello-split:
      enable: true
      position: bogus
route:
  - MATCH,LAB
"#,
    )?;
    let status = Command::new(env!("CARGO_BIN_EXE_calibox-core"))
        .args(["--check", "-c"])
        .arg(&bad_pos)
        .status()
        .await?;
    ensure!(!status.success(), "expected bogus split position to fail");

    let missing_sni_type = dir.path().join("missing_sni_type.yaml");
    std::fs::write(
        &missing_sni_type,
        r#"
inbounds:
  - name: local
    type: socks5
    listen: '127.0.0.1:18080'
outbounds:
  - name: LAB
    type: direct-lab
    tls-server-name:
      enable: true
route:
  - MATCH,LAB
"#,
    )?;
    let status = Command::new(env!("CARGO_BIN_EXE_calibox-core"))
        .args(["--check", "-c"])
        .arg(&missing_sni_type)
        .status()
        .await?;
    ensure!(!status.success(), "expected missing tls-server-name.type to fail");

    let invalid_sni_type = dir.path().join("invalid_sni_type.yaml");
    std::fs::write(
        &invalid_sni_type,
        r#"
inbounds:
  - name: local
    type: socks5
    listen: '127.0.0.1:18080'
outbounds:
  - name: LAB
    type: direct-lab
    tls-server-name:
      type: invalid
route:
  - MATCH,LAB
"#,
    )?;
    let status = Command::new(env!("CARGO_BIN_EXE_calibox-core"))
        .args(["--check", "-c"])
        .arg(&invalid_sni_type)
        .status()
        .await?;
    ensure!(!status.success(), "expected invalid tls-server-name.type to fail");

    let invalid_quic_bits = dir.path().join("invalid_quic_bits.yaml");
    std::fs::write(
        &invalid_quic_bits,
        r#"
inbounds:
  - name: local
    type: socks5
    listen: '127.0.0.1:18080'
outbounds:
  - name: LAB
    type: direct-lab
    quic-reserved-bits: 22
route:
  - MATCH,LAB
"#,
    )?;
    let status = Command::new(env!("CARGO_BIN_EXE_calibox-core"))
        .args(["--check", "-c"])
        .arg(&invalid_quic_bits)
        .status()
        .await?;
    ensure!(!status.success(), "expected invalid quic-reserved-bits to fail");

    let mutex_quic = dir.path().join("mutex_quic.yaml");
    std::fs::write(
        &mutex_quic,
        r#"
inbounds:
  - name: local
    type: socks5
    listen: '127.0.0.1:18080'
outbounds:
  - name: LAB
    type: direct-lab
    quic-crypto-split:
      enable: true
      position: sni-mid
    quic-crypto-bongus-frame: true
route:
  - MATCH,LAB
"#,
    )?;
    let status = Command::new(env!("CARGO_BIN_EXE_calibox-core"))
        .args(["--check", "-c"])
        .arg(&mutex_quic)
        .status()
        .await?;
    ensure!(
        !status.success(),
        "expected quic-crypto-split + quic-crypto-bogus-frame to fail"
    );
    Ok(())
}

#[tokio::test]
async fn direct_lab_rewrites_sni_before_splitting_clienthello_on_wire() -> Result<()> {
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let client_cfg = Arc::new(
        ClientConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])?
            .with_root_certificates(RootCertStore::empty())
            .with_no_client_auth(),
    );

    // Helper: run calibox-core with given direct-lab YAML options, capture wire bytes sent to target.
    async fn capture_client_hello(
        client_cfg: Arc<ClientConfig>,
        lab_yaml: &str,
    ) -> Result<Vec<u8>> {
        let socks_l = TcpListener::bind("127.0.0.1:0").await?;
        let api_l = TcpListener::bind("127.0.0.1:0").await?;
        let target_l = TcpListener::bind("127.0.0.1:0").await?;
        let socks_addr = socks_l.local_addr()?;
        let api_addr = api_l.local_addr()?;
        let target_port = target_l.local_addr()?.port();
        drop((socks_l, api_l));

        let capture_task = tokio::spawn(async move {
            let (mut s, _) = target_l.accept().await?;
            let mut buf = Vec::new();
            let mut tmp = [0u8; 2048];
            let deadline = tokio::time::Instant::now() + Duration::from_millis(500);
            while tokio::time::Instant::now() < deadline {
                match timeout(Duration::from_millis(100), s.read(&mut tmp)).await {
                    Ok(Ok(0)) => break,
                    Ok(Ok(n)) => buf.extend_from_slice(&tmp[..n]),
                    Ok(Err(_)) | Err(_) => {
                        if !buf.is_empty() {
                            break;
                        }
                    }
                }
            }
            Ok::<Vec<u8>, anyhow::Error>(buf)
        });

        let dir = tempfile::tempdir()?;
        let config_path = dir.path().join("config.yaml");
        std::fs::write(
            &config_path,
            format!(
                r#"
api:
  enable: true
  listen: {api_addr}
dns:
  enable: false
inbounds:
  - name: local
    type: socks5
    listen: {socks_addr}
outbounds:
  - name: LAB
    type: direct-lab
{lab_yaml}
route:
  - MATCH,LAB
"#
            ),
        )?;

        let mut child = Command::new(env!("CARGO_BIN_EXE_calibox-core"))
            .arg("-c")
            .arg(&config_path)
            .kill_on_drop(true)
            .spawn()?;

        let res: Result<Vec<u8>> = timeout(WAIT, async {
            wait_for_api(api_addr).await?;
            let tcp = socks5_connect(socks_addr, "127.0.0.1", target_port).await?;
            let connector = TlsConnector::from(client_cfg);
            let client_task = tokio::spawn(async move {
                let _ = connector
                    .connect(ServerName::try_from("lab.example.com").unwrap(), tcp)
                    .await;
            });
            let captured = capture_task.await??;
            client_task.abort();
            Ok(captured)
        })
        .await?;

        let _ = child.kill().await;
        res
    }

    // 1. append-point + sni-mid split: >= 2 records and reassembled SNI ends with '.'
    let captured_append = capture_client_hello(
        client_cfg.clone(),
        "    tls-server-name:\n      type: append-point\n    tls-record-clienthello-split:\n      enable: true\n      position: sni-mid",
    )
    .await?;
    let mut pos = 0;
    let mut rec_count = 0;
    let mut reassembled = Vec::new();
    while pos + 5 <= captured_append.len() && captured_append[pos] == 0x16 {
        let len = u16::from_be_bytes([captured_append[pos + 3], captured_append[pos + 4]]) as usize;
        if pos + 5 + len > captured_append.len() {
            break;
        }
        reassembled.extend_from_slice(&captured_append[pos + 5..pos + 5 + len]);
        rec_count += 1;
        pos += 5 + len;
    }
    ensure!(rec_count >= 2, "expected >= 2 split records, got {rec_count}");
    let layout = calibox_outbound::ClientHelloLayout::parse(&reassembled)
        .ok_or_else(|| anyhow::anyhow!("failed to parse reassembled ClientHello"))?;
    let sni_range = layout
        .sni_range
        .ok_or_else(|| anyhow::anyhow!("missing SNI after append-point"))?;
    ensure!(
        &reassembled[sni_range] == b"lab.example.com.",
        "expected trailing-dot SNI after rewrite+split"
    );

    // 2. remove only: rustls Acceptor parses ClientHello with server_name() == None
    let captured_remove = capture_client_hello(
        client_cfg,
        "    tls-server-name:\n      type: remove",
    )
    .await?;
    let mut acceptor = rustls::server::Acceptor::default();
    let mut cursor = std::io::Cursor::new(&captured_remove);
    acceptor.read_tls(&mut cursor)?;
    let accepted = acceptor
        .accept()
        .map_err(|(e, _)| e)?
        .ok_or_else(|| anyhow::anyhow!("incomplete ClientHello"))?;
    assert_eq!(accepted.client_hello().server_name(), None);
    Ok(())
}

fn build_quic_v1_initial(dcid: &[u8], reserved_bits: u8, pn: u64, payload: &[u8]) -> Vec<u8> {
    use aes::Aes128;
    use aes::cipher::{BlockEncrypt, KeyInit, generic_array::GenericArray};
    use aes_gcm::{AeadInPlace, Aes128Gcm, Nonce};
    use hkdf::Hkdf;
    use sha2::Sha256;

    const V1_SALT: [u8; 20] = [
        0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17, 0x9a, 0xe6, 0xa4, 0xc8, 0x0c,
        0xad, 0xcc, 0xbb, 0x7f, 0x0a,
    ];
    let expand = |h: &Hkdf<Sha256>, label: &[u8], out: &mut [u8]| {
        let mut info = Vec::new();
        info.extend_from_slice(&(out.len() as u16).to_be_bytes());
        info.push((6 + label.len()) as u8);
        info.extend_from_slice(b"tls13 ");
        info.extend_from_slice(label);
        info.push(0);
        h.expand(&info, out).unwrap();
    };
    let initial = Hkdf::<Sha256>::new(Some(&V1_SALT), dcid);
    let mut secret = [0u8; 32];
    expand(&initial, b"client in", &mut secret);
    let client = Hkdf::<Sha256>::from_prk(&secret).unwrap();
    let mut key = [0u8; 16];
    let mut iv = [0u8; 12];
    let mut hp_key = [0u8; 16];
    expand(&client, b"quic key", &mut key);
    expand(&client, b"quic iv", &mut iv);
    expand(&client, b"quic hp", &mut hp_key);

    let pn_len = 2usize;
    let first = 0xc0 | ((reserved_bits & 0x03) << 2) | ((pn_len as u8) - 1);
    let payload_len = pn_len + payload.len() + 16;
    let mut header = Vec::new();
    header.push(first);
    header.extend_from_slice(&1u32.to_be_bytes());
    header.push(dcid.len() as u8);
    header.extend_from_slice(dcid);
    header.push(0);
    header.push(0);
    header.push(0x40 | ((payload_len >> 8) as u8));
    header.push((payload_len & 0xff) as u8);
    let pn_offset = header.len();
    header.extend_from_slice(&(pn as u16).to_be_bytes());

    let mut nonce = iv;
    let pn8 = pn.to_be_bytes();
    for i in 0..8 {
        nonce[4 + i] ^= pn8[i];
    }
    let mut buf = payload.to_vec();
    let aead = Aes128Gcm::new_from_slice(&key).unwrap();
    let tag = aead
        .encrypt_in_place_detached(Nonce::from_slice(&nonce), &header, &mut buf)
        .unwrap();

    let mut pkt = Vec::with_capacity(header.len() + buf.len() + 16);
    pkt.extend_from_slice(&header);
    pkt.extend_from_slice(&buf);
    pkt.extend_from_slice(&tag);

    let hp = Aes128::new_from_slice(&hp_key).unwrap();
    let mut mask = GenericArray::clone_from_slice(&pkt[pn_offset + 4..pn_offset + 20]);
    hp.encrypt_block(&mut mask);
    pkt[0] ^= mask[0] & 0x0f;
    for i in 0..pn_len {
        pkt[pn_offset + i] ^= mask[1 + i];
    }
    pkt
}

#[tokio::test]
async fn direct_lab_rewrites_quic_initial_reserved_bits_via_socks5_udp() -> Result<()> {
    let socks_l = TcpListener::bind("127.0.0.1:0").await?;
    let api_l = TcpListener::bind("127.0.0.1:0").await?;
    let socks_addr = socks_l.local_addr()?;
    let api_addr = api_l.local_addr()?;
    drop((socks_l, api_l));

    let target = tokio::net::UdpSocket::bind("127.0.0.1:0").await?;
    let target_port = target.local_addr()?.port();

    let dir = tempfile::tempdir()?;
    let config_path = dir.path().join("config.yaml");
    std::fs::write(
        &config_path,
        format!(
            r#"
api:
  enable: true
  listen: {api_addr}
dns:
  enable: false
inbounds:
  - name: local
    type: socks5
    listen: {socks_addr}
outbounds:
  - name: LAB
    type: direct-lab
    quic-reserved-bits: 11
route:
  - MATCH,LAB
"#
        ),
    )?;

    let mut child = Command::new(env!("CARGO_BIN_EXE_calibox-core"))
        .arg("-c")
        .arg(&config_path)
        .kill_on_drop(true)
        .spawn()?;

    let res: Result<()> = timeout(WAIT, async {
        wait_for_api(api_addr).await?;

        // Establish SOCKS5 UDP ASSOCIATE.
        let mut ctl = TcpStream::connect(socks_addr).await?;
        ctl.write_all(&[0x05, 0x01, 0x00]).await?;
        let mut auth = [0u8; 2];
        ctl.read_exact(&mut auth).await?;
        ensure!(auth == [0x05, 0x00]);
        ctl.write_all(&[0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
            .await?;
        let mut resp = [0u8; 10];
        ctl.read_exact(&mut resp).await?;
        ensure!(resp[0] == 0x05 && resp[1] == 0x00);
        let relay_ip = std::net::Ipv4Addr::new(resp[4], resp[5], resp[6], resp[7]);
        let relay_port = u16::from_be_bytes([resp[8], resp[9]]);
        let relay_addr = SocketAddr::from((relay_ip, relay_port));

        let client_udp = tokio::net::UdpSocket::bind("127.0.0.1:0").await?;
        let dcid = [0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f, 0x10, 0x11];
        let payload = [0x06, 0x00, 0x05, b'h', b'e', b'l', b'l', b'o', 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
        let initial = build_quic_v1_initial(&dcid, 0b00, 9, &payload);

        let mut frame = vec![0x00, 0x00, 0x00, 0x01, 127, 0, 0, 1];
        frame.extend_from_slice(&target_port.to_be_bytes());
        frame.extend_from_slice(&initial);
        client_udp.send_to(&frame, relay_addr).await?;

        let mut rx_buf = [0u8; 2048];
        let (n, src) = target.recv_from(&mut rx_buf).await?;
        let (bits, decoded) = calibox_outbound::inspect_quic_initial_header(&rx_buf[..n])
            .ok_or_else(|| anyhow::anyhow!("target failed to verify rewritten QUIC Initial"))?;
        assert_eq!(bits, 0b11);
        assert_eq!(decoded, payload);

        target.send_to(b"PONG", src).await?;
        let (rn, _) = client_udp.recv_from(&mut rx_buf).await?;
        ensure!(&rx_buf[10..rn] == b"PONG", "unexpected UDP reply");
        Ok(())
    })
    .await?;

    let _ = child.kill().await;
    res
}

#[tokio::test]
async fn direct_lab_applies_combined_quic_frame_transforms_via_socks5_udp() -> Result<()> {
    let socks_l = TcpListener::bind("127.0.0.1:0").await?;
    let api_l = TcpListener::bind("127.0.0.1:0").await?;
    let socks_addr = socks_l.local_addr()?;
    let api_addr = api_l.local_addr()?;
    drop((socks_l, api_l));

    let target = tokio::net::UdpSocket::bind("127.0.0.1:0").await?;
    let target_port = target.local_addr()?.port();

    let dir = tempfile::tempdir()?;
    let config_path = dir.path().join("config.yaml");
    std::fs::write(
        &config_path,
        format!(
            r#"
api:
  enable: true
  listen: {api_addr}
dns:
  enable: false
inbounds:
  - name: local
    type: socks5
    listen: {socks_addr}
outbounds:
  - name: LAB
    type: direct-lab
    quic-reserved-bits: 11
    quic-ack-perfix: true
    quic-dualsni: true
    quic-sni-punycode-hex: true
    quic-crypto-split:
      enable: true
      position: sni-mid
route:
  - MATCH,LAB
"#
        ),
    )?;

    let mut child = Command::new(env!("CARGO_BIN_EXE_calibox-core"))
        .arg("-c")
        .arg(&config_path)
        .kill_on_drop(true)
        .spawn()?;

    let res: Result<()> = timeout(WAIT, async {
        wait_for_api(api_addr).await?;

        let mut ctl = TcpStream::connect(socks_addr).await?;
        ctl.write_all(&[0x05, 0x01, 0x00]).await?;
        let mut auth = [0u8; 2];
        ctl.read_exact(&mut auth).await?;
        ctl.write_all(&[0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
            .await?;
        let mut resp = [0u8; 10];
        ctl.read_exact(&mut resp).await?;
        let relay_ip = std::net::Ipv4Addr::new(resp[4], resp[5], resp[6], resp[7]);
        let relay_port = u16::from_be_bytes([resp[8], resp[9]]);
        let relay_addr = SocketAddr::from((relay_ip, relay_port));

        // Build a synthetic TLS ClientHello with SNI=cloudflare.com inside a 1200B QUIC Initial.
        let host = b"cloudflare.com";
        let entry_len = 1 + 2 + host.len();
        let ext_len = 2 + entry_len;
        let mut exts = Vec::new();
        exts.extend_from_slice(&0x0000u16.to_be_bytes());
        exts.extend_from_slice(&(ext_len as u16).to_be_bytes());
        exts.extend_from_slice(&(entry_len as u16).to_be_bytes());
        exts.push(0x00);
        exts.extend_from_slice(&(host.len() as u16).to_be_bytes());
        exts.extend_from_slice(host);

        let mut body = Vec::new();
        body.extend_from_slice(&[0x03, 0x03]);
        body.extend_from_slice(&[0x11; 32]);
        body.push(0);
        body.extend_from_slice(&2u16.to_be_bytes());
        body.extend_from_slice(&[0x13, 0x01]);
        body.extend_from_slice(&[0x01, 0x00]);
        body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
        body.extend_from_slice(&exts);

        let mut ch = vec![0x01];
        ch.extend_from_slice(&(body.len() as u32).to_be_bytes()[1..4]);
        ch.extend_from_slice(&body);

        let mut payload = vec![0x06, 0x00];
        payload.extend_from_slice(&((ch.len() as u16) | 0x4000).to_be_bytes());
        payload.extend_from_slice(&ch);
        payload.resize(1170, 0x00);

        let dcid = [0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08];
        let initial = build_quic_v1_initial(&dcid, 0b00, 3, &payload);

        let client_udp = tokio::net::UdpSocket::bind("127.0.0.1:0").await?;
        let mut frame = vec![0x00, 0x00, 0x00, 0x01, 127, 0, 0, 1];
        frame.extend_from_slice(&target_port.to_be_bytes());
        frame.extend_from_slice(&initial);
        client_udp.send_to(&frame, relay_addr).await?;

        let mut rx_buf = [0u8; 4096];
        let (n, _) = target.recv_from(&mut rx_buf).await?;
        let (bits, pt) = calibox_outbound::inspect_quic_initial_header(&rx_buf[..n])
            .ok_or_else(|| anyhow::anyhow!("target failed to verify transformed QUIC Initial"))?;
        assert_eq!(bits, 0b11);
        assert_eq!(pt[0], 0x02); // ACK prefix frame first
        let encoded_sni = b"xn--636c6f7564666c6172652e636f6d";
        ensure!(
            pt.windows(b"cloudflare.com".len()).all(|w| w != b"cloudflare.com"),
            "plaintext SNI should not appear after dualsni + punycode-hex"
        );
        // The second ClientHello is split at sni-mid, so the encoded SNI spans two CRYPTO frames.
        let half1 = &encoded_sni[..encoded_sni.len() / 2];
        let half2 = &encoded_sni[encoded_sni.len() / 2..];
        ensure!(
            pt.windows(half1.len()).any(|w| w == half1)
                && pt.windows(half2.len()).any(|w| w == half2),
            "expected punycode-hex SNI split across CRYPTO frames"
        );
        Ok(())
    })
    .await?;

    let _ = child.kill().await;
    res
}

#[tokio::test]
async fn direct_lab_applies_http_evasion_and_tcp_split_against_local_server() -> Result<()> {
    async fn capture_http_request(lab_yaml: &str, request: &[u8]) -> Result<Vec<u8>> {
        let socks_l = TcpListener::bind("127.0.0.1:0").await?;
        let api_l = TcpListener::bind("127.0.0.1:0").await?;
        let target_l = TcpListener::bind("127.0.0.1:0").await?;
        let socks_addr = socks_l.local_addr()?;
        let api_addr = api_l.local_addr()?;
        let target_port = target_l.local_addr()?.port();
        drop((socks_l, api_l));

        let server_task = tokio::spawn(async move {
            let (mut s, _) = target_l.accept().await?;
            let mut captured = Vec::new();
            let mut tmp = [0u8; 2048];
            let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
            while tokio::time::Instant::now() < deadline {
                match timeout(Duration::from_millis(150), s.read(&mut tmp)).await {
                    Ok(Ok(0)) => break,
                    Ok(Ok(n)) => {
                        captured.extend_from_slice(&tmp[..n]);
                        if captured.windows(4).any(|w| w == b"\r\n\r\n")
                            || captured.windows(2).any(|w| w == b"\n\n")
                        {
                            break;
                        }
                    }
                    Ok(Err(_)) | Err(_) => {
                        if !captured.is_empty() {
                            break;
                        }
                    }
                }
            }
            s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nOK")
                .await?;
            let _ = s.shutdown().await;
            Ok::<Vec<u8>, anyhow::Error>(captured)
        });

        let dir = tempfile::tempdir()?;
        let config_path = dir.path().join("config.yaml");
        std::fs::write(
            &config_path,
            format!(
                r#"
api:
  enable: true
  listen: {api_addr}
dns:
  enable: false
inbounds:
  - name: local
    type: socks5
    listen: {socks_addr}
outbounds:
  - name: LAB
    type: direct-lab
{lab_yaml}
route:
  - MATCH,LAB
"#
            ),
        )?;

        let mut child = Command::new(env!("CARGO_BIN_EXE_calibox-core"))
            .arg("-c")
            .arg(&config_path)
            .kill_on_drop(true)
            .spawn()?;

        let res: Result<Vec<u8>> = timeout(WAIT, async {
            wait_for_api(api_addr).await?;
            let mut tcp = socks5_connect(socks_addr, "127.0.0.1", target_port).await?;
            tcp.write_all(request).await?;
            let mut resp = Vec::new();
            tcp.read_to_end(&mut resp).await?;
            ensure!(
                resp.ends_with(b"OK"),
                "expected 200 OK response from local HTTP server"
            );
            server_task.await?
        })
        .await?;

        let _ = child.kill().await;
        res
    }

    let req = b"GET /check HTTP/1.1\r\nHost: blocked.example.org\r\n\r\n";

    // 1. http-crlf-prefix + http-host-evasion (absolute-uri-decoy) + tcp-split
    let wire_decoy = capture_http_request(
        "    http-crlf-prefix: true\n    http-host-evasion:\n      mode: absolute-uri-decoy\n      decoy-host: safe.example.com\n    tcp-split:\n      position: host-mid\n      write-delay-ms: 5",
        req,
    )
    .await?;
    assert_eq!(
        wire_decoy,
        b"\r\nGET http://blocked.example.org/check HTTP/1.1\r\nHost: safe.example.com\r\n\r\n"
    );

    // 2. http-host-evasion (host-tab) + tcp-oob
    let wire_tab = capture_http_request(
        "    http-host-evasion:\n      mode: host-tab\n    tcp-oob: true",
        req,
    )
    .await?;
    assert_eq!(
        wire_tab,
        b"GET /check HTTP/1.1\r\nHost:\tblocked.example.org\t\r\n\r\n"
    );

    Ok(())
}

#[tokio::test]
async fn direct_lab_rejects_invalid_tcp_and_http_evasion_configs_on_check() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let cases = [
        (
            "bad_tcp_split_delay.yaml",
            "    tcp-split:\n      enable: true\n      write-delay-ms: 600",
        ),
        (
            "bad_tcp_split_pos.yaml",
            "    tcp-split:\n      position: invalid-pos",
        ),
        (
            "bad_tcp_oob_pos.yaml",
            "    tcp-oob:\n      position: 0",
        ),
        (
            "missing_http_mode.yaml",
            "    http-host-evasion:\n      enable: true",
        ),
        (
            "bad_http_mode.yaml",
            "    http-host-evasion:\n      mode: nope",
        ),
        (
            "bad_http_decoy.yaml",
            "    http-host-evasion:\n      mode: absolute-uri-decoy\n      decoy-host: ''",
        ),
    ];

    for (name, block) in cases {
        let path = dir.path().join(name);
        std::fs::write(
            &path,
            format!(
                r#"
inbounds:
  - name: local
    type: socks5
    listen: '127.0.0.1:18080'
outbounds:
  - name: LAB
    type: direct-lab
{block}
route:
  - MATCH,LAB
"#
            ),
        )?;
        let status = Command::new(env!("CARGO_BIN_EXE_calibox-core"))
            .args(["--check", "-c"])
            .arg(&path)
            .status()
            .await?;
        ensure!(!status.success(), "expected {name} to fail --check");
    }
    Ok(())
}

#[tokio::test]
async fn direct_lab_syn_bait_check_accepts_valid_and_rejects_tfo_mutex() -> Result<()> {
    let dir = tempfile::tempdir()?;

    let valid = dir.path().join("syn_bait_valid.yaml");
    std::fs::write(
        &valid,
        r#"
inbounds:
  - name: local
    type: socks5
    listen: '127.0.0.1:18080'
outbounds:
  - name: LAB
    type: direct-lab
    syn-bait: true
route:
  - MATCH,LAB
"#,
    )?;
    let status = Command::new(env!("CARGO_BIN_EXE_calibox-core"))
        .args(["--check", "-c"])
        .arg(&valid)
        .status()
        .await?;
    ensure!(status.success(), "expected valid syn-bait: true config to pass --check");

    let mutex = dir.path().join("syn_bait_tfo_mutex.yaml");
    std::fs::write(
        &mutex,
        r#"
inbounds:
  - name: local
    type: socks5
    listen: '127.0.0.1:18080'
outbounds:
  - name: LAB
    type: direct-lab
    enable-tfo: true
    syn-bait: true
route:
  - MATCH,LAB
"#,
    )?;
    let status = Command::new(env!("CARGO_BIN_EXE_calibox-core"))
        .args(["--check", "-c"])
        .arg(&mutex)
        .status()
        .await?;
    ensure!(
        !status.success(),
        "expected syn-bait: true + enable-tfo: true to fail --check"
    );
    Ok(())
}
