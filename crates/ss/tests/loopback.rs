use std::{net::SocketAddr, sync::Arc, time::Duration};

use anyhow::{Result, bail, ensure};
use async_trait::async_trait;
use base64::{Engine, engine::general_purpose::STANDARD};
use calibox_ss::{Inbound, PluginOpts, Proxy, UdpOverTcp, outbound, prepare, validate};
use calibox_transport::{
    Flow, Handler, Stream,
    udp::{Association, Datagram},
};
use rand::Rng;
use rustls::{
    ServerConfig as TlsServerConfig,
    pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject},
};
use serde_json::json;
use shadowsocks::{
    ProxyClientStream, ProxySocket, ServerConfig,
    config::ServerType,
    context::Context,
    relay::{
        Address,
        udprelay::{options::UdpSocketControlData, proxy_socket::UdpSocketType},
    },
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream, UdpSocket},
    time::timeout,
};
use tokio_rustls::TlsAcceptor;

const LOCAL: &str = "127.0.0.1:0";
const CASES: [(&str, &str, usize); 6] = [
    ("ss", "aes-128-gcm", 16),
    ("ss", "aes-256-gcm", 32),
    ("ss", "chacha20-ietf-poly1305", 32),
    ("ss2022", "2022-blake3-aes-128-gcm", 16),
    ("ss2022", "2022-blake3-aes-256-gcm", 32),
    ("ss2022", "2022-blake3-chacha20-poly1305", 32),
];

fn key(len: usize) -> String {
    let mut bytes = vec![0; len];
    rand::rng().fill(bytes.as_mut_slice());
    STANDARD.encode(bytes)
}

fn flow(host: &str, port: u16) -> Flow {
    Flow {
        user: None,
        inbound: "test".into(),
        host: host.into(),
        port,
        source: LOCAL.parse().unwrap(),
    }
}

fn configs(cipher: &str, len: usize) -> (Inbound, Proxy) {
    let password = key(len);
    let inbound = Inbound {
        cipher: cipher.into(),
        password: password.clone(),
        udp: true,
        tfo: false,
        plugin: None,
        plugin_opts: None,
    };
    let proxy = Proxy {
        server: "127.0.0.1".into(),
        port: 9000,
        cipher: cipher.into(),
        password,
        udp: true,
        tfo: false,
        plugin: None,
        plugin_opts: None,
        udp_over_tcp: UdpOverTcp::Disabled,
        udp_over_tcp_version: None,
    };
    (inbound, proxy)
}

// Bind before constructing the client. A probe alone cannot reserve the
// same port for both TCP and UDP while other tests are opening sockets.
async fn bind_server(
    kind: &str,
    inbound: Inbound,
    proxy: &mut Proxy,
) -> Result<(SocketAddr, impl Future<Output = Result<()>> + use<>)> {
    for _ in 0..8 {
        // For TCP-only tests hold UDP throughout prepare to prove it stays unused.
        let reserved = (!inbound.udp)
            .then(|| std::net::UdpSocket::bind(LOCAL))
            .transpose()?;
        let addr = match &reserved {
            Some(socket) => socket.local_addr()?,
            None => std::net::TcpListener::bind(LOCAL)?.local_addr()?,
        };
        match prepare(
            addr,
            "ss-in".into(),
            kind,
            inbound.clone(),
            Arc::new(Direct),
        )
        .await
        {
            Ok(server) => {
                proxy.port = addr.port();
                return Ok((addr, server));
            }
            Err(err)
                if err
                    .downcast_ref::<std::io::Error>()
                    .is_some_and(|e| e.kind() == std::io::ErrorKind::AddrInUse) =>
            {
                continue;
            }
            Err(err) => return Err(err),
        }
    }
    bail!("no free TCP/UDP loopback port")
}

fn self_signed_pem(domain: &str) -> Result<(String, String)> {
    let cert = rcgen::generate_simple_self_signed(vec![domain.to_owned()])?;
    Ok((cert.cert.pem(), cert.key_pair.serialize_pem()))
}

#[test]
fn strict_config() -> Result<()> {
    let password = key(16);
    let mut config = json!({"cipher": "aes-128-gcm", "password": password});
    let parsed_in = serde_json::from_value::<Inbound>(config.clone())?;
    assert!(parsed_in.udp);
    assert!(!parsed_in.tfo);
    config["server"] = json!("127.0.0.1");
    config["port"] = json!(9000);
    assert!(serde_json::from_value::<Inbound>(config.clone()).is_err());
    let parsed_proxy = serde_json::from_value::<Proxy>(config.clone())?;
    assert!(parsed_proxy.udp);
    assert!(!parsed_proxy.tfo);
    config["method"] = json!("aes-128-gcm");
    assert!(serde_json::from_value::<Proxy>(config).is_err());

    // Extended options: tfo, plugin, plugin-opts, udp-over-tcp
    let ss2022_key = key(32);
    let valid_proxy = json!({
        "server": "127.0.0.1",
        "port": 9000,
        "cipher": "2022-blake3-aes-256-gcm",
        "password": ss2022_key,
        "tfo": true,
        "plugin": "obfs",
        "plugin-opts": {"mode": "tls", "host": "example.com"},
        "udp-over-tcp": {"enabled": true, "version": 2}
    });
    assert!(outbound("ss2022", serde_json::from_value(valid_proxy)?).is_ok());

    let bad_uot = json!({
        "server": "127.0.0.1",
        "port": 9000,
        "cipher": "2022-blake3-aes-256-gcm",
        "password": key(32),
        "udp-over-tcp": {"enabled": true, "version": 3}
    });
    assert!(outbound("ss2022", serde_json::from_value(bad_uot)?).is_err());

    let opts_without_plugin = json!({
        "cipher": "aes-128-gcm",
        "password": key(16),
        "plugin-opts": "obfs=http"
    });
    assert!(validate("ss", &serde_json::from_value(opts_without_plugin)?).is_err());

    for (kind, cipher, len) in CASES {
        let (mut inbound, mut proxy) = configs(cipher, len);
        validate(kind, &inbound)?;
        let other = if kind == "ss" { "ss2022" } else { "ss" };
        assert!(validate(other, &inbound).is_err());
        assert!(outbound(other, proxy.clone()).is_err());
        assert!(validate("shadowsocks", &inbound).is_err());
        for alias in [
            "chacha20-poly1305",
            "AES-128-GCM",
            "none",
            "2022-aes-128-gcm",
        ] {
            inbound.cipher = alias.into();
            assert!(validate(kind, &inbound).is_err());
        }
        inbound.cipher = cipher.into();
        inbound.password.clear();
        assert!(validate(kind, &inbound).is_err());
        if kind == "ss2022" {
            for bad in [
                key(len - 1),
                format!("{}:{}", key(len), key(len)),
                format!("!{}", key(len)),
            ] {
                inbound.password.clone_from(&bad);
                let error = validate(kind, &inbound).unwrap_err();
                assert!(!format!("{error:?}").contains(&bad));
            }
        }
        proxy.port = 0;
        assert!(outbound(kind, proxy).is_err());
    }
    Ok(())
}

struct Direct;
struct Peer(UdpSocket);

#[async_trait]
impl Datagram for Peer {
    async fn send(&mut self, packet: Vec<u8>) -> Result<()> {
        self.0.send(&packet).await?;
        Ok(())
    }

    async fn recv(&mut self) -> Result<Vec<u8>> {
        let mut buf = vec![0; 65536];
        let n = self.0.recv(&mut buf).await?;
        buf.truncate(n);
        Ok(buf)
    }
}

#[async_trait]
impl Handler for Direct {
    async fn connect(&self, flow: Flow) -> Result<Stream> {
        ensure!(
            flow.host == "echo.test" && flow.inbound == "ss-in" && flow.source.ip().is_loopback()
        );
        Ok(Box::new(
            TcpStream::connect(("127.0.0.1", flow.port)).await?,
        ))
    }

    async fn exchange(&self, flow: Flow, data: Vec<u8>) -> Result<Vec<u8>> {
        ensure!(flow.host == "::1");
        Ok(data)
    }

    async fn associate(&self, flow: Flow) -> Result<Option<Association>> {
        ensure!(flow.inbound == "ss-in" && flow.source.ip().is_loopback());
        if flow.host == "::1" {
            return Ok(None);
        }
        ensure!(flow.host == "127.0.0.1");
        let socket = UdpSocket::bind(LOCAL).await?;
        socket.connect(("127.0.0.1", flow.port)).await?;
        Ok(Some(Box::new(Peer(socket))))
    }
}

async fn tcp_roundtrip(client: &dyn Handler) -> Result<()> {
    let dest = TcpListener::bind(LOCAL).await?;
    let port = dest.local_addr()?.port();
    let server = async {
        let (mut conn, _) = dest.accept().await?;
        conn.write_all(b"hello").await?;
        let mut buf = Vec::new();
        conn.read_to_end(&mut buf).await?;
        conn.write_all(&buf).await?;
        conn.shutdown().await?;
        Ok::<_, anyhow::Error>(())
    };
    let request = async {
        let mut conn = client.connect(flow("echo.test", port)).await?;
        let mut greeting = [0; 5];
        conn.read_exact(&mut greeting).await?;
        assert_eq!(&greeting, b"hello");
        let data = vec![23; 131073];
        conn.write_all(&data).await?;
        conn.shutdown().await?;
        let mut response = Vec::new();
        conn.read_to_end(&mut response).await?;
        ensure!(response == data);
        Ok(())
    };
    tokio::try_join!(server, request)?;
    Ok(())
}

async fn udp_roundtrip(client: &dyn Handler) -> Result<()> {
    let dest = UdpSocket::bind(LOCAL).await?;
    let mut session = client
        .associate(flow("127.0.0.1", dest.local_addr()?.port()))
        .await?
        .unwrap();
    assert!(session.send(vec![0; 65507]).await.is_err());
    let mut peer = None;
    for request in [b"first".to_vec(), Vec::new(), b"last".to_vec()] {
        session.send(request.clone()).await?;
        let mut buf = [0; 32];
        let (n, source) = dest.recv_from(&mut buf).await?;
        assert_eq!(&buf[..n], request);
        assert_eq!(*peer.get_or_insert(source), source);
        dest.send_to(&request, source).await?;
        dest.send_to(b"again", source).await?;
        assert_eq!(session.recv().await?, request);
        assert_eq!(session.recv().await?, b"again");
    }
    assert_eq!(
        client
            .exchange(flow("::1", 9000), b"fallback".to_vec())
            .await?,
        b"fallback"
    );
    Ok(())
}

async fn uot_roundtrip(client: &dyn Handler) -> Result<()> {
    let dest = UdpSocket::bind(LOCAL).await?;
    let mut session = client
        .associate(flow("127.0.0.1", dest.local_addr()?.port()))
        .await?
        .unwrap();
    let mut peer = None;
    for request in [b"uot-one".to_vec(), Vec::new(), b"uot-two".to_vec()] {
        session.send(request.clone()).await?;
        let mut buf = [0; 32];
        let (n, source) = dest.recv_from(&mut buf).await?;
        assert_eq!(&buf[..n], request);
        assert_eq!(*peer.get_or_insert(source), source);
        dest.send_to(&request, source).await?;
        dest.send_to(b"again", source).await?;
        assert_eq!(session.recv().await?, request);
        assert_eq!(session.recv().await?, b"again");
    }
    assert_eq!(
        client
            .exchange(flow("::1", 9000), b"uot-fallback".to_vec())
            .await?,
        b"uot-fallback"
    );
    Ok(())
}

#[tokio::test]
async fn all_ciphers() -> Result<()> {
    for (kind, cipher, len) in CASES {
        let (inbound, mut proxy) = configs(cipher, len);
        let (addr, server) = bind_server(kind, inbound, &mut proxy).await?;
        let client = outbound(kind, proxy)?;
        let check = async {
            let noise = UdpSocket::bind(LOCAL).await?;
            noise.send_to(&[0; 3], addr).await?;
            tcp_roundtrip(client.as_ref()).await?;
            udp_roundtrip(client.as_ref()).await
        };
        tokio::select! {
            biased;
            result = server => {
                result?;
                bail!("unexpected server exit")
            }
            result = timeout(Duration::from_secs(5), check) => {
                result.map_err(|_| anyhow::anyhow!("timeout for {cipher}"))??;
            }
        }
    }
    Ok(())
}

#[tokio::test]
async fn ss2022_via_dialer() -> Result<()> {
    struct Relay(SocketAddr);
    #[async_trait]
    impl Handler for Relay {
        async fn connect(&self, flow: Flow) -> Result<Stream> {
            ensure!(flow.host == "ss.invalid" && flow.port == self.0.port());
            Ok(Box::new(TcpStream::connect(self.0).await?))
        }

        async fn associate(&self, flow: Flow) -> Result<Option<Association>> {
            ensure!(flow.host == "ss.invalid" && flow.port == self.0.port());
            let socket = UdpSocket::bind(LOCAL).await?;
            socket.connect(self.0).await?;
            Ok(Some(Box::new(Peer(socket))))
        }
    }

    let (inbound, mut proxy) = configs("2022-blake3-aes-256-gcm", 32);
    let (addr, server) = bind_server("ss2022", inbound, &mut proxy).await?;
    proxy.server = "ss.invalid".into();
    let dialer = calibox_transport::Dialer::new(Arc::new(Relay(addr)));
    let client = calibox_ss::outbound_with_dialer("ss2022", proxy, Some(dialer))?;
    let check = async {
        tcp_roundtrip(client.as_ref()).await?;
        udp_roundtrip(client.as_ref()).await
    };
    tokio::select! {
        result = server => {
            result?;
            bail!("unexpected server exit")
        }
        result = timeout(Duration::from_secs(5), check) => result?,
    }
}

#[tokio::test]
async fn tfo_roundtrip() -> Result<()> {
    for (kind, cipher, len) in [
        ("ss", "aes-256-gcm", 32),
        ("ss2022", "2022-blake3-aes-256-gcm", 32),
    ] {
        let (mut inbound, mut proxy) = configs(cipher, len);
        inbound.tfo = true;
        proxy.tfo = true;
        let (_, server) = bind_server(kind, inbound, &mut proxy).await?;
        let client = outbound(kind, proxy)?;
        tokio::select! {
            biased;
            result = server => {
                result?;
                bail!("unexpected server exit")
            }
            result = timeout(Duration::from_secs(5), tcp_roundtrip(client.as_ref())) => {
                result??;
            }
        }
    }
    Ok(())
}

#[tokio::test]
async fn uot_v1_and_v2() -> Result<()> {
    for version in [1u8, 2u8] {
        let (inbound, mut proxy) = configs("2022-blake3-aes-256-gcm", 32);
        proxy.udp_over_tcp = UdpOverTcp::Version(version);
        let (_, server) = bind_server("ss2022", inbound, &mut proxy).await?;
        let client = outbound("ss2022", proxy)?;
        tokio::select! {
            biased;
            result = server => {
                result?;
                bail!("unexpected server exit")
            }
            result = timeout(Duration::from_secs(5), uot_roundtrip(client.as_ref())) => {
                result??;
            }
        }
    }
    Ok(())
}

#[tokio::test]
async fn obfs_http_and_tls() -> Result<()> {
    for (mode, use_string_opts) in [("http", true), ("tls", false)] {
        let (mut inbound, mut proxy) = configs("2022-blake3-aes-256-gcm", 32);
        let opts = if use_string_opts {
            PluginOpts::String(format!("obfs={mode};obfs-host=example.com"))
        } else {
            serde_json::from_value(json!({"mode": mode, "host": "example.com"}))?
        };
        inbound.plugin = Some("obfs".into());
        inbound.plugin_opts = Some(opts.clone());
        proxy.plugin = Some("obfs".into());
        proxy.plugin_opts = Some(opts);
        proxy.udp_over_tcp = UdpOverTcp::Bool(true);
        let (_, server) = bind_server("ss2022", inbound, &mut proxy).await?;
        let client = outbound("ss2022", proxy)?;
        let check = async {
            tcp_roundtrip(client.as_ref()).await?;
            uot_roundtrip(client.as_ref()).await
        };
        tokio::select! {
            biased;
            result = server => {
                result?;
                bail!("unexpected server exit")
            }
            result = timeout(Duration::from_secs(5), check) => {
                result??;
            }
        }
    }
    Ok(())
}

async fn tcp_bidirectional_roundtrip(client: &dyn Handler) -> Result<()> {
    let dest = TcpListener::bind(LOCAL).await?;
    let port = dest.local_addr()?.port();
    let payload_len = 131073;
    let server = async {
        let (mut conn, _) = dest.accept().await?;
        conn.write_all(b"hello").await?;
        let mut buf = vec![0; payload_len];
        conn.read_exact(&mut buf).await?;
        conn.write_all(&buf).await?;
        conn.flush().await?;
        Ok::<_, anyhow::Error>(())
    };
    let request = async {
        let mut conn = client.connect(flow("echo.test", port)).await?;
        let mut greeting = [0; 5];
        conn.read_exact(&mut greeting).await?;
        assert_eq!(&greeting, b"hello");
        let data = vec![23; payload_len];
        conn.write_all(&data).await?;
        conn.flush().await?;
        let mut response = vec![0; payload_len];
        conn.read_exact(&mut response).await?;
        ensure!(response == data);
        Ok(())
    };
    tokio::try_join!(server, request)?;
    Ok(())
}

#[tokio::test]
async fn v2ray_plugin_ws_and_wss() -> Result<()> {
    let (cert_pem, key_pem) = self_signed_pem("ws.example.test")?;
    for use_tls in [false, true] {
        let (mut inbound, mut proxy) = configs("2022-blake3-aes-256-gcm", 32);
        inbound.plugin = Some("v2ray-plugin".into());
        inbound.plugin_opts = Some(serde_json::from_value(if use_tls {
            json!({
                "mode": "websocket",
                "tls": true,
                "path": "/ss-ws",
                "certificate": cert_pem,
                "private-key": key_pem,
            })
        } else {
            json!({
                "mode": "websocket",
                "path": "/ss-ws",
            })
        })?);
        proxy.plugin = Some("v2ray-plugin".into());
        proxy.plugin_opts = Some(serde_json::from_value(if use_tls {
            json!({
                "mode": "websocket",
                "tls": true,
                "host": "ws.example.test",
                "path": "/ss-ws",
                "skip-cert-verify": true,
            })
        } else {
            json!({
                "mode": "websocket",
                "host": "ws.example.test",
                "path": "/ss-ws",
            })
        })?);
        proxy.udp_over_tcp = UdpOverTcp::Bool(true);
        let (_, server) = bind_server("ss2022", inbound, &mut proxy).await?;
        let client = outbound("ss2022", proxy)?;
        let check = async {
            tcp_bidirectional_roundtrip(client.as_ref()).await?;
            uot_roundtrip(client.as_ref()).await
        };
        tokio::select! {
            biased;
            result = server => {
                result?;
                bail!("unexpected server exit")
            }
            result = timeout(Duration::from_secs(5), check) => {
                result??;
            }
        }
    }
    Ok(())
}

#[tokio::test]
async fn shadow_tls_v2_and_v3() -> Result<()> {
    let (cert_pem, key_pem) = self_signed_pem("tls.example.test")?;
    let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(cert_pem.as_bytes())
        .collect::<std::result::Result<Vec<_>, _>>()?;
    let key = PrivateKeyDer::from_pem_slice(key_pem.as_bytes())?;
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let tls_cfg = TlsServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()?
        .with_no_client_auth()
        .with_single_cert(certs, key)?;
    let acceptor = TlsAcceptor::from(Arc::new(tls_cfg));
    let hs_listener = TcpListener::bind(LOCAL).await?;
    let hs_addr = hs_listener.local_addr()?;

    let hs_task = tokio::spawn(async move {
        while let Ok((stream, _)) = hs_listener.accept().await {
            let acceptor = acceptor.clone();
            tokio::spawn(async move {
                let Ok(mut tls) = acceptor.accept(stream).await else {
                    return;
                };
                let mut buf = [0u8; 1024];
                let _ = tls.read(&mut buf).await;
            });
        }
    });

    for version in [2u8, 3u8] {
        let (mut inbound, mut proxy) = configs("2022-blake3-aes-256-gcm", 32);
        inbound.plugin = Some("shadow-tls".into());
        inbound.plugin_opts = Some(serde_json::from_value(json!({
            "version": version,
            "password": "stls-test-password",
            "host": "tls.example.test",
            "handshake-server": hs_addr.to_string(),
        }))?);
        proxy.plugin = Some("shadow-tls".into());
        proxy.plugin_opts = Some(serde_json::from_value(json!({
            "version": version,
            "password": "stls-test-password",
            "host": "tls.example.test",
            "skip-cert-verify": true,
        }))?);
        proxy.udp_over_tcp = UdpOverTcp::Bool(true);
        let (_, server) = bind_server("ss2022", inbound, &mut proxy).await?;
        let client = outbound("ss2022", proxy)?;
        let check = async {
            tcp_roundtrip(client.as_ref()).await?;
            uot_roundtrip(client.as_ref()).await
        };
        tokio::select! {
            biased;
            result = server => {
                result?;
                bail!("unexpected server exit")
            }
            result = timeout(Duration::from_secs(5), check) => {
                result??;
            }
        }
    }
    hs_task.abort();
    Ok(())
}

#[cfg(unix)]
#[tokio::test]
async fn sip003_external_plugin() -> Result<()> {
    use std::os::unix::fs::PermissionsExt;

    let script_path = std::env::temp_dir().join(format!(
        "calibox-ss-sip003-test-{}.py",
        rand::random::<u64>()
    ));
    let script = r#"#!/usr/bin/env python3
import os, socket, threading

mode = os.environ.get("SS_PLUGIN_OPTIONS", "")
rhost, rport = os.environ["SS_REMOTE_HOST"], int(os.environ["SS_REMOTE_PORT"])
lhost, lport = os.environ["SS_LOCAL_HOST"], int(os.environ["SS_LOCAL_PORT"])

if "server" in mode:
    bind_addr, target_addr = (rhost, rport), (lhost, lport)
else:
    bind_addr, target_addr = (lhost, lport), (rhost, rport)

def pipe(src, dst):
    try:
        while True:
            data = src.recv(8192)
            if not data:
                break
            dst.sendall(data)
    except OSError:
        pass
    finally:
        try:
            dst.shutdown(socket.SHUT_WR)
        except OSError:
            pass

def handle(c):
    try:
        u = socket.create_connection(target_addr, timeout=5)
    except OSError:
        c.close()
        return
    t1 = threading.Thread(target=pipe, args=(c, u), daemon=True)
    t2 = threading.Thread(target=pipe, args=(u, c), daemon=True)
    t1.start(); t2.start()
    t1.join(); t2.join()
    c.close(); u.close()

srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
srv.bind(bind_addr)
srv.listen(64)
while True:
    c, _ = srv.accept()
    threading.Thread(target=handle, args=(c,), daemon=True).start()
"#;
    std::fs::write(&script_path, script)?;
    std::fs::set_permissions(&script_path, std::fs::Permissions::from_mode(0o755))?;

    let (mut inbound, mut proxy) = configs("2022-blake3-aes-256-gcm", 32);
    let prog = script_path.to_string_lossy().into_owned();
    inbound.plugin = Some(prog.clone());
    inbound.plugin_opts = Some(PluginOpts::String("server".into()));
    proxy.plugin = Some(prog);
    proxy.plugin_opts = Some(PluginOpts::String("client".into()));

    let (addr, server) = bind_server("ss2022", inbound, &mut proxy).await?;
    let client = outbound("ss2022", proxy)?;
    let check = async {
        // Client and server plugins start independently. Wait for the server's
        // public listener before the client plugin tries its first upstream dial.
        loop {
            match TcpStream::connect(addr).await {
                Ok(_) => break,
                Err(e) if e.kind() == std::io::ErrorKind::ConnectionRefused => {
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
                Err(e) => return Err(e.into()),
            }
        }
        tcp_roundtrip(client.as_ref()).await
    };
    let res = tokio::select! {
        biased;
        result = server => {
            result?;
            Err(anyhow::anyhow!("unexpected server exit"))
        }
        result = timeout(Duration::from_secs(5), check) => result?,
    };
    let _ = std::fs::remove_file(&script_path);
    res
}

#[tokio::test]
async fn shadowsocks_rust_client() -> Result<()> {
    for (kind, cipher, len) in CASES {
        let (inbound, mut proxy) = configs(cipher, len);
        let (addr, server) = bind_server(kind, inbound.clone(), &mut proxy).await?;
        let config = ServerConfig::new(addr, &inbound.password, cipher.parse().unwrap())?;
        let check = async {
            let context = Context::new_shared(ServerType::Local);
            let dest = TcpListener::bind(LOCAL).await?;
            let target = Address::DomainNameAddress("echo.test".into(), dest.local_addr()?.port());
            let mut client = ProxyClientStream::from_stream(
                context.clone(),
                TcpStream::connect(addr).await?,
                &config,
                target,
            );
            client.write_all(b"ping").await?;
            let (mut server, _) = dest.accept().await?;
            let mut data = [0; 4];
            server.read_exact(&mut data).await?;
            assert_eq!(&data, b"ping");
            server.write_all(b"pong").await?;
            client.read_exact(&mut data).await?;
            assert_eq!(&data, b"pong");

            let socket = UdpSocket::bind(LOCAL).await?;
            socket.connect(addr).await?;
            let udp = ProxySocket::from_socket(
                UdpSocketType::Client,
                context,
                &config,
                shadowsocks::net::UdpSocket::from(socket),
            );
            let target = Address::SocketAddress("[::1]:9000".parse()?);
            let mut ctrl = UdpSocketControlData::default();
            ctrl.client_session_id = rand::random();
            let mut buf = vec![0; 65536];
            for id in [1, 2] {
                ctrl.packet_id = id;
                udp.send_with_ctrl(&target, &ctrl, b"hello").await?;
                let (n, from, _, reply) = udp.recv_with_ctrl(&mut buf).await?;
                assert_eq!(from, target);
                assert_eq!(&buf[..n], b"hello");
                assert_eq!(reply.is_some(), kind == "ss2022");
                if let Some(reply) = reply {
                    assert_eq!(reply.client_session_id, ctrl.client_session_id);
                    assert_eq!(reply.packet_id, id);
                }
            }
            Ok::<_, anyhow::Error>(())
        };
        tokio::select! {
            biased;
            result = server => {
                result?;
                bail!("unexpected server exit")
            }
            result = timeout(Duration::from_secs(5), check) => result??,
        }
    }
    Ok(())
}

#[tokio::test]
async fn idle_association_releases_socket_and_restarts() -> Result<()> {
    let (inbound, mut proxy) = configs("2022-blake3-aes-256-gcm", 32);
    let (_, server) = bind_server("ss2022", inbound, &mut proxy).await?;
    let client = outbound("ss2022", proxy)?;
    let check = async {
        let dest = UdpSocket::bind(LOCAL).await?;
        let mut session = client
            .associate(flow("127.0.0.1", dest.local_addr()?.port()))
            .await?
            .unwrap();
        let mut buf = [0; 8];
        session.send(b"one".to_vec()).await?;
        let (_, source) = dest.recv_from(&mut buf).await?;
        dest.send_to(b"reply", source).await?;
        assert_eq!(session.recv().await?, b"reply");
        assert!(std::net::UdpSocket::bind(source).is_err());
        tokio::time::pause();
        // Let the paused runtime process the earlier idle timer before rebinding.
        tokio::time::sleep(Duration::from_secs(121)).await;
        tokio::time::resume();
        // Socket release can lag the virtual clock when other tests spawn processes.
        let _old_port = timeout(Duration::from_secs(1), async {
            loop {
                match std::net::UdpSocket::bind(source) {
                    Err(e) if e.kind() == std::io::ErrorKind::AddrInUse => {
                        tokio::time::sleep(Duration::from_millis(5)).await;
                    }
                    result => break result,
                }
            }
        })
        .await??;
        session.send(b"two".to_vec()).await?;
        let (_, source) = dest.recv_from(&mut buf).await?;
        dest.send_to(b"reopened", source).await?;
        assert_eq!(session.recv().await?, b"reopened");
        Ok::<_, anyhow::Error>(())
    };
    tokio::select! {
        biased;
        result = server => result,
        result = timeout(Duration::from_secs(140), check) => result?,
    }
}

#[tokio::test]
async fn tcp_only_and_invalid_targets() -> Result<()> {
    let (mut inbound, mut proxy) = configs("aes-256-gcm", 32);
    inbound.udp = false;
    proxy.udp = false;
    let (_, server) = bind_server("ss", inbound, &mut proxy).await?;
    let client = outbound("ss", proxy)?;
    assert!(client.associate(flow("::1", 53)).await.is_err());
    assert!(client.exchange(flow("::1", 53), vec![]).await.is_err());
    assert!(client.connect(flow(&"x".repeat(256), 80)).await.is_err());
    assert!(client.connect(flow("::1", 0)).await.is_err());
    tokio::select! {
        biased;
        result = server => result,
        result = timeout(Duration::from_secs(5), tcp_roundtrip(client.as_ref())) => result?,
    }
}
