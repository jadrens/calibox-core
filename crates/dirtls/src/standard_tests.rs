use crate::{Outbound, Server, encryption_tests::gen_mlkem_pair};
use anyhow::{Result, anyhow};
use base64::Engine as _;
use calibox_transport::{
    Flow, Handler, Stream,
    udp::{Association, Datagram},
};
use rcgen::{BasicConstraints, CertificateParams, IsCa, KeyPair, KeyUsagePurpose};
use serde_json::json;
use std::{sync::Arc, time::Duration};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt, duplex},
    net::TcpListener,
    sync::mpsc,
    time::timeout,
};

struct EchoDatagram(mpsc::Sender<Vec<u8>>, mpsc::Receiver<Vec<u8>>);

#[async_trait::async_trait]
impl Datagram for EchoDatagram {
    async fn send(&mut self, packet: Vec<u8>) -> Result<()> {
        self.0
            .send(packet)
            .await
            .map_err(|_| anyhow!("echo datagram closed"))
    }

    async fn recv(&mut self) -> Result<Vec<u8>> {
        self.1
            .recv()
            .await
            .ok_or_else(|| anyhow!("echo datagram closed"))
    }
}

struct EchoHandler;

#[async_trait::async_trait]
impl Handler for EchoHandler {
    async fn connect(&self, _flow: Flow) -> Result<Stream> {
        let (a, mut b) = duplex(32768);
        tokio::spawn(async move {
            let mut buf = [0u8; 4096];
            while let Ok(n) = b.read(&mut buf).await {
                if n == 0 {
                    break;
                }
                if b.write_all(&buf[..n]).await.is_err() {
                    break;
                }
            }
        });
        Ok(Box::new(a))
    }

    async fn associate(&self, _flow: Flow) -> Result<Option<Association>> {
        let (tx, rx) = mpsc::channel(16);
        Ok(Some(Box::new(EchoDatagram(tx, rx))))
    }
}

fn pem_lines(pem: &str) -> Vec<String> {
    pem.lines().map(str::to_owned).collect()
}

struct TestCa {
    cert: rcgen::Certificate,
    key: KeyPair,
    pem: String,
}

impl TestCa {
    fn new(cn: &str) -> Result<Self> {
        let key = KeyPair::generate()?;
        let mut params = CertificateParams::new(Vec::<String>::new())?;
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
        params
            .distinguished_name
            .push(rcgen::DnType::CommonName, cn);
        let cert = params.self_signed(&key)?;
        let pem = cert.pem();
        Ok(Self { cert, key, pem })
    }

    fn sign_leaf(&self, sans: Vec<String>) -> Result<(String, String)> {
        let leaf_key = KeyPair::generate()?;
        let params = CertificateParams::new(sans)?;
        let leaf = params.signed_by(&leaf_key, &self.cert, &self.key)?;
        Ok((leaf.pem(), leaf_key.serialize_pem()))
    }
}

fn build_ech_config_list(kem_id: u16, kdf_id: u16, aead_id: u16) -> Vec<u8> {
    let public_name = b"public.example";
    let mut contents = Vec::new();
    contents.push(1); // config_id
    contents.extend_from_slice(&kem_id.to_be_bytes());
    contents.extend_from_slice(&32u16.to_be_bytes());
    contents.extend_from_slice(&[0x42u8; 32]); // X25519 public key placeholder
    contents.extend_from_slice(&4u16.to_be_bytes()); // cipher_suites length
    contents.extend_from_slice(&kdf_id.to_be_bytes());
    contents.extend_from_slice(&aead_id.to_be_bytes());
    contents.push(64); // maximum_name_length
    contents.push(public_name.len() as u8);
    contents.extend_from_slice(public_name);
    contents.extend_from_slice(&0u16.to_be_bytes()); // extensions length

    let mut entry = Vec::new();
    entry.extend_from_slice(&0xfe0du16.to_be_bytes()); // ECHConfig version 18
    entry.extend_from_slice(&(contents.len() as u16).to_be_bytes());
    entry.extend_from_slice(&contents);

    let mut list = Vec::new();
    list.extend_from_slice(&(entry.len() as u16).to_be_bytes());
    list.extend_from_slice(&entry);
    list
}

fn test_flow(host: &str, port: u16) -> Flow {
    Flow {
        user: None,
        inbound: "test-in".into(),
        source: "127.0.0.1:40000".parse().unwrap(),
        host: host.into(),
        port,
        ingress: Default::default(),
    }
}

async fn roundtrip_tcp(outbound: &Outbound, msg: &[u8]) -> Result<()> {
    let mut stream = timeout(
        Duration::from_secs(5),
        outbound.connect(test_flow("echo.example", 80)),
    )
    .await??;
    stream.write_all(msg).await?;
    stream.flush().await?;
    let mut got = vec![0u8; msg.len()];
    timeout(Duration::from_secs(5), stream.read_exact(&mut got)).await??;
    assert_eq!(got, msg);
    stream.shutdown().await?;
    Ok(())
}

async fn roundtrip_udp(outbound: &Outbound, msg: &[u8]) -> Result<()> {
    let mut assoc = timeout(
        Duration::from_secs(5),
        outbound.associate(test_flow("udp.example", 5353)),
    )
    .await??
    .ok_or_else(|| anyhow!("expected UDP association"))?;
    assoc.send(msg.to_vec()).await?;
    let got = timeout(Duration::from_secs(5), assoc.recv()).await??;
    assert_eq!(got, msg);
    Ok(())
}

#[tokio::test]
async fn vless_plain_tls_multi_cert_sni_and_custom_alpn() -> Result<()> {
    let ca = TestCa::new("Test Server CA")?;
    let (cert_a, key_a) = ca.sign_leaf(vec!["alpha.example".into()])?;
    let (cert_b, key_b) = ca.sign_leaf(vec!["*.beta.example".into()])?;

    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let port = listener.local_addr()?.port();
    let uuid = uuid::Uuid::from_bytes(rand::random()).to_string();

    let server = Server::new(serde_json::from_value(json!({
        "users": [{ "uuid": uuid }],
        "transport": {
            "type": "tls",
            "config": {
                "alpn": ["h2", "http/1.1"],
                "certs": [
                    {
                        "cert": pem_lines(&cert_a),
                        "key": pem_lines(&key_a)
                    },
                    {
                        "cert": pem_lines(&cert_b),
                        "key": pem_lines(&key_b)
                    }
                ]
            }
        }
    }))?)?;

    let server_task = tokio::spawn(server.serve(listener, "in".into(), Arc::new(EchoHandler)));

    // First cert matched by exact SAN + custom ALPN h2.
    let out_a = Outbound::new(serde_json::from_value(json!({
        "server": "127.0.0.1",
        "port": port,
        "uuid": uuid,
        "transport": {
            "type": "tls",
            "config": {
                "server-name": "alpha.example",
                "alpn": ["h2"],
                "ca": pem_lines(&ca.pem)
            }
        }
    }))?)?;
    roundtrip_tcp(&out_a, b"hello-alpha-h2").await?;

    // Second cert matched by wildcard SAN + custom ALPN http/1.1.
    let out_b = Outbound::new(serde_json::from_value(json!({
        "server": "127.0.0.1",
        "port": port,
        "uuid": uuid,
        "transport": {
            "type": "tls",
            "config": {
                "server-name": "sub.beta.example",
                "alpn": ["http/1.1"],
                "ca": pem_lines(&ca.pem)
            }
        }
    }))?)?;
    roundtrip_tcp(&out_b, b"hello-wildcard-http11").await?;

    // Unlisted ALPN must fail the TLS handshake.
    let bad_alpn = Outbound::new(serde_json::from_value(json!({
        "server": "127.0.0.1",
        "port": port,
        "uuid": uuid,
        "transport": {
            "type": "tls",
            "config": {
                "server-name": "alpha.example",
                "alpn": ["spdy/3"],
                "ca": pem_lines(&ca.pem)
            }
        }
    }))?)?;
    assert!(roundtrip_tcp(&bad_alpn, b"fail").await.is_err());

    // Wrong SNI falls back to default cert (alpha.example) and fails cert verification.
    let bad_sni = Outbound::new(serde_json::from_value(json!({
        "server": "127.0.0.1",
        "port": port,
        "uuid": uuid,
        "transport": {
            "type": "tls",
            "config": {
                "server-name": "wrong.example",
                "ca": pem_lines(&ca.pem)
            }
        }
    }))?)?;
    assert!(roundtrip_tcp(&bad_sni, b"fail").await.is_err());

    server_task.abort();
    Ok(())
}

#[tokio::test]
async fn vless_mtls_pass_and_fail() -> Result<()> {
    let server_ca = TestCa::new("Server CA")?;
    let (srv_cert, srv_key) = server_ca.sign_leaf(vec!["mtls.example".into()])?;

    let client_ca = TestCa::new("Client CA")?;
    let (cli_cert, cli_key) = client_ca.sign_leaf(vec!["client.example".into()])?;

    let rogue_ca = TestCa::new("Rogue CA")?;
    let (rogue_cert, rogue_key) = rogue_ca.sign_leaf(vec!["rogue.example".into()])?;

    let dir = tempfile::tempdir()?;
    let ca_path = dir.path().join("server-ca.pem");
    let cli_cert_path = dir.path().join("client-cert.pem");
    let cli_key_path = dir.path().join("client-key.pem");
    std::fs::write(&ca_path, &server_ca.pem)?;
    std::fs::write(&cli_cert_path, &cli_cert)?;
    std::fs::write(&cli_key_path, &cli_key)?;

    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let port = listener.local_addr()?.port();
    let uuid = uuid::Uuid::from_bytes(rand::random()).to_string();

    let server = Server::new(serde_json::from_value(json!({
        "users": [{ "uuid": uuid }],
        "transport": {
            "type": "tls",
            "config": {
                "certs": [{
                    "cert": pem_lines(&srv_cert),
                    "key": pem_lines(&srv_key)
                }],
                "client-ca": pem_lines(&client_ca.pem)
            }
        }
    }))?)?;

    let server_task = tokio::spawn(server.serve(listener, "in".into(), Arc::new(EchoHandler)));

    // Valid mTLS client (using file paths).
    let valid = Outbound::new(serde_json::from_value(json!({
        "server": "127.0.0.1",
        "port": port,
        "uuid": uuid,
        "transport": {
            "type": "tls",
            "config": {
                "server-name": "mtls.example",
                "ca-file": ca_path,
                "client-cert-file": cli_cert_path,
                "client-key-file": cli_key_path
            }
        }
    }))?)?;
    roundtrip_tcp(&valid, b"hello-mtls-pass").await?;

    // Missing client certificate must fail mTLS.
    let no_cert = Outbound::new(serde_json::from_value(json!({
        "server": "127.0.0.1",
        "port": port,
        "uuid": uuid,
        "transport": {
            "type": "tls",
            "config": {
                "server-name": "mtls.example",
                "ca": pem_lines(&server_ca.pem)
            }
        }
    }))?)?;
    assert!(roundtrip_tcp(&no_cert, b"fail").await.is_err());

    // Untrusted client certificate must fail mTLS.
    let rogue = Outbound::new(serde_json::from_value(json!({
        "server": "127.0.0.1",
        "port": port,
        "uuid": uuid,
        "transport": {
            "type": "tls",
            "config": {
                "server-name": "mtls.example",
                "ca": pem_lines(&server_ca.pem),
                "client-cert": pem_lines(&rogue_cert),
                "client-key": pem_lines(&rogue_key)
            }
        }
    }))?)?;
    assert!(roundtrip_tcp(&rogue, b"fail").await.is_err());

    server_task.abort();
    Ok(())
}

#[test]
fn vless_outbound_ech_config_validation() -> Result<()> {
    let uuid = uuid::Uuid::from_bytes(rand::random()).to_string();
    // DHKEM(X25519, HKDF-SHA256)=0x0020, HKDF-SHA256=0x0001, AES-128-GCM=0x0001
    let raw_ech = build_ech_config_list(0x0020, 0x0001, 0x0001);
    let b64_ech = base64::engine::general_purpose::STANDARD.encode(&raw_ech);
    let spaced_ech = format!("  {}\n  {}  ", &b64_ech[..12], &b64_ech[12..]);

    let valid = Outbound::new(serde_json::from_value(json!({
        "server": "127.0.0.1",
        "port": 443,
        "uuid": uuid,
        "transport": {
            "type": "tls",
            "config": {
                "server-name": "ech.example",
                "ech-config": spaced_ech
            }
        }
    }))?);
    assert!(valid.is_ok());

    // Unsupported HPKE suite (KEM 0x9999).
    let unsupported_ech = base64::engine::general_purpose::STANDARD
        .encode(build_ech_config_list(0x9999, 0x0001, 0x0001));
    for bad in [
        "".to_owned(),
        "   \n\t ".to_owned(),
        "not-base64!!!".to_owned(),
        base64::engine::general_purpose::STANDARD.encode([1u8, 2, 3]),
        unsupported_ech,
    ] {
        let res = Outbound::new(serde_json::from_value(json!({
            "server": "127.0.0.1",
            "port": 443,
            "uuid": uuid,
            "transport": {
                "type": "tls",
                "config": {
                    "server-name": "ech.example",
                    "ech-config": bad
                }
            }
        }))?);
        assert!(res.is_err());
    }
    Ok(())
}

#[tokio::test]
async fn vless_ws_custom_path_headers_early_data_tcp_and_xudp() -> Result<()> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let port = listener.local_addr()?.port();
    let uuid = uuid::Uuid::from_bytes(rand::random()).to_string();

    let server = Server::new(serde_json::from_value(json!({
        "users": [{ "uuid": uuid }],
        "transport": {
            "type": "ws",
            "config": {
                "path": "/vless-ws",
                "headers": {
                    "Host": "ws.example",
                    "X-Token": "secret"
                }
            }
        }
    }))?)?;

    let server_task = tokio::spawn(server.serve(listener, "in".into(), Arc::new(EchoHandler)));

    // Full VLESS request header fits inside max-early-data (Sec-WebSocket-Protocol).
    let out_full_ed = Outbound::new(serde_json::from_value(json!({
        "server": "127.0.0.1",
        "port": port,
        "uuid": uuid,
        "transport": {
            "type": "ws",
            "config": {
                "path": "/vless-ws?ed=2048",
                "headers": {
                    "Host": "ws.example",
                    "X-Token": "secret"
                },
                "max-early-data": 2048
            }
        }
    }))?)?;
    roundtrip_tcp(&out_full_ed, b"hello-ws-early-data").await?;
    roundtrip_udp(&out_full_ed, b"hello-ws-xudp-source").await?;

    // Small max-early-data (8 bytes) splits VLESS header across upgrade header and binary frame.
    let out_split_ed = Outbound::new(serde_json::from_value(json!({
        "server": "127.0.0.1",
        "port": port,
        "uuid": uuid,
        "xudp-reuse-mode": "multi-session",
        "xudp-max-sessions": 4,
        "transport": {
            "type": "ws",
            "config": {
                "path": "/vless-ws",
                "headers": {
                    "Host": "ws.example",
                    "X-Token": "secret"
                },
                "max-early-data": 8
            }
        }
    }))?)?;
    roundtrip_tcp(&out_split_ed, b"hello-ws-split-early-data").await?;
    roundtrip_udp(&out_split_ed, b"hello-ws-xudp-multi").await?;

    // Wrong path must be rejected.
    let wrong_path = Outbound::new(serde_json::from_value(json!({
        "server": "127.0.0.1",
        "port": port,
        "uuid": uuid,
        "transport": {
            "type": "ws",
            "config": {
                "path": "/other",
                "headers": {
                    "Host": "ws.example",
                    "X-Token": "secret"
                }
            }
        }
    }))?)?;
    assert!(roundtrip_tcp(&wrong_path, b"fail").await.is_err());

    // Wrong Host header must be rejected.
    let wrong_host = Outbound::new(serde_json::from_value(json!({
        "server": "127.0.0.1",
        "port": port,
        "uuid": uuid,
        "transport": {
            "type": "ws",
            "config": {
                "path": "/vless-ws",
                "headers": {
                    "Host": "evil.example",
                    "X-Token": "secret"
                }
            }
        }
    }))?)?;
    assert!(roundtrip_tcp(&wrong_host, b"fail").await.is_err());

    server_task.abort();
    Ok(())
}

#[tokio::test]
async fn vless_wss_pq_encryption_tcp_and_xudp() -> Result<()> {
    let ca = TestCa::new("WSS CA")?;
    let (cert, key) = ca.sign_leaf(vec!["wss.example".into()])?;
    let (m_sk, m_pk) = gen_mlkem_pair();
    let enc = format!("mlkem768x25519plus.random.0rtt.100-35-50.{m_pk}");
    let dec = format!("mlkem768x25519plus.random.600s.100-35-50.{m_sk}");

    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let port = listener.local_addr()?.port();
    let uuid = uuid::Uuid::from_bytes(rand::random()).to_string();

    let server = Server::new(serde_json::from_value(json!({
        "users": [{ "uuid": uuid }],
        "decryption": dec,
        "transport": {
            "type": "wss",
            "config": {
                "path": "/pq-wss",
                "early-data-header-name": "X-Early-Data",
                "tls": {
                    "certs": [{
                        "cert": pem_lines(&cert),
                        "key": pem_lines(&key)
                    }]
                }
            }
        }
    }))?)?;

    let server_task = tokio::spawn(server.serve(listener, "in".into(), Arc::new(EchoHandler)));

    let outbound = Outbound::new(serde_json::from_value(json!({
        "server": "127.0.0.1",
        "port": port,
        "uuid": uuid,
        "encryption": enc,
        "transport": {
            "type": "wss",
            "config": {
                "path": "/pq-wss",
                "max-early-data": 2048,
                "early-data-header-name": "X-Early-Data",
                "tls": {
                    "server-name": "wss.example",
                    "ca": pem_lines(&ca.pem)
                }
            }
        }
    }))?)?;

    // 1-RTT then 0-RTT TCP flows over WSS + PQ encryption.
    roundtrip_tcp(&outbound, b"wss-pq-tcp-1rtt").await?;
    roundtrip_tcp(&outbound, b"wss-pq-tcp-0rtt").await?;
    roundtrip_udp(&outbound, b"wss-pq-xudp").await?;

    server_task.abort();
    Ok(())
}

#[test]
fn strict_validation_rejects_mixed_or_invalid_configs() -> Result<()> {
    let ca = TestCa::new("Validation CA")?;
    let (cert_a, key_a) = ca.sign_leaf(vec!["dup.example".into()])?;
    let (cert_b, key_b) = ca.sign_leaf(vec!["dup.example".into()])?;
    let uuid = uuid::Uuid::from_bytes([7u8; 16]).to_string();
    let priv_b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode([5u8; 32]);
    let pub_b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(
        x25519_dalek::PublicKey::from(&x25519_dalek::StaticSecret::from([5u8; 32])).to_bytes(),
    );

    // Outbound semantic rejections.
    let bad_proxies = [
        // TLS ca + disable-cert-verify
        json!({
            "server": "127.0.0.1", "port": 443, "uuid": uuid,
            "transport": {
                "type": "tls",
                "config": { "disable-cert-verify": true, "ca": pem_lines(&ca.pem) }
            }
        }),
        // TLS partial client-cert without client-key
        json!({
            "server": "127.0.0.1", "port": 443, "uuid": uuid,
            "transport": {
                "type": "tls",
                "config": { "client-cert": pem_lines(&cert_a) }
            }
        }),
        // WS path without leading '/'
        json!({
            "server": "127.0.0.1", "port": 443, "uuid": uuid,
            "transport": { "type": "ws", "config": { "path": "no-slash" } }
        }),
        // WS max-early-data out of range
        json!({
            "server": "127.0.0.1", "port": 443, "uuid": uuid,
            "transport": { "type": "ws", "config": { "max-early-data": 65537 } }
        }),
        // WS invalid header name
        json!({
            "server": "127.0.0.1", "port": 443, "uuid": uuid,
            "transport": { "type": "ws", "config": { "headers": { "Bad Header": "v" } } }
        }),
    ];
    for cfg in bad_proxies {
        let proxy: crate::Proxy = serde_json::from_value(cfg)?;
        assert!(Outbound::new(proxy).is_err());
    }

    // Outbound schema rejections.
    for schema_bad in [
        json!({
            "server": "127.0.0.1", "port": 443, "uuid": uuid,
            "transport": {
                "type": "dirtls-reality-vision",
                "config": { "public-key": pub_b64, "server-name": "cover.example", "splice-secret": "sec" }
            },
            "tls": { "disable-cert-verify": true }
        }),
        json!({
            "server": "127.0.0.1", "port": 443, "uuid": uuid,
            "transport": {
                "type": "tls",
                "config": { "public-key": pub_b64 }
            }
        }),
        json!({
            "server": "127.0.0.1", "port": 443, "uuid": uuid,
            "transport": {
                "type": "ws",
                "config": { "tls": { "disable-cert-verify": true } }
            }
        }),
        json!({
            "server": "127.0.0.1", "port": 443, "uuid": uuid,
            "public-key": pub_b64,
            "transport": { "type": "dirtls-reality-vision" }
        }),
        json!({
            "server": "127.0.0.1", "port": 443, "uuid": uuid,
            "security": { "type": "tls" }
        }),
        json!({
            "server": "127.0.0.1", "port": 443, "uuid": uuid,
            "transport": { "type": "tcp" },
            "tls": { "disable-cert-verify": true }
        }),
        json!({
            "server": "127.0.0.1", "port": 443, "uuid": uuid,
            "flow": "xtls-rprx-vision",
            "transport": { "type": "tls" }
        }),
        json!({
            "server": "127.0.0.1", "port": 443, "uuid": uuid,
            "flow": "xtls-rprx-vision",
            "transport": { "type": "dirtls-reality-vision" }
        }),
    ] {
        assert!(serde_json::from_value::<crate::Proxy>(schema_bad).is_err());
    }

    // Inbound semantic rejections.
    let bad_inbounds = [
        // TLS without transport.config
        json!({
            "users": [{ "uuid": uuid }],
            "transport": { "type": "tls" }
        }),
        // WSS without transport.config
        json!({
            "users": [{ "uuid": uuid }],
            "transport": { "type": "wss" }
        }),
        // TLS + duplicate SNI across certs
        json!({
            "users": [{ "uuid": uuid }],
            "transport": {
                "type": "tls",
                "config": {
                    "certs": [
                        { "cert": pem_lines(&cert_a), "key": pem_lines(&key_a) },
                        { "cert": pem_lines(&cert_b), "key": pem_lines(&key_b) }
                    ]
                }
            }
        }),
        // TLS + empty alpn
        json!({
            "users": [{ "uuid": uuid }],
            "transport": {
                "type": "tls",
                "config": {
                    "alpn": [],
                    "certs": [{ "cert": pem_lines(&cert_a), "key": pem_lines(&key_a) }]
                }
            }
        }),
        // TLS + user transconf-override
        json!({
            "users": [{ "uuid": uuid, "transconf-override": { "vision-seed": { "packets": 1 } } }],
            "transport": {
                "type": "tls",
                "config": {
                    "certs": [{ "cert": pem_lines(&cert_a), "key": pem_lines(&key_a) }]
                }
            }
        }),
    ];
    for cfg in bad_inbounds {
        let inbound: crate::Inbound = serde_json::from_value(cfg)?;
        assert!(Server::new(inbound).is_err());
    }

    // Inbound schema rejections.
    for schema_bad in [
        json!({
            "users": [{ "uuid": uuid }],
            "transport": {
                "type": "dirtls-reality-vision",
                "config": {
                    "private-key": priv_b64, "server-name": "cover.example",
                    "splice-secret": "sec", "target": "127.0.0.1:443"
                }
            },
            "tls": { "certs": [{ "cert": pem_lines(&cert_a), "key": pem_lines(&key_a) }] }
        }),
        json!({
            "users": [{ "uuid": uuid }],
            "transport": { "type": "tls", "config": { "target": "127.0.0.1:443" } }
        }),
        json!({
            "private-key": priv_b64,
            "users": [{ "uuid": uuid }],
            "transport": { "type": "dirtls-reality-vision" }
        }),
        json!({
            "target": "127.0.0.1:443",
            "users": [{ "uuid": uuid }],
            "transport": { "type": "tls" }
        }),
        json!({
            "users": [{ "uuid": uuid, "flow": "xtls-rprx-vision" }],
            "transport": {
                "type": "tls",
                "config": {
                    "certs": [{ "cert": pem_lines(&cert_a), "key": pem_lines(&key_a) }]
                }
            }
        }),
        json!({
            "flow": "xtls-rprx-vision",
            "users": [{ "uuid": uuid }],
            "transport": { "type": "dirtls-reality-vision" }
        }),
    ] {
        assert!(serde_json::from_value::<crate::Inbound>(schema_bad).is_err());
    }

    Ok(())
}

#[tokio::test]
async fn standard_inbound_supports_single_stream_command_udp() -> Result<()> {
    let uuid = "b831381d-6324-4d53-ad4f-8cda48b30811";
    let uuid_bytes = crate::config::user_id(uuid)?;
    let handler: Arc<dyn Handler> = Arc::new(EchoHandler);

    // 1. Standard TCP inbound accepts cmd=0x02 (CommandUDP) when enable-udp=true.
    let inbound: crate::Inbound = serde_json::from_value(json!({
        "users": [{ "uuid": uuid }],
        "transport": { "type": "tcp" }
    }))?;
    let server = Server::new(inbound)?;
    let listener = server.bind("127.0.0.1:0".parse()?).await?;
    let addr = listener.local_addr()?;
    let srv = tokio::spawn({
        let handler = handler.clone();
        async move { server.serve(listener, "vless-tcp".into(), handler).await }
    });

    let mut conn = tokio::net::TcpStream::connect(addr).await?;
    let mut req = vec![0u8];
    req.extend_from_slice(&uuid_bytes);
    req.push(0); // addons len
    req.push(2); // CommandUDP
    req.extend_from_slice(&53u16.to_be_bytes());
    req.push(1); // IPv4
    req.extend_from_slice(&[1, 1, 1, 1]);
    conn.write_all(&req).await?;
    conn.flush().await?;

    let mut resp_hdr = [0u8; 2];
    timeout(Duration::from_secs(3), conn.read_exact(&mut resp_hdr)).await??;
    assert_eq!(resp_hdr, [0, 0]);

    for pkt in [&b""[..], &b"udp-one"[..], &b"udp-two-long-packet"[..]] {
        let len = (pkt.len() as u16).to_be_bytes();
        conn.write_all(&len).await?;
        if !pkt.is_empty() {
            conn.write_all(pkt).await?;
        }
        conn.flush().await?;

        let mut rlen_buf = [0u8; 2];
        timeout(Duration::from_secs(3), conn.read_exact(&mut rlen_buf)).await??;
        let rlen = usize::from(u16::from_be_bytes(rlen_buf));
        let mut rbuf = vec![0u8; rlen];
        if rlen > 0 {
            timeout(Duration::from_secs(3), conn.read_exact(&mut rbuf)).await??;
        }
        assert_eq!(&rbuf[..], pkt);
    }
    conn.shutdown().await?;
    srv.abort();

    // 2. enable-udp=false rejects cmd=0x02 cleanly.
    let no_udp_inbound: crate::Inbound = serde_json::from_value(json!({
        "users": [{ "uuid": uuid }],
        "enable-udp": false,
        "transport": { "type": "tcp" }
    }))?;
    let no_udp_srv = Server::new(no_udp_inbound)?;
    let no_udp_ln = no_udp_srv.bind("127.0.0.1:0".parse()?).await?;
    let no_udp_addr = no_udp_ln.local_addr()?;
    let srv2 = tokio::spawn(async move {
        no_udp_srv
            .serve(no_udp_ln, "vless-no-udp".into(), handler)
            .await
    });
    let mut conn2 = tokio::net::TcpStream::connect(no_udp_addr).await?;
    conn2.write_all(&req).await?;
    conn2.flush().await?;
    let mut byte = [0u8; 1];
    match timeout(Duration::from_secs(3), conn2.read(&mut byte)).await? {
        Ok(0) => {}
        Err(err) if err.kind() == std::io::ErrorKind::ConnectionReset => {}
        other => anyhow::bail!("expected CommandUDP rejection (EOF/RST), got {other:?}"),
    }
    srv2.abort();
    Ok(())
}

#[tokio::test]
async fn ws_server_ignores_standard_sec_websocket_protocol_early_data() -> Result<()> {
    use crate::ws::{WsConfig, accept_ws};
    use tokio_tungstenite::{client_async, tungstenite::client::IntoClientRequest};

    for max_early_data in [None, Some(2048)] {
        let opts = WsConfig {
            path: Some("/ws".into()),
            max_early_data,
            ..Default::default()
        }
        .validate(true)?;

        let (c_io, s_io) = duplex(32 * 1024);
        let server_task = tokio::spawn(async move { accept_ws(s_io, &opts).await });

        let mut req = "ws://example.test/ws".into_client_request()?;
        req.headers_mut().insert(
            http::header::SEC_WEBSOCKET_PROTOCOL,
            http::HeaderValue::from_static("chat, superchat"),
        );
        let (ws_client, resp) = timeout(Duration::from_secs(3), client_async(req, c_io)).await??;
        assert_eq!(resp.status(), http::StatusCode::SWITCHING_PROTOCOLS);

        let mut server_stream = timeout(Duration::from_secs(3), server_task).await???;
        // Normal WebSocket payload still works cleanly after handshake without phantom early data.
        use futures_util::SinkExt as _;
        let mut ws_client = ws_client;
        ws_client
            .send(tokio_tungstenite::tungstenite::Message::Binary(
                bytes::Bytes::from_static(b"after-subproto"),
            ))
            .await?;
        let mut buf = [0u8; 14];
        timeout(Duration::from_secs(3), server_stream.read_exact(&mut buf)).await??;
        assert_eq!(&buf, b"after-subproto");
    }
    Ok(())
}

#[tokio::test]
async fn vless_xhttp_modes_tcp_and_xudp() -> Result<()> {
    let uuid = uuid::Uuid::from_bytes(rand::random()).to_string();
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let port = listener.local_addr()?.port();
    let server = Server::new(serde_json::from_value(json!({
        "users": [{ "uuid": uuid }],
        "transport": { "type": "xhttp", "config": { "path": "/xh", "host": "xh.example" } }
    }))?)?;
    let server_task = tokio::spawn(server.serve(listener, "in".into(), Arc::new(EchoHandler)));

    for mode in ["auto", "packet-up", "stream-up", "stream-one"] {
        let outbound = Outbound::new(serde_json::from_value(json!({
            "server": "127.0.0.1",
            "port": port,
            "uuid": uuid,
            "transport": {
                "type": "xhttp",
                "config": { "path": "/xh", "host": "xh.example", "mode": mode }
            }
        }))?)?;
        roundtrip_tcp(&outbound, format!("xhttp-{mode}-tcp").as_bytes()).await?;
        roundtrip_tcp(&outbound, &vec![7u8; 200_000]).await?;
        roundtrip_udp(&outbound, format!("xhttp-{mode}-xudp").as_bytes()).await?;
    }

    // A wrong path is answered with 404, so the VLESS exchange never completes.
    let outbound = Outbound::new(serde_json::from_value(json!({
        "server": "127.0.0.1",
        "port": port,
        "uuid": uuid,
        "transport": { "type": "xhttp", "config": { "path": "/other", "host": "xh.example" } }
    }))?)?;
    assert!(roundtrip_tcp(&outbound, b"wrong-path").await.is_err());

    server_task.abort();
    Ok(())
}

#[tokio::test]
async fn vless_xhttp_tls_h2_pq_encryption_and_download_settings() -> Result<()> {
    let ca = TestCa::new("XHTTP CA")?;
    let (cert, key) = ca.sign_leaf(vec!["xh.example".into()])?;
    let (m_sk, m_pk) = gen_mlkem_pair();
    let enc = format!("mlkem768x25519plus.random.0rtt.100-35-50.{m_pk}");
    let dec = format!("mlkem768x25519plus.random.600s.100-35-50.{m_sk}");
    let uuid = uuid::Uuid::from_bytes(rand::random()).to_string();
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let port = listener.local_addr()?.port();
    let server = Server::new(serde_json::from_value(json!({
        "users": [{ "uuid": uuid }],
        "decryption": dec,
        "transport": {
            "type": "xhttp",
            "config": {
                "path": "/xh",
                "x-padding-obfs-mode": true,
                "x-padding-placement": "header",
                "x-padding-method": "tokenish",
                "session-id-placement": "header",
                "seq-placement": "query",
                "tls": { "certs": [{ "cert": pem_lines(&cert), "key": pem_lines(&key) }] }
            }
        }
    }))?)?;
    let server_task = tokio::spawn(server.serve(listener, "in".into(), Arc::new(EchoHandler)));

    let tls = json!({ "server-name": "xh.example", "ca": pem_lines(&ca.pem) });
    let h1_tls = json!({
        "server-name": "xh.example", "ca": pem_lines(&ca.pem), "alpn": ["http/1.1"]
    });
    let common = json!({
        "path": "/xh",
        "x-padding-obfs-mode": true,
        "x-padding-placement": "header",
        "x-padding-method": "tokenish",
        "session-id-placement": "header",
        "seq-placement": "query"
    });
    for (mode, tls, split) in [
        ("packet-up", &tls, false),
        ("stream-up", &tls, true),
        ("stream-one", &tls, false),
        ("packet-up", &h1_tls, true),
        ("stream-up", &h1_tls, false),
    ] {
        let mut config = common.clone();
        config["mode"] = mode.into();
        config["tls"] = tls.clone();
        if split {
            let mut down = common.clone();
            down["tls"] = tls.clone();
            config["download-settings"] =
                json!({ "server": "127.0.0.1", "port": port, "config": down });
        }
        let outbound = Outbound::new(serde_json::from_value(json!({
            "server": "127.0.0.1",
            "port": port,
            "uuid": uuid,
            "encryption": enc,
            "transport": { "type": "xhttp", "config": config }
        }))?)?;
        roundtrip_tcp(&outbound, b"xhttp-tls-1rtt").await?;
        roundtrip_tcp(&outbound, b"xhttp-tls-0rtt").await?;
        roundtrip_udp(&outbound, b"xhttp-tls-xudp").await?;
    }

    server_task.abort();
    Ok(())
}

#[test]
fn xhttp_config_validation() {
    let outbound = |config: serde_json::Value| -> Result<Outbound> {
        Outbound::new(serde_json::from_value(json!({
            "server": "127.0.0.1",
            "port": 443,
            "uuid": "11111111-1111-4111-8111-111111111111",
            "transport": { "type": "xhttp", "config": config }
        }))?)
    };
    assert!(outbound(json!({})).is_ok());
    assert!(outbound(json!({ "xmux": { "max-concurrency": "16-32" } })).is_ok());
    assert!(outbound(json!({ "mode": "bogus" })).is_err());
    assert!(outbound(json!({ "tls": { "alpn": ["h3"] } })).is_err());
    assert!(outbound(json!({ "mode": "stream-one", "uplink-http-method": "GET" })).is_err());
    assert!(outbound(json!({ "x-padding": 1 })).is_err());
}
