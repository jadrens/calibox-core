use crate::{
    config::sample_with_encryption,
    encryption::{ClientInstance, ServerInstance, blake3_derive_key},
    mlkem_seed,
};
use anyhow::Result;
use base64::Engine as _;
use calibox_transport::{Flow, Handler, Stream};
use rand::{RngCore, rngs::OsRng};
use std::{net::SocketAddr, sync::Arc, time::Duration};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt, duplex},
    net::{TcpListener, TcpStream},
    time::timeout,
};
use x25519_dalek::{PublicKey, StaticSecret};

fn b64(bytes: &[u8]) -> String {
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes)
}

fn gen_x25519_pair() -> (String, String) {
    let sk = StaticSecret::random_from_rng(OsRng);
    let pk = PublicKey::from(&sk);
    (b64(&sk.to_bytes()), b64(pk.as_bytes()))
}

pub(crate) fn gen_mlkem_pair() -> (String, String) {
    let mut seed = [0u8; 64];
    OsRng.fill_bytes(&mut seed);
    let (_, ek) = mlkem_seed::expand_seed(seed);
    (b64(&seed), b64(&ek))
}

#[test]
fn blake3_derive_key_matches_crate_across_chunk_boundaries() {
    let key = b"super-secret-vless-united-key-material-0123456789abcdef";
    for len in [
        0usize, 1, 5, 16, 63, 64, 65, 1023, 1024, 1025, 1216, 2048, 8213,
    ] {
        let ctx: String = (0..len).map(|i| (b'a' + (i % 26) as u8) as char).collect();
        let expected = blake3::derive_key(&ctx, key);
        let actual = blake3_derive_key(ctx.as_bytes(), key);
        assert_eq!(actual, expected, "mismatch at context length {len}");
    }
    // Verify non-UTF8 context works without panicking and is deterministic.
    let raw_ctx = [
        0xffu8, 0xfe, 0x00, 0x80, 0xaa, 0x55, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99,
        0xab,
    ];
    let a = blake3_derive_key(&raw_ctx, key);
    let b = blake3_derive_key(&raw_ctx, key);
    assert_eq!(a, b);
    assert_ne!(a, [0u8; 32]);
}

#[test]
fn config_parser_validates_modes_padding_and_keys() -> Result<()> {
    assert!(ClientInstance::parse("")?.is_none());
    assert!(ClientInstance::parse("none")?.is_none());
    assert!(ServerInstance::parse("")?.is_none());
    assert!(ServerInstance::parse("none")?.is_none());

    let (x_sk, x_pk) = gen_x25519_pair();
    let (m_sk, m_pk) = gen_mlkem_pair();

    // Valid client & server specs with custom padding and chained keys.
    let enc = format!("mlkem768x25519plus.random.0rtt.100-35-100.50-0-10.{x_pk}.{m_pk}");
    let dec = format!("mlkem768x25519plus.random.60-120s.100-35-100.50-0-10.{x_sk}.{m_sk}");
    assert!(ClientInstance::parse(&enc)?.is_some());
    assert!(ServerInstance::parse(&dec)?.is_some());

    // Invalid configs must fail.
    for bad in [
        "unknown.native.1rtt.aaaa",
        &format!("mlkem768x25519plus.badmode.1rtt.{x_pk}"),
        &format!("mlkem768x25519plus.native.2rtt.{x_pk}"),
        &format!("mlkem768x25519plus.native.1rtt.100-10-20.{x_pk}"), // first padding < 35
        "mlkem768x25519plus.native.1rtt",                            // no keys
    ] {
        assert!(
            ClientInstance::parse(bad).is_err(),
            "expected error for {bad}"
        );
    }
    for bad in [
        &format!("mlkem768x25519plus.native.600.{x_sk}"), // missing 's'
        &format!("mlkem768x25519plus.native.-5s.{x_sk}"), // negative seconds
        &format!("mlkem768x25519plus.native.0s.99-40-50.{x_sk}"), // first prob < 100
        "mlkem768x25519plus.native.600s",                 // no keys
    ] {
        assert!(
            ServerInstance::parse(bad).is_err(),
            "expected error for {bad}"
        );
    }
    Ok(())
}

async fn roundtrip_stream(
    client: Arc<ClientInstance>,
    server: Arc<ServerInstance>,
    payload: &[u8],
) -> Result<()> {
    let (c_io, s_io) = duplex(65536);
    let data = payload.to_vec();
    let client_task = async {
        let mut s = client.handshake(c_io).await?;
        s.write_all(&data).await?;
        s.flush().await?;
        let mut echoed = vec![0u8; data.len()];
        s.read_exact(&mut echoed).await?;
        s.shutdown().await?;
        assert_eq!(echoed, data);
        Ok::<_, anyhow::Error>(())
    };
    let server_task = async {
        let mut s = server.handshake(s_io, None).await?;
        let mut buf = vec![0u8; data.len()];
        s.read_exact(&mut buf).await?;
        s.write_all(&buf).await?;
        s.flush().await?;
        s.shutdown().await?;
        Ok::<_, anyhow::Error>(())
    };
    timeout(Duration::from_secs(5), async {
        tokio::try_join!(client_task, server_task)
    })
    .await??;
    Ok(())
}

#[tokio::test]
async fn handshake_modes_and_key_chains_roundtrip() -> Result<()> {
    let (x_sk, x_pk) = gen_x25519_pair();
    let (m_sk, m_pk) = gen_mlkem_pair();
    let (x2_sk, x2_pk) = gen_x25519_pair();
    let payload: Vec<u8> = (0..25000).map(|i| (i % 251) as u8).collect();

    for mode in ["native", "xorpub", "random"] {
        // 1. Single X25519 key
        let enc = format!("mlkem768x25519plus.{mode}.1rtt.100-35-60.{x_pk}");
        let dec = format!("mlkem768x25519plus.{mode}.0s.100-35-60.{x_sk}");
        let c = ClientInstance::parse(&enc)?.unwrap();
        let s = ServerInstance::parse(&dec)?.unwrap();
        roundtrip_stream(c, s, &payload).await?;

        // 2. Single ML-KEM-768 PQ key
        let enc = format!("mlkem768x25519plus.{mode}.1rtt.100-35-60.{m_pk}");
        let dec = format!("mlkem768x25519plus.{mode}.0s.100-35-60.{m_sk}");
        let c = ClientInstance::parse(&enc)?.unwrap();
        let s = ServerInstance::parse(&dec)?.unwrap();
        roundtrip_stream(c, s, &payload).await?;

        // 3. Chained [X25519, ML-KEM-768, X25519] keys
        let enc = format!("mlkem768x25519plus.{mode}.1rtt.100-35-60.{x_pk}.{m_pk}.{x2_pk}");
        let dec = format!("mlkem768x25519plus.{mode}.0s.100-35-60.{x_sk}.{m_sk}.{x2_sk}");
        let c = ClientInstance::parse(&enc)?.unwrap();
        let s = ServerInstance::parse(&dec)?.unwrap();
        roundtrip_stream(c, s, &payload).await?;
    }
    Ok(())
}

#[tokio::test]
async fn server_auto_detects_chacha20_poly1305_client() -> Result<()> {
    let (m_sk, m_pk) = gen_mlkem_pair();
    let enc = format!("mlkem768x25519plus.random.1rtt.100-35-50.{m_pk}");
    let dec = format!("mlkem768x25519plus.random.0s.100-35-50.{m_sk}");
    let mut c = Arc::try_unwrap(ClientInstance::parse(&enc)?.unwrap())
        .ok()
        .unwrap();
    c.set_use_aes(false);
    let c = Arc::new(c);
    let s = ServerInstance::parse(&dec)?.unwrap();
    roundtrip_stream(c, s, b"chacha20-poly1305-payload").await
}

#[tokio::test]
async fn zero_rtt_ticket_reuse_and_expired_ticket_recovery() -> Result<()> {
    let (m_sk, m_pk) = gen_mlkem_pair();
    for mode in ["native", "random"] {
        let enc = format!("mlkem768x25519plus.{mode}.0rtt.100-35-50.{m_pk}");
        let dec = format!("mlkem768x25519plus.{mode}.600s.100-35-50.{m_sk}");
        let client = ClientInstance::parse(&enc)?.unwrap();
        let server = ServerInstance::parse(&dec)?.unwrap();

        assert!(!client.has_valid_ticket());
        // 1st connection: 1-RTT, receives & caches ticket.
        roundtrip_stream(client.clone(), server.clone(), b"first-1rtt-request").await?;
        assert!(client.has_valid_ticket());

        // 2nd connection: 0-RTT using cached ticket.
        roundtrip_stream(client.clone(), server.clone(), b"second-0rtt-request").await?;
        assert!(client.has_valid_ticket());

        // Expire all sessions on the server -> next 0-RTT fails and clears client ticket.
        server.clear_sessions();
        let (c_io, s_io) = duplex(65536);
        let c_clone = client.clone();
        let s_clone = server.clone();
        let c_fut = async move {
            let mut s = c_clone.handshake(c_io).await?;
            s.write_all(b"stale-0rtt").await?;
            s.flush().await?;
            let mut buf = [0u8; 16];
            Ok::<_, anyhow::Error>(s.read(&mut buf).await?)
        };
        let s_fut = async move { s_clone.handshake(s_io, None).await };
        let (c_res, s_res) = tokio::join!(c_fut, s_fut);
        assert!(c_res.is_err());
        assert!(s_res.is_err());
        assert!(!client.has_valid_ticket());

        // 4th connection: automatically falls back to 1-RTT and succeeds.
        roundtrip_stream(client.clone(), server.clone(), b"recovered-1rtt").await?;
        assert!(client.has_valid_ticket());
    }
    Ok(())
}

// --- End-to-end loopback test over REALITY + VLESS + Vision + mlkem768x25519plus ---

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
}

async fn spawn_fake_tls_target() -> Result<SocketAddr> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut hdr = [0u8; 5];
                if sock.read_exact(&mut hdr).await.is_err() {
                    return;
                }
                let n = u16::from_be_bytes([hdr[3], hdr[4]]) as usize;
                let mut body = vec![0u8; n];
                if sock.read_exact(&mut body).await.is_err() {
                    return;
                }
                // Minimal TLS 1.3 ServerHello + CCS + ApplicationData stub for REALITY borrow.
                let mut sh = vec![2, 0, 0, 46, 3, 3];
                sh.extend([0u8; 32]);
                sh.extend([0, 0x13, 1, 0, 0, 6, 0, 43, 0, 2, 3, 4]);
                let mut resp = vec![22, 3, 3, 0, sh.len() as u8];
                resp.extend(sh);
                resp.extend([20, 3, 3, 0, 1, 1]);
                resp.extend([23, 3, 3, 0, 16]);
                resp.extend([0u8; 16]);
                let _ = sock.write_all(&resp).await;
                let _ = sock.flush().await;
            });
        }
    });
    Ok(addr)
}

#[tokio::test]
async fn end_to_end_vless_reality_with_pq_encryption() -> Result<()> {
    let target_addr = spawn_fake_tls_target().await?;
    let server_listener = TcpListener::bind("127.0.0.1:0").await?;
    let server_port = server_listener.local_addr()?.port();

    let (m_sk, m_pk) = gen_mlkem_pair();
    let enc = format!("mlkem768x25519plus.random.0rtt.100-35-50.{m_pk}");
    let dec = format!("mlkem768x25519plus.random.600s.100-35-50.{m_sk}");

    let (outbound, server) =
        sample_with_encryption(server_port, &target_addr.to_string(), Some(enc), Some(dec))?;

    let server_task =
        tokio::spawn(server.serve(server_listener, "test-in".into(), Arc::new(EchoHandler)));

    // Run 2 sequential flows: first uses 1-RTT, second uses 0-RTT!
    for i in 0..2 {
        let mut stream = outbound
            .connect(Flow {
                user: None,
                source: "127.0.0.1:40000".parse()?,
                inbound: "test".into(),
                host: "example.com".into(),
                port: 80,
            })
            .await?;
        let msg = format!("hello-vless-pq-encryption-flow-{i}");
        stream.write_all(msg.as_bytes()).await?;
        stream.flush().await?;
        let mut reply = vec![0u8; msg.len()];
        timeout(Duration::from_secs(5), stream.read_exact(&mut reply)).await??;
        assert_eq!(reply, msg.as_bytes());
        stream.shutdown().await?;
    }

    server_task.abort();
    // Ensure a raw TCP connect doesn't hang.
    let _ = TcpStream::connect(("127.0.0.1", server_port)).await;
    Ok(())
}
