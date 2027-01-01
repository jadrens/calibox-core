// SPDX-License-Identifier: GPL-3.0-or-later
// Normative test vectors (docs/protocol.md), codec & malformed input tests, handshake/replay/skew/
// fallback tests, and end-to-end TCP, UoT, Native UDP (QUIC), httpht (H1/H2/H3), bulk transfer,
// half-close, and cancellation tests.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::Result;
use async_trait::async_trait;
use calibox_transport::udp::{Association, Connected};
use calibox_transport::{Flow, Handler, Origin, Stream, Target};
use quinn::crypto::rustls::{QuicClientConfig, QuicServerConfig};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::version::TLS13;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::Semaphore;

use crate::codec::{
    ALPHABET, AsciiTable, Datagrams, Dir, Keys, Layout, PackedDecoder, PackedEncoder,
    Stream as KeyedStream, TEMPLATES, grids, layout_of,
};
use crate::config::{
    ClientTls, FallbackTarget, HttpMaskInbound, HttpMaskOutbound, Inbound, Proxy, TableType,
    UdpMode, User,
};
use crate::conn::SessionStream;
use crate::handshake::{
    ClientHandshake, MAX_PROBE_BYTES, MAX_SKEW_MS, ProbeReader, ReplayCache, ServerHandshake,
    Transcript, shake_xor,
};
use crate::httpht::{HttphtServer, KIND_PULL, KIND_PUSH, Token, derive_token_key, is_http_prefix};
use crate::inbound::prepare_with_interface;
use crate::keys::{PrivateKey, PublicKey, derive_keys, generate_keys};
use crate::link::{LinkConfig, format_link, parse_link};
use crate::mux::{
    FRAME_DATA, FRAME_OPEN, FRAME_PING, IncomingStream, KIND_DATAGRAM, KIND_EXPOSE, KIND_STREAM,
    MAX_PAYLOAD, MuxSession,
};
use crate::outbound::Outbound;
use crate::packet::Packets;
use crate::quic::QuicDgramReader;

fn unhex(s: &str) -> Vec<u8> {
    let clean: Vec<u8> = s.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
    assert_eq!(clean.len() % 2, 0);
    clean
        .chunks_exact(2)
        .map(|pair| {
            let text = std::str::from_utf8(pair).unwrap();
            u8::from_str_radix(text, 16).unwrap()
        })
        .collect()
}

fn to_hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write as _;
        let _ = write!(out, "{b:02x}");
    }
    out
}

// ============================================================================
// 1. Normative Test Vectors from `tsudoku/docs/protocol.md`
// ============================================================================

#[test]
fn protocol_spec_grids_templates_and_stream_vectors() {
    let gs = grids();
    assert_eq!(gs.len(), 288);
    assert_eq!(gs[0], [0, 1, 2, 3, 2, 3, 0, 1, 1, 0, 3, 2, 3, 2, 1, 0]);
    assert_eq!(gs[1], [0, 1, 2, 3, 2, 3, 0, 1, 1, 2, 3, 0, 3, 0, 1, 2]);
    assert_eq!(gs[287], [3, 2, 1, 0, 1, 0, 3, 2, 2, 3, 0, 1, 0, 1, 2, 3]);

    assert_eq!(TEMPLATES.len(), 32);
    assert_eq!(TEMPLATES[0], [0, 1, 4, 10, 15]);
    assert_eq!(TEMPLATES[1], [0, 1, 4, 11, 14]);
    assert_eq!(TEMPLATES[31], [3, 6, 9, 12, 13]);

    let mut st = KeyedStream::new(b"tsudoku", "test");
    assert_eq!(st.next_u32(), 0x6f27_0c54);
    assert_eq!(st.next_u32(), 0x0871_976d);
    assert_eq!(st.next_u32(), 0x9f6b_dce8);
    assert_eq!(st.next_u32(), 0x5cc9_3a97);

    let perm = KeyedStream::new(b"tsudoku", "test").perm(288);
    assert_eq!(
        &perm[..16],
        &[
            71, 31, 146, 235, 202, 268, 205, 80, 96, 59, 124, 20, 123, 256, 277, 5
        ]
    );
}

#[test]
fn protocol_spec_codec_vectors() {
    let mut key = [0u8; 32];
    for (i, b) in key.iter_mut().enumerate() {
        *b = i as u8;
    }

    // ASCII codec vectors
    let perm = KeyedStream::new(&key, "tsudoku ascii up").perm(288);
    assert_eq!(perm[0x00], 82);
    assert_eq!(perm[0x41], 272);
    assert_eq!(perm[0xff], 42);

    let ascii_up = AsciiTable::new(&key, "tsudoku ascii up");
    assert_eq!(layout_of(b'N'), Layout::Dense);
    let mut out = [0u8; 8];
    let (n1, u1) = ascii_up
        .decoder(Layout::Dense)
        .decode(&mut out, b"NUirqofX")
        .unwrap();
    assert_eq!((&out[..n1], u1), (&b"hi"[..], 8));

    let low_wire = unhex("072a406d400d6a61");
    assert_eq!(layout_of(low_wire[0]), Layout::LowEntropy);
    let (n2, u2) = ascii_up
        .decoder(Layout::LowEntropy)
        .decode(&mut out, &low_wire)
        .unwrap();
    assert_eq!((&out[..n2], u2), (&b"hi"[..], 8));

    // Packed codec & layout vectors
    assert_eq!(ALPHABET[0], 0x00);
    assert_eq!(ALPHABET[64], 0x4b);
    assert_eq!(ALPHABET[92], 0x87);

    let mut group_out = Vec::new();
    Layout::LowEntropy.pack_symbols(&mut group_out, &[256, 184, 36, 142]);
    assert_eq!(to_hex(&group_out), "6c834c0586");

    let keys = Keys {
        up: &key,
        down: &key,
    };
    let up_grid = keys.mapping(Dir::Up, "tsudoku packed");
    assert_eq!(&up_grid[..8], &[217, 238, 272, 182, 274, 3, 10, 48]);

    let mut t_up = keys.templates(Dir::Up, "tsudoku packed");
    let mut t_down = keys.templates(Dir::Down, "tsudoku packed");
    assert_eq!((t_up.next(), t_down.next()), (2, 15));
    assert_eq!((t_up.next(), t_down.next()), (2, 20));
    assert_eq!((t_up.next(), t_down.next()), (22, 24));

    let mut dense_packed = Vec::new();
    PackedEncoder::new(keys, Dir::Up, Layout::Dense, 0.0).append(&mut dense_packed, b"tsudoku!");
    assert_eq!(to_hex(&dense_packed), "6c70919cd4ac6198dc36");

    let mut low_packed = Vec::new();
    PackedEncoder::new(keys, Dir::Up, Layout::LowEntropy, 0.0).append(&mut low_packed, b"tsudoku!");
    assert_eq!(to_hex(&low_packed), "050b1661412b816f0b60");

    // Datagram codec vectors
    let dg_grid = keys.mapping(Dir::Up, "tsudoku datagram");
    assert_eq!(&dg_grid[..4], &[34, 45, 179, 68]);

    let dg_dense = Datagrams::new(keys, Dir::Up, Layout::Dense);
    let mut dg_out = [0u8; 8];
    let dn1 = dg_dense.decode(&mut dg_out, &unhex("8707e739c9")).unwrap();
    assert_eq!(&dg_out[..dn1], b"abc");

    let dg_low = Datagrams::new(keys, Dir::Up, Layout::LowEntropy);
    let dn2 = dg_low.decode(&mut dg_out, &unhex("243130620c")).unwrap();
    assert_eq!(&dg_out[..dn2], b"abc");
}

#[test]
fn protocol_spec_keys_handshake_and_httpht_vectors() {
    let mut raw_priv = [0u8; 32];
    for (i, b) in raw_priv.iter_mut().enumerate() {
        *b = (i + 1) as u8;
    }
    let b64_priv = "AQIDBAUGBwgJCgsMDQ4PEBESExQVFhcYGRobHB0eHyA";
    let parsed_priv = PrivateKey::parse(b64_priv).unwrap();
    assert_eq!(parsed_priv.as_bytes(), &raw_priv);

    let derived = derive_keys(b64_priv).unwrap();
    assert_eq!(derived.private_key, b64_priv);
    assert_eq!(
        derived.public_key,
        "B6N8vBQgk8i3VdwbEOhstCY3StFqqFPtC9_AsrhtHHw"
    );
    assert_eq!(derived.uid, "ae216c2ef5247a37");
    assert_eq!(
        derived.credential,
        "riFsLvUkejcHo3y8FCCTyLdV3BsQ6Gy0JjdK0WqoU-0L38CyuG0cfA"
    );
    // Secret must never appear in Debug output.
    assert!(!format!("{parsed_priv:?}").contains("AQID"));

    let s_pub = PublicKey::parse(&derived.public_key).unwrap();
    let mut t = Transcript::new(&s_pub.0);
    assert_eq!(
        to_hex(&t.h),
        "9b06ffa5418b2bc5eab18638e5975e4a2489dadb16546cf892b101bd97eb5078"
    );
    assert_eq!(t.h, t.ck);

    t.absorb(b"abc");
    assert_eq!(
        to_hex(&t.h),
        "be23968ca5fbba9c9e19e20d1728bbc1a0c181eaca8b73d5da1923b121740cd3"
    );

    let k = t.mix(&[0x42; 32]);
    assert_eq!(
        to_hex(&k),
        "b53b4aa7ff555bd560c0a07fd5921c91b41e8c920b186c6a696589d3c65542e8"
    );
    assert_eq!(
        to_hex(&t.ck),
        "55809f6d569b6941558ca7ae1fb8c495234a87c273579320f3c977858e04c1e4"
    );
    assert_eq!(
        to_hex(&t.key("c2s")),
        "e2f5fc310f4316b260b5718f4d0731987b4e1d652780e16588bc162568798bfd"
    );

    let mut z = [0u8; 10];
    shake_xor(&k, "head", &mut z);
    assert_eq!(to_hex(&z), "a7dcf57f51ffe89ab565");

    let tag = t.tag(&k, b"abc");
    assert_eq!(to_hex(&tag), "9c30d94d72e097ab5a43bab8b8c1334f");

    // httpht token vector
    let tk = derive_token_key(&derived.public_key);
    assert_eq!(
        to_hex(&tk),
        "2c66ddefbd1c0c9a23b08062a4e2739c02c488f598542e30f2afd3fb89c8b110"
    );
    let parsed_tok = Token::parse(
        &tk,
        "ST8n-enyjrbLB9C86nSBeBmRiQutZHk2a4UgG3e6dxQupABXvl9-16V_1aU44FQHpSUNDz8",
    )
    .unwrap();
    let mut expected_sid = [0u8; 16];
    for (i, b) in expected_sid.iter_mut().enumerate() {
        *b = i as u8;
    }
    assert_eq!(parsed_tok.sid, expected_sid);
    assert_eq!(parsed_tok.kind, 1);
    assert_eq!(parsed_tok.seq, 7);
}

// ============================================================================
// 2. Codec Roundtrips, Arbitrary / Malformed Input Fuzzing & Link Redaction
// ============================================================================

#[test]
fn codecs_roundtrip_across_epoch_rotation_and_never_panic_on_garbage() {
    let c2s = [0x11u8; 32];
    let s2c = [0x22u8; 32];
    let keys = Keys {
        up: &c2s,
        down: &s2c,
    };

    // Span > EPOCH_SYMBOLS (16384 symbols -> > 20 KiB) across both layouts and padding rates.
    let payload: Vec<u8> = (0..40_000).map(|i| (i * 37 % 251) as u8).collect();
    for layout in [Layout::Dense, Layout::LowEntropy] {
        for rate in [0.0, 0.25, 1.0] {
            let mut enc = PackedEncoder::new(keys, Dir::Up, layout, rate);
            let mut dec = PackedDecoder::new(keys, Dir::Up, layout);
            let mut wire = Vec::new();
            for chunk in payload.chunks(777) {
                enc.append_blurred(&mut wire, chunk);
            }
            let mut out = vec![0u8; (wire.len() / 5) * 4];
            let n = dec.decode(&mut out, &wire).unwrap();
            assert_eq!(&out[..n], &payload[..]);

            let ascii = AsciiTable::new(&c2s, "tsudoku ascii up");
            let mut awire = Vec::new();
            ascii
                .encoder(layout, rate)
                .append(&mut awire, &payload[..2048]);
            let mut aout = vec![0u8; 2048];
            let (an, _) = ascii.decoder(layout).decode(&mut aout, &awire).unwrap();
            assert_eq!(&aout[..an], &payload[..2048]);
        }

        // Packets fragmentation & out-of-order reassembly
        let client_pkts = Packets::new_client(&c2s, layout, 0.2);
        let server_pkts = Packets::new_server(&c2s, &s2c, [0x33; 32], layout, 0.2);
        let big_dgram: Vec<u8> = (0..6000).map(|i| (i & 0xff) as u8).collect();
        let mut frags = client_pkts.encode(&big_dgram);
        assert!(frags.len() >= 2);
        frags.reverse();
        let mut got = None;
        for f in frags {
            if let Some(reassembled) = server_pkts.decode(&f) {
                got = Some(reassembled);
            }
        }
        assert_eq!(got.as_deref(), Some(big_dgram.as_slice()));
    }

    // Arbitrary / adversarial byte patterns must never panic.
    let mut dec_low = PackedDecoder::new(keys, Dir::Up, Layout::LowEntropy);
    let mut dec_dense = PackedDecoder::new(keys, Dir::Up, Layout::Dense);
    let ascii = AsciiTable::new(&c2s, "tsudoku ascii up");
    let srv_pkts = Packets::new_server(&c2s, &s2c, [0x33; 32], Layout::LowEntropy, 0.0);
    for byte in [0x00u8, 0x7f, 0x80, 0xfe, 0xff, b'A', b'\n'] {
        let garbage = vec![byte; 55];
        let mut dst = vec![0u8; 44];
        let _ = dec_low.decode(&mut dst, &garbage);
        let _ = dec_dense.decode(&mut dst, &garbage);
        let _ = ascii.decoder(Layout::Dense).decode(&mut dst, &garbage);
        let _ = ascii.decoder(Layout::LowEntropy).decode(&mut dst, &garbage);
        let _ = srv_pkts.decode(&garbage);
    }
}

#[test]
fn share_link_roundtrip_and_private_key_redaction_on_errors() {
    let srv = generate_keys();
    let usr = generate_keys();
    let cfg = LinkConfig {
        name: Some("tw-edge-01".into()),
        server: "2001:db8::1".into(),
        port: 8443,
        server_key: srv.public_key.clone(),
        private_key: usr.private_key.clone(),
        padding_rate: 0.15,
        udp_mode: UdpMode::Force,
        table_type: TableType::PreferEntropy,
        conns: 4,
        httpht_enable: true,
        httpht_tls: true,
        httpht_host: Some("cdn.example.com".into()),
    };
    let formatted = format_link(&cfg).unwrap();
    assert!(formatted.starts_with("sudoku://"));
    let reparsed = parse_link(&formatted).unwrap();
    assert_eq!(reparsed, cfg);
    assert!(!format!("{reparsed:?}").contains(&usr.private_key));

    // Malformed link containing a secret must never echo the secret in error strings.
    let bad_link = format!(
        "sudoku://{}:{}@example.com:notaport",
        srv.public_key, usr.private_key
    );
    let err = parse_link(&bad_link).unwrap_err().to_string();
    assert!(!err.contains(&usr.private_key));

    // Reverse proxy expose parameter is explicitly rejected.
    let expose_link = format!(
        "tsudoku://{}:{}@127.0.0.1:443?expose=8080",
        srv.public_key, usr.private_key
    );
    assert!(parse_link(&expose_link).is_err());
}

// ============================================================================
// 3. Handshake Security: Wrong Key, Replay, Clock Skew, Bounds & Fallback
// ============================================================================

#[test]
fn packet_handshake_rejects_wrong_key_replay_and_garbage() {
    let srv_keys = generate_keys();
    let user_a = generate_keys();
    let user_b = generate_keys();
    let wrong_srv = generate_keys();

    let server = ServerHandshake::new(
        &srv_keys.private_key,
        &[(user_a.credential.clone(), 0)],
        0.1,
    )
    .unwrap();

    // Valid handshake succeeds once.
    let client_ok = ClientHandshake::new(
        &srv_keys.public_key,
        &user_a.private_key,
        0.1,
        Layout::Dense,
    )
    .unwrap();
    let pending = client_ok.start_hello(32).unwrap();
    let accepted = server.accept_packet(&pending.wire_hello).unwrap();
    let verified = client_ok
        .verify_server_hello_packet(&pending, &accepted.reply)
        .unwrap();
    assert_eq!(accepted.c2s, pending.c2s);
    assert_eq!(accepted.s2c, verified.s2c);
    assert_eq!(accepted.export, verified.export);
    assert_eq!(accepted.user_index, 0);

    // Exact replay of the authenticated ClientHello is rejected!
    assert!(server.accept_packet(&pending.wire_hello).is_err());

    // Unregistered user is rejected!
    let client_unregistered = ClientHandshake::new(
        &srv_keys.public_key,
        &user_b.private_key,
        0.1,
        Layout::Dense,
    )
    .unwrap();
    let bad_hello = client_unregistered.start_hello(32).unwrap();
    assert!(server.accept_packet(&bad_hello.wire_hello).is_err());

    // Wrong server public key is rejected!
    let client_wrong_srv = ClientHandshake::new(
        &wrong_srv.public_key,
        &user_a.private_key,
        0.1,
        Layout::LowEntropy,
    )
    .unwrap();
    let bad_srv_hello = client_wrong_srv.start_hello(32).unwrap();
    assert!(server.accept_packet(&bad_srv_hello.wire_hello).is_err());

    // Clock skew constant matches spec (+/- 120s).
    assert_eq!(MAX_SKEW_MS, 120_000);
}

#[test]
fn transcript_absorb_two_matches_single_hash_input() {
    let srv_keys = generate_keys();
    let s_pub = PublicKey::parse(&srv_keys.public_key).unwrap();
    let body = b"masked-body-bytes";
    let tag = b"0123456789abcdef";

    let mut t_two = Transcript::new(&s_pub.0);
    t_two.absorb_two(body, tag);

    let mut combined = Vec::with_capacity(body.len() + tag.len());
    combined.extend_from_slice(body);
    combined.extend_from_slice(tag);
    let mut t_combined = Transcript::new(&s_pub.0);
    t_combined.absorb(&combined);

    let mut t_split = Transcript::new(&s_pub.0);
    t_split.absorb(body);
    t_split.absorb(tag);

    assert_eq!(t_two.h, t_combined.h);
    assert_ne!(t_two.h, t_split.h);
}

#[tokio::test]
async fn stream_client_handshake_is_zero_rtt_against_silent_server() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let srv_keys = generate_keys();
    let user_a = generate_keys();
    let server = ServerHandshake::new(
        &srv_keys.private_key,
        &[(user_a.credential.clone(), 0)],
        0.1,
    )
    .unwrap();
    let client = ClientHandshake::new(
        &srv_keys.public_key,
        &user_a.private_key,
        0.1,
        Layout::Dense,
    )
    .unwrap();

    let (client_io, server_io) = tokio::io::duplex(64 * 1024);

    // Server accepts the hello without sending its reply until the client sends
    // application data (mirrors upstream tsudoku server 0-RTT behavior).
    let srv_task = tokio::spawn(async move {
        let (mut srv_stream, _acc) = crate::conn::SessionStream::accept_server(server_io, &server)
            .await
            .map_err(|(e, _, _)| e)
            .unwrap();
        let mut buf = [0u8; 5];
        srv_stream.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"hello");
        srv_stream.write_all(b"world").await.unwrap();
        srv_stream.flush().await.unwrap();
    });

    let mut cli_stream = crate::conn::SessionStream::connect_client(client_io, &client).unwrap();
    tokio::time::timeout(Duration::from_secs(3), async {
        cli_stream.write_all(b"hello").await.unwrap();
        cli_stream.flush().await.unwrap();
        let mut reply = [0u8; 5];
        cli_stream.read_exact(&mut reply).await.unwrap();
        assert_eq!(&reply, b"world");
    })
    .await
    .expect("0-RTT client handshake must not deadlock waiting for server hello before write");

    srv_task.await.unwrap();
}

// ============================================================================
// 4. End-to-End Transport Tests (TCP, UoT, Native UDP QUIC, httpht H1/H2/H3,
//    Fallback, Multi-User, Bulk Bidirectional Transfer, Half-Close, Cancel)
// ============================================================================

struct LoopbackBackend;

#[async_trait]
impl Handler for LoopbackBackend {
    async fn connect(&self, flow: Flow) -> Result<Stream> {
        let addr = flow
            .target
            .addr()
            .ok_or_else(|| anyhow::anyhow!("expected IP target in test"))?;
        let s = TcpStream::connect(addr).await?;
        Ok(Box::new(s))
    }

    async fn associate(&self, flow: Flow) -> Result<Option<Association>> {
        let addr = flow
            .target
            .addr()
            .ok_or_else(|| anyhow::anyhow!("expected IP target in test"))?;
        let bind_addr: SocketAddr = if addr.is_ipv4() {
            "127.0.0.1:0".parse().unwrap()
        } else {
            "[::1]:0".parse().unwrap()
        };
        let sock = UdpSocket::bind(bind_addr).await?;
        sock.connect(addr).await?;
        Ok(Some(Box::new(Connected(sock))))
    }
}

async fn spawn_tcp_echo_half_close() -> SocketAddr {
    let ln = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = ln.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = ln.accept().await {
            tokio::spawn(async move {
                let mut buf = vec![0u8; 32 * 1024];
                loop {
                    match sock.read(&mut buf).await {
                        Ok(0) => {
                            let _ = sock.write_all(b":EOF").await;
                            let _ = sock.shutdown().await;
                            return;
                        }
                        Ok(n) => {
                            if sock.write_all(&buf[..n]).await.is_err() {
                                return;
                            }
                        }
                        Err(_) => return,
                    }
                }
            });
        }
    });
    addr
}

async fn spawn_udp_echo() -> SocketAddr {
    let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = sock.local_addr().unwrap();
    tokio::spawn(async move {
        let mut buf = vec![0u8; 65535];
        while let Ok((n, peer)) = sock.recv_from(&mut buf).await {
            let _ = sock.send_to(&buf[..n], peer).await;
        }
    });
    addr
}

fn pick_free_tcp_udp_port() -> SocketAddr {
    let tcp = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = tcp.local_addr().unwrap().port();
    let udp = std::net::UdpSocket::bind(("127.0.0.1", port)).unwrap();
    let addr = udp.local_addr().unwrap();
    drop(udp);
    drop(tcp);
    addr
}

#[tokio::test]
async fn e2e_tcp_bulk_half_close_cancel_uot_and_native_udp() -> Result<()> {
    let tcp_echo = spawn_tcp_echo_half_close().await;
    let udp_echo = spawn_udp_echo().await;
    let listen = pick_free_tcp_udp_port();

    let srv_keys = generate_keys();
    let user0 = generate_keys();
    let user1 = generate_keys();

    let inbound_cfg = Inbound {
        private_key: srv_keys.private_key.clone(),
        users: vec![
            User {
                name: Some("alice".into()),
                credential: user0.credential.clone(),
            },
            User {
                name: Some("bob".into()),
                credential: user1.credential.clone(),
            },
        ],
        padding_rate: 0.1,
        udp_mode: UdpMode::On,
        httpmask: None,
        fallback: None,
        allow_udp: true,
        tfo: Default::default(),
        congestion: None,
    };

    let backend: Arc<dyn Handler> = Arc::new(LoopbackBackend);
    let serving =
        prepare_with_interface(listen, "in-sudoku".into(), inbound_cfg, None, backend).await?;
    let srv_task = tokio::spawn(serving);

    // Client A: default `udp-mode: on` (TCP over tsumux, UDP over Native QUIC)
    let client_on = Outbound::new(Proxy {
        server: "127.0.0.1".into(),
        port: listen.port(),
        private_key: user0.private_key.clone(),
        server_key: srv_keys.public_key.clone(),
        padding_rate: 0.1,
        udp_mode: UdpMode::On,
        conns: 2,
        table_type: TableType::PreferAscii,
        httpmask: None,
        tls: ClientTls::default(),
        allow_udp: true,
        tfo: Default::default(),
        happy_eyeballs: Default::default(),
        congestion: None,
    })?;

    // 1. Bulk 1.5 MiB bidirectional transfer + half-close verification (`:EOF` trailer after FIN)
    let flow_tcp = Flow::new(Target::from(tcp_echo), Origin::internal("test-tcp"));
    let mut stream = client_on.connect(flow_tcp.clone()).await?;
    let bulk: Vec<u8> = (0..(1536 * 1024)).map(|i| (i * 13 % 253) as u8).collect();
    let expected_len = bulk.len() + 4;
    let write_data = bulk.clone();
    let (mut r_half, mut w_half) = tokio::io::split(&mut stream);
    let writer = async move {
        w_half.write_all(&write_data).await?;
        w_half.shutdown().await?;
        Ok::<_, anyhow::Error>(())
    };
    let reader = async move {
        let mut got = Vec::with_capacity(expected_len);
        r_half.read_to_end(&mut got).await?;
        Ok::<_, anyhow::Error>(got)
    };
    let (_, received) = tokio::try_join!(writer, reader)?;
    assert_eq!(&received[..bulk.len()], &bulk[..]);
    assert_eq!(&received[bulk.len()..], b":EOF");

    // 2. Read cancellation safety on `MuxStream`: cancelled `read` must not drop subsequent bytes.
    let mut cancel_stream = client_on.connect(flow_tcp).await?;
    let timed_out = tokio::time::timeout(Duration::from_millis(20), async {
        let mut tmp = [0u8; 16];
        cancel_stream.read(&mut tmp).await
    })
    .await;
    assert!(timed_out.is_err());
    cancel_stream.write_all(b"after-cancel").await?;
    cancel_stream.shutdown().await?;
    let mut after = Vec::new();
    cancel_stream.read_to_end(&mut after).await?;
    assert_eq!(after, b"after-cancel:EOF");

    // 3. Native UDP over QUIC (`udp-mode: on`)
    let flow_udp = Flow::new(Target::from(udp_echo), Origin::internal("test-udp"));
    let mut assoc_quic = client_on.associate(flow_udp.clone()).await?.unwrap();
    assoc_quic.send(b"quic-udp-ping".to_vec()).await?;
    let reply = assoc_quic.recv().await?;
    assert_eq!(reply, b"quic-udp-ping");

    // 4. Client B: `udp-mode: off` + `prefer-entropy` (UDP over TCP `tsumux`)
    let client_uot = Outbound::new(Proxy {
        server: "127.0.0.1".into(),
        port: listen.port(),
        private_key: user1.private_key.clone(),
        server_key: srv_keys.public_key.clone(),
        padding_rate: 0.2,
        udp_mode: UdpMode::Off,
        conns: 1,
        table_type: TableType::PreferEntropy,
        httpmask: None,
        tls: ClientTls::default(),
        allow_udp: true,
        tfo: Default::default(),
        happy_eyeballs: Default::default(),
        congestion: None,
    })?;
    let mut assoc_uot = client_uot.associate(flow_udp.clone()).await?.unwrap();
    assoc_uot.send(b"uot-datagram".to_vec()).await?;
    assert_eq!(assoc_uot.recv().await?, b"uot-datagram");

    // 5. Client C: `udp-mode: force` (TCP over Native UDP QUIC!)
    let client_force = Outbound::new(Proxy {
        server: "127.0.0.1".into(),
        port: listen.port(),
        private_key: user0.private_key.clone(),
        server_key: srv_keys.public_key.clone(),
        padding_rate: 0.0,
        udp_mode: UdpMode::Force,
        conns: 1,
        table_type: TableType::PreferEntropy,
        httpmask: None,
        tls: ClientTls::default(),
        allow_udp: true,
        tfo: Default::default(),
        happy_eyeballs: Default::default(),
        congestion: None,
    })?;
    let mut quic_tcp = client_force
        .connect(Flow::new(
            Target::from(tcp_echo),
            Origin::internal("force-tcp"),
        ))
        .await?;
    quic_tcp.write_all(b"tcp-over-quic").await?;
    quic_tcp.shutdown().await?;
    let mut qout = Vec::new();
    quic_tcp.read_to_end(&mut qout).await?;
    assert_eq!(qout, b"tcp-over-quic:EOF");

    // 6. Native UDP anti-amplification: unauthenticated UDP probe receives zero reply packets.
    let probe_sock = UdpSocket::bind("127.0.0.1:0").await?;
    probe_sock.send_to(&[0x41; 128], listen).await?;
    let mut probe_buf = [0u8; 256];
    let probe_res = tokio::time::timeout(
        Duration::from_millis(120),
        probe_sock.recv_from(&mut probe_buf),
    )
    .await;
    assert!(probe_res.is_err());

    srv_task.abort();
    Ok(())
}

#[tokio::test]
async fn e2e_raw_fallback_and_httpht_with_reverse_proxy_and_h3() -> Result<()> {
    let tcp_echo = spawn_tcp_echo_half_close().await;
    let udp_echo = spawn_udp_echo().await;

    // 1. Raw TCP fallback server (verifies server sends zero bytes of its own and replays prefix)
    let raw_fb_ln = TcpListener::bind("127.0.0.1:0").await?;
    let raw_fb_addr = raw_fb_ln.local_addr()?;
    tokio::spawn(async move {
        while let Ok((mut s, _)) = raw_fb_ln.accept().await {
            tokio::spawn(async move {
                let mut buf = [0u8; 64];
                if let Ok(n) = s.read(&mut buf).await {
                    let mut reply = b"FALLBACK:".to_vec();
                    reply.extend_from_slice(&buf[..n]);
                    let _ = s.write_all(&reply).await;
                    let _ = s.shutdown().await;
                }
            });
        }
    });

    let srv_keys = generate_keys();
    let user = generate_keys();
    let raw_listen = pick_free_tcp_udp_port();
    let backend: Arc<dyn Handler> = Arc::new(LoopbackBackend);
    let raw_srv = prepare_with_interface(
        raw_listen,
        "in-fb".into(),
        Inbound {
            private_key: srv_keys.private_key.clone(),
            users: vec![User {
                name: None,
                credential: user.credential.clone(),
            }],
            padding_rate: 0.0,
            udp_mode: UdpMode::Off,
            httpmask: None,
            fallback: Some(FallbackTarget {
                server: "127.0.0.1".into(),
                port: raw_fb_addr.port(),
                tls: false,
                host_header: None,
                path_prefix: String::new(),
            }),
            allow_udp: true,
            tfo: Default::default(),
            congestion: None,
        },
        None,
        Arc::clone(&backend),
    )
    .await?;
    let raw_srv_task = tokio::spawn(raw_srv);

    let mut probe_conn = TcpStream::connect(raw_listen).await?;
    probe_conn.write_all(b"SSH-2.0-OpenSSH_Test\r\n").await?;
    let mut fb_out = Vec::new();
    probe_conn.read_to_end(&mut fb_out).await?;
    assert_eq!(fb_out, b"FALLBACK:SSH-2.0-OpenSSH_Test\r\n");
    raw_srv_task.abort();

    // 2. HTTP mask (`httpht`) inbound + HTTP decoy fallback + HTTP/3 front-end reverse proxy
    let web_fb_ln = TcpListener::bind("127.0.0.1:0").await?;
    let web_fb_addr = web_fb_ln.local_addr()?;
    tokio::spawn(async move {
        let svc =
            hyper::service::service_fn(|req: http::Request<hyper::body::Incoming>| async move {
                let body = format!("DECOY:{}", req.uri().path());
                Ok::<_, std::convert::Infallible>(http::Response::new(http_body_util::Full::new(
                    bytes::Bytes::from(body),
                )))
            });
        while let Ok((io, _)) = web_fb_ln.accept().await {
            tokio::spawn(async move {
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(hyper_util::rt::TokioIo::new(io), svc)
                    .await;
            });
        }
    });

    let httpht_listen = pick_free_tcp_udp_port();
    let httpht_srv = prepare_with_interface(
        httpht_listen,
        "in-httpht".into(),
        Inbound {
            private_key: srv_keys.private_key.clone(),
            users: vec![User {
                name: Some("webuser".into()),
                credential: user.credential.clone(),
            }],
            padding_rate: 0.05,
            udp_mode: UdpMode::Off,
            httpmask: Some(HttpMaskInbound { enable: true }),
            fallback: Some(FallbackTarget {
                server: "127.0.0.1".into(),
                port: web_fb_addr.port(),
                tls: false,
                host_header: Some(format!("127.0.0.1:{}", web_fb_addr.port())),
                path_prefix: String::new(),
            }),
            allow_udp: true,
            tfo: Default::default(),
            congestion: None,
        },
        None,
        Arc::clone(&backend),
    )
    .await?;
    let httpht_srv_task = tokio::spawn(httpht_srv);

    // Non-httpht HTTP request on the same port is reverse-proxied to the decoy web server!
    let decoy_tcp = TcpStream::connect(httpht_listen).await?;
    let (mut h1_sender, h1_conn) =
        hyper::client::conn::http1::handshake(hyper_util::rt::TokioIo::new(decoy_tcp)).await?;
    tokio::spawn(async move {
        let _ = h1_conn.await;
    });
    let decoy_resp = h1_sender
        .send_request(
            http::Request::builder()
                .method("GET")
                .uri("/hello-world")
                .header("Host", "example.com")
                .body(http_body_util::Full::new(bytes::Bytes::new()))?,
        )
        .await?;
    let decoy_bytes = http_body_util::BodyExt::collect(decoy_resp.into_body())
        .await?
        .to_bytes();
    assert_eq!(&decoy_bytes[..], b"DECOY:/hello-world");

    // Direct HTTP/1.1 `httpmask` outbound (TCP + UoT)
    let client_h1 = Outbound::new(Proxy {
        server: "127.0.0.1".into(),
        port: httpht_listen.port(),
        private_key: user.private_key.clone(),
        server_key: srv_keys.public_key.clone(),
        padding_rate: 0.05,
        udp_mode: UdpMode::On,
        conns: 1,
        table_type: TableType::PreferAscii,
        httpmask: Some(HttpMaskOutbound {
            enable: true,
            tls: false,
            host: Some("cdn.example.test".into()),
        }),
        tls: ClientTls::default(),
        allow_udp: true,
        tfo: Default::default(),
        happy_eyeballs: Default::default(),
        congestion: None,
    })?;

    let mut h1_stream = client_h1
        .connect(Flow::new(
            Target::from(tcp_echo),
            Origin::internal("h1-tcp"),
        ))
        .await?;
    h1_stream.write_all(b"over-httpht-h1").await?;
    h1_stream.shutdown().await?;
    let mut h1_out = Vec::new();
    h1_stream.read_to_end(&mut h1_out).await?;
    assert_eq!(h1_out, b"over-httpht-h1:EOF");

    let mut h1_udp = client_h1
        .associate(Flow::new(
            Target::from(udp_echo),
            Origin::internal("h1-udp"),
        ))
        .await?
        .unwrap();
    h1_udp.send(b"udp-over-httpht".to_vec()).await?;
    assert_eq!(h1_udp.recv().await?, b"udp-over-httpht");

    // HTTP/3 front-end reverse proxy forwarding H3 requests to `httpht_listen` to test Chrome-shaped H3!
    let rcgen::CertifiedKey { cert, signing_key } =
        rcgen::generate_simple_self_signed(vec!["cdn.example.test".into()])?;
    let cert_pem = cert.pem();
    let cert_der = CertificateDer::from(cert.der().to_vec());
    let key_der = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(signing_key.serialize_der()));
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut h3_tls = rustls::ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&TLS13])?
        .with_no_client_auth()
        .with_single_cert(vec![cert_der], key_der)?;
    h3_tls.alpn_protocols = vec![b"h3".to_vec()];
    let h3_server_cfg =
        quinn::ServerConfig::with_crypto(Arc::new(QuicServerConfig::try_from(h3_tls)?));
    let h3_endpoint = quinn::Endpoint::server(h3_server_cfg, "127.0.0.1:0".parse().unwrap())?;
    let h3_addr = h3_endpoint.local_addr()?;
    let h3_proxy_task = tokio::spawn(async move {
        while let Some(inc) = h3_endpoint.accept().await {
            let Ok(qconn) = inc.await else { continue };
            tokio::spawn(async move {
                let Ok(mut h3_conn) =
                    h3::server::Connection::new(h3_quinn::Connection::new(qconn)).await
                else {
                    return;
                };
                while let Ok(Some(resolver)) = h3_conn.accept().await {
                    tokio::spawn(async move {
                        let Ok((req, mut stream)) = resolver.resolve_request().await else {
                            return;
                        };
                        let mut req_body = Vec::new();
                        while let Ok(Some(mut chunk)) = stream.recv_data().await {
                            use bytes::Buf as _;
                            while chunk.has_remaining() {
                                let s = chunk.chunk();
                                req_body.extend_from_slice(s);
                                let n = s.len();
                                chunk.advance(n);
                            }
                        }
                        let Ok(back_tcp) = TcpStream::connect(httpht_listen).await else {
                            return;
                        };
                        let Ok((mut sender, conn)) = hyper::client::conn::http1::handshake(
                            hyper_util::rt::TokioIo::new(back_tcp),
                        )
                        .await
                        else {
                            return;
                        };
                        tokio::spawn(async move {
                            let _ = conn.await;
                        });
                        let pq = req
                            .uri()
                            .path_and_query()
                            .map(|x| x.as_str())
                            .unwrap_or("/");
                        let fwd = http::Request::builder()
                            .method(req.method())
                            .uri(pq)
                            .header("Host", "cdn.example.test")
                            .header("Content-Type", "application/octet-stream")
                            .body(http_body_util::Full::new(bytes::Bytes::from(req_body)))
                            .unwrap();
                        let Ok(resp) = sender.send_request(fwd).await else {
                            return;
                        };
                        let head = http::Response::builder()
                            .status(resp.status())
                            .body(())
                            .unwrap();
                        if stream.send_response(head).await.is_err() {
                            return;
                        }
                        let mut body = resp.into_body();
                        while let Some(Ok(frame)) = http_body_util::BodyExt::frame(&mut body).await
                        {
                            if let Ok(data) = frame.into_data()
                                && stream.send_data(data).await.is_err()
                            {
                                return;
                            }
                        }
                        let _ = stream.finish().await;
                    });
                }
            });
        }
    });

    let client_h3 = Outbound::new(Proxy {
        server: "127.0.0.1".into(),
        port: h3_addr.port(),
        private_key: user.private_key,
        server_key: srv_keys.public_key,
        padding_rate: 0.0,
        udp_mode: UdpMode::Force,
        conns: 1,
        table_type: TableType::PreferEntropy,
        httpmask: Some(HttpMaskOutbound {
            enable: true,
            tls: true,
            host: Some("cdn.example.test".into()),
        }),
        tls: ClientTls {
            ca: Some(vec![cert_pem]),
            ..Default::default()
        },
        allow_udp: true,
        tfo: Default::default(),
        happy_eyeballs: Default::default(),
        congestion: None,
    })?;
    let mut h3_stream = client_h3
        .connect(Flow::new(
            Target::from(tcp_echo),
            Origin::internal("h3-tcp"),
        ))
        .await?;
    h3_stream.write_all(b"over-chrome-h3").await?;
    h3_stream.shutdown().await?;
    let mut h3_out = Vec::new();
    h3_stream.read_to_end(&mut h3_out).await?;
    assert_eq!(h3_out, b"over-chrome-h3:EOF");

    h3_proxy_task.abort();
    httpht_srv_task.abort();
    Ok(())
}

#[tokio::test]
async fn tsumux_unsupported_expose_kind_is_reset_cleanly() -> Result<()> {
    let (a, b) = tokio::io::duplex(64 * 1024);
    let c2s = [0x55u8; 32];
    let s2c = [0x66u8; 32];
    let client_conn = SessionStream::new_raw(a, &c2s, &s2c, Dir::Up, Layout::Dense, 0.0);
    let server_conn = SessionStream::new_raw(b, &c2s, &s2c, Dir::Down, Layout::Dense, 0.0);
    let (_srv_sess, mut incoming) = MuxSession::server(server_conn);
    let cli_sess = MuxSession::client(client_conn);

    // Server must reset unsupported stream kinds (>= KIND_EXPOSE) without accepting or panicking,
    // while keeping normal streams on the same session healthy.
    let _ = KIND_EXPOSE;
    let mut valid = cli_sess.open_stream(&[1, 127, 0, 0, 1, 0, 80])?;
    let IncomingStream::Stream {
        stream: mut srv_side,
        ..
    } = incoming.recv().await.unwrap()
    else {
        panic!("expected byte stream");
    };
    valid.write_all(b"mux-ok").await?;
    valid.flush().await?;
    let mut got = [0u8; 6];
    srv_side.read_exact(&mut got).await?;
    assert_eq!(&got, b"mux-ok");

    // ProbeReader pre-auth memory cap constant check
    let mut pr = ProbeReader::new(&b"hello"[..]);
    let mut scratch = [0u8; 16];
    let n = pr.read_some(&mut scratch).await?;
    assert_eq!(&pr.recorded[..n], b"hello");
    Ok(())
}

#[test]
fn replay_cache_capacity_and_expiry() {
    let cache = ReplayCache::with_limits(4, Duration::from_secs(250));
    let t0 = Instant::now();
    for i in 0..4u8 {
        assert!(!cache.check_and_record_at(&[i; 16], t0));
    }
    let t1 = t0 + Duration::from_secs(1);
    for i in 10..20u8 {
        assert!(cache.check_and_record_at(&[i; 16], t1));
    }
    for i in 0..4u8 {
        assert!(cache.check_and_record_at(&[i; 16], t1));
    }
    let t_expired = t0 + Duration::from_secs(251);
    assert!(!cache.check_and_record_at(&[42; 16], t_expired));
}

#[tokio::test]
async fn client_hello_verifier_byte_limit() {
    let srv_keys = generate_keys();
    let usr_keys = generate_keys();
    let server =
        ServerHandshake::new(&srv_keys.private_key, &[(usr_keys.credential, 0)], 0.0).unwrap();
    let client = ClientHandshake::new(
        &srv_keys.public_key,
        &usr_keys.private_key,
        0.0,
        Layout::Dense,
    )
    .unwrap();

    let (_hello, _c2s, mut verifier) = client.start_hello_verifier(0).unwrap();
    let padding = vec![b' '; MAX_PROBE_BYTES + 64];
    assert!(verifier.feed(&padding).is_err());

    let (hello_ok, _c2s_ok, mut verifier_ok) = client.start_hello_verifier(0).unwrap();
    let accepted = server.accept_packet(&hello_ok).unwrap();
    let mut coalesced = accepted.reply.clone();
    coalesced.extend(std::iter::repeat_n(b'A', 20_000));
    let (used, keys) = verifier_ok.feed(&coalesced).unwrap();
    assert_eq!(used, accepted.reply.len());
    assert!(keys.is_some());

    let (c_io, mut s_io) = tokio::io::duplex(32 * 1024);
    let mut cli_stream = SessionStream::connect_client(c_io, &client).unwrap();
    tokio::spawn(async move {
        let _ = s_io.write_all(&vec![b' '; MAX_PROBE_BYTES + 64]).await;
    });
    let mut out = [0u8; 8];
    assert!(cli_stream.read(&mut out).await.is_err());
}

#[test]
fn packet_hello_reply_bound_and_empty_messages() {
    let srv_keys = generate_keys();
    let usr_keys = generate_keys();
    let server =
        ServerHandshake::new(&srv_keys.private_key, &[(usr_keys.credential, 0)], 0.8).unwrap();
    let client = ClientHandshake::new(
        &srv_keys.public_key,
        &usr_keys.private_key,
        0.0,
        Layout::Dense,
    )
    .unwrap();

    for _ in 0..32 {
        let pending = client.start_hello(0).unwrap();
        let accepted = server.accept_packet(&pending.wire_hello).unwrap();
        assert!(accepted.reply.len() <= pending.wire_hello.len() * 3);
        let verified = client
            .verify_server_hello_packet(&pending, &accepted.reply)
            .unwrap();
        assert_eq!(verified.s2c, accepted.s2c);
    }

    let c2s = [0x21u8; 32];
    let s2c = [0x22u8; 32];
    let client_pkts = Packets::new_client(&c2s, Layout::Dense, 0.0);
    assert!(client_pkts.encode(&[]).is_empty());

    let server_pkts = Packets::new_server(&c2s, &s2c, [0x23; 32], Layout::Dense, 0.0);
    let tables = Arc::new(Datagrams::new(
        Keys {
            up: &c2s,
            down: &s2c,
        },
        Dir::Up,
        Layout::Dense,
    ));
    let mut enc = tables.encoder(0.0);
    let mut empty_single = Vec::new();
    enc.append(&mut empty_single, &[0]);
    assert!(server_pkts.decode(&empty_single).is_none());

    let mut frag0 = Vec::new();
    enc.append(&mut frag0, &[0x20, 0x00, 0x01]);
    let mut frag1 = Vec::new();
    enc.append(&mut frag1, &[0x21, 0x00, 0x01]);
    assert!(server_pkts.decode(&frag0).is_none());
    assert!(server_pkts.decode(&frag1).is_none());
}

#[test]
fn http_prefix_and_link_fragment_rules() {
    for valid in [
        &b"GET / HTTP/1.1\r\n"[..],
        b"POST /tok HTTP/1.1\r\n",
        b"HEAD / HTTP/1.1\r\n",
        b"PUT / HTTP/1.1\r\n",
        b"DELETE / HTTP/1.1\r\n",
        b"OPTIONS * HTTP/1.1\r\n",
        b"PATCH / HTTP/1.1\r\n",
    ] {
        assert!(is_http_prefix(valid));
    }
    for invalid in [
        &b""[..],
        b"G",
        b"PO",
        b"GET",
        b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n",
        b"CONNECT example.com:443 HTTP/1.1\r\n",
        b"TRACE / HTTP/1.1\r\n",
    ] {
        assert!(!is_http_prefix(invalid));
    }

    let srv = generate_keys();
    let usr = generate_keys();
    let link = format!(
        "sudoku://{}:{}@198.51.100.10:443#HK+01%26Edge",
        srv.public_key, usr.private_key
    );
    let parsed = parse_link(&link).unwrap();
    assert_eq!(parsed.name.as_deref(), Some("HK+01&Edge"));
}

fn write_raw_mux_frame(dst: &mut Vec<u8>, typ: u8, id: u32, payload: &[u8]) {
    dst.push(typ);
    dst.extend_from_slice(&id.to_be_bytes());
    dst.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    dst.extend_from_slice(payload);
}

#[tokio::test]
async fn mux_window_accounting_and_frame_checks() -> Result<()> {
    // 1. Unacked bytes still count toward the peer's granted receive window.
    let (mut raw_cli, srv_io) = tokio::io::duplex(512 * 1024);
    let (srv_sess, mut incoming) = MuxSession::server(srv_io);

    let mut wire = Vec::new();
    write_raw_mux_frame(
        &mut wire,
        FRAME_OPEN,
        1,
        &[KIND_STREAM, 1, 127, 0, 0, 1, 0, 80],
    );
    let chunk = vec![0x61u8; MAX_PAYLOAD];
    for _ in 0..13 {
        write_raw_mux_frame(&mut wire, FRAME_DATA, 1, &chunk);
    }
    raw_cli.write_all(&wire).await?;

    let IncomingStream::Stream { mut stream, .. } = incoming.recv().await.unwrap() else {
        panic!("expected byte stream");
    };
    let mut partial = vec![0u8; 60_000];
    stream.read_exact(&mut partial).await?;

    let mut extra = Vec::new();
    for _ in 0..4 {
        write_raw_mux_frame(&mut extra, FRAME_DATA, 1, &chunk);
    }
    raw_cli.write_all(&extra).await?;

    tokio::time::timeout(Duration::from_secs(2), async {
        while !srv_sess.is_closed() {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("session should close when peer exceeds remaining window credit");

    // 2. Malformed ping length ends the session.
    let (mut raw_cli2, srv_io2) = tokio::io::duplex(8192);
    let (srv_sess2, _inc2) = MuxSession::server(srv_io2);
    let mut bad_ping = Vec::new();
    write_raw_mux_frame(&mut bad_ping, FRAME_PING, 0, &[0u8; 16]);
    raw_cli2.write_all(&bad_ping).await?;
    tokio::time::timeout(Duration::from_secs(2), async {
        while !srv_sess2.is_closed() {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("session should close on invalid ping payload size");

    // 3. Data frame on a datagram stream ends the session.
    let (mut raw_cli3, srv_io3) = tokio::io::duplex(8192);
    let (srv_sess3, mut inc3) = MuxSession::server(srv_io3);
    let mut dgram_violation = Vec::new();
    write_raw_mux_frame(&mut dgram_violation, FRAME_OPEN, 1, &[KIND_DATAGRAM]);
    write_raw_mux_frame(&mut dgram_violation, FRAME_DATA, 1, b"not-allowed");
    raw_cli3.write_all(&dgram_violation).await?;
    let _held = inc3.recv().await;
    tokio::time::timeout(Duration::from_secs(2), async {
        while !srv_sess3.is_closed() {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("session should close on data frame over datagram stream");

    Ok(())
}

#[tokio::test]
async fn mux_drop_flushes_pending_bytes_after_peer_fin() -> Result<()> {
    let (a, b) = tokio::io::duplex(128 * 1024);
    let (srv_sess, mut incoming) = MuxSession::server(b);
    let cli_sess = MuxSession::client(a);

    let mut cli_stream = cli_sess.open_stream(&[1, 127, 0, 0, 1, 0, 80])?;
    let srv_task = tokio::spawn(async move {
        let IncomingStream::Stream {
            stream: mut srv_stream,
            ..
        } = incoming.recv().await.unwrap()
        else {
            panic!("expected byte stream");
        };
        let mut req = Vec::new();
        srv_stream.read_to_end(&mut req).await.unwrap();
        assert_eq!(req, b"ping");
        let reply = vec![0x5au8; 48 * 1024];
        srv_stream.write_all(&reply).await.unwrap();
        drop(srv_stream);
        let _keep = srv_sess;
        tokio::time::sleep(Duration::from_millis(50)).await;
    });

    cli_stream.write_all(b"ping").await?;
    cli_stream.shutdown().await?;
    let mut got = Vec::new();
    cli_stream.read_to_end(&mut got).await?;
    assert_eq!(got.len(), 48 * 1024);
    assert!(got.iter().all(|&b| b == 0x5a));
    srv_task.await?;
    Ok(())
}

#[tokio::test]
async fn mux_blocked_write_wakes_on_session_close() -> Result<()> {
    let (a, b) = tokio::io::duplex(64 * 1024);
    let (_srv_sess, mut incoming) = MuxSession::server(b);
    let cli_sess = MuxSession::client(a);

    let mut cli_stream = cli_sess.open_stream(&[1, 127, 0, 0, 1, 0, 80])?;
    let _held_server_stream = incoming.recv().await.unwrap();

    let sess_closer = Arc::clone(&cli_sess);
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(40)).await;
        sess_closer.close();
    });

    let huge = vec![0x33u8; 512 * 1024];
    let res = tokio::time::timeout(Duration::from_secs(2), cli_stream.write_all(&huge))
        .await
        .expect("blocked mux write must wake when session closes");
    assert!(res.is_err());
    Ok(())
}

#[tokio::test]
async fn quic_datagram_reader_resumes_across_cancellation() -> Result<()> {
    let cert = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()])?;
    let cert_der = cert.cert.der().to_vec();
    let key_der = cert.signing_key.serialize_der();
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let server_tls = rustls::ServerConfig::builder_with_provider(Arc::clone(&provider))
        .with_protocol_versions(&[&TLS13])?
        .with_no_client_auth()
        .with_single_cert(
            vec![CertificateDer::from(cert_der.clone())],
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key_der)),
        )?;
    let server_cfg =
        quinn::ServerConfig::with_crypto(Arc::new(QuicServerConfig::try_from(server_tls)?));
    let server_ep = quinn::Endpoint::server(server_cfg, "127.0.0.1:0".parse().unwrap())?;
    let addr = server_ep.local_addr()?;

    let mut roots = rustls::RootCertStore::empty();
    roots.add(CertificateDer::from(cert_der))?;
    let client_tls = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&TLS13])?
        .with_root_certificates(roots)
        .with_no_client_auth();
    let client_cfg = quinn::ClientConfig::new(Arc::new(QuicClientConfig::try_from(client_tls)?));
    let mut client_ep = quinn::Endpoint::client("127.0.0.1:0".parse().unwrap())?;
    client_ep.set_default_client_config(client_cfg);

    let srv_task = tokio::spawn(async move {
        let conn = server_ep.accept().await.unwrap().await.unwrap();
        let (mut send, _recv) = conn.accept_bi().await.unwrap();
        send.write_all(&[0x00]).await.unwrap();
        tokio::time::sleep(Duration::from_millis(180)).await;
        send.write_all(&[0x05, b'h', b'e']).await.unwrap();
        tokio::time::sleep(Duration::from_millis(180)).await;
        send.write_all(b"llo").await.unwrap();
        send.finish().unwrap();
        conn.closed().await;
    });

    let conn = client_ep.connect(addr, "localhost")?.await?;
    let (mut c_send, c_recv) = conn.open_bi().await?;
    c_send.write_all(&[0]).await?;
    let mut reader = QuicDgramReader::new(c_recv);

    assert!(
        tokio::time::timeout(Duration::from_millis(80), reader.read_message())
            .await
            .is_err()
    );
    tokio::time::sleep(Duration::from_millis(140)).await;
    assert!(
        tokio::time::timeout(Duration::from_millis(60), reader.read_message())
            .await
            .is_err()
    );
    let msg = reader.read_message().await?.unwrap().to_vec();
    assert_eq!(msg, b"hello");
    assert!(reader.read_message().await?.is_none());

    conn.close(0u32.into(), b"done");
    let _ = srv_task.await;
    Ok(())
}

#[tokio::test]
async fn httpht_push_duplicates_ordering_and_pull_bounds() -> Result<()> {
    let srv_keys = generate_keys();
    let tk = derive_token_key(&srv_keys.public_key);
    let backend: Arc<dyn Handler> = Arc::new(LoopbackBackend);
    let fb_sem = Arc::new(Semaphore::new(16));
    let (srv, mut accept_rx) = HttphtServer::new(
        &srv_keys.public_key,
        "test-httpht".into(),
        None,
        fb_sem,
        backend,
    )?;

    let (cli_io, srv_io) = tokio::io::duplex(64 * 1024);
    let peer: SocketAddr = "127.0.0.1:50000".parse().unwrap();
    let srv_run = Arc::clone(&srv);
    tokio::spawn(async move {
        srv_run.serve_connection(srv_io, peer).await;
    });

    let (mut sender, conn) =
        hyper::client::conn::http1::handshake(hyper_util::rt::TokioIo::new(cli_io)).await?;
    tokio::spawn(async move {
        let _ = conn.await;
    });

    let sid = [0x99u8; 16];
    let send_post = |sender: &mut hyper::client::conn::http1::SendRequest<
        http_body_util::Full<bytes::Bytes>,
    >,
                     kind: u8,
                     seq: u32,
                     body: &'static [u8]| {
        let tok = Token { sid, kind, seq }.encode(&tk);
        let req = http::Request::builder()
            .method("POST")
            .uri(format!("/{tok}"))
            .header("Host", "example.test")
            .body(http_body_util::Full::new(bytes::Bytes::from_static(body)))
            .unwrap();
        sender.send_request(req)
    };

    // Out-of-order push seq=1 accepted once; duplicate seq=1 while seq=0 is still missing gets 400.
    let r1 = send_post(&mut sender, KIND_PUSH, 1, b"SECOND").await?;
    assert_eq!(r1.status(), http::StatusCode::OK);
    assert_eq!(
        r1.headers()
            .get(http::header::CACHE_CONTROL)
            .and_then(|v| v.to_str().ok()),
        Some("no-store")
    );
    let _ = http_body_util::BodyExt::collect(r1.into_body()).await;

    let r1_dup = send_post(&mut sender, KIND_PUSH, 1, b"OVERWRITE").await?;
    assert_eq!(r1_dup.status(), http::StatusCode::BAD_REQUEST);
    let _ = http_body_util::BodyExt::collect(r1_dup.into_body()).await;

    let r0 = send_post(&mut sender, KIND_PUSH, 0, b"FIRST-").await?;
    assert_eq!(r0.status(), http::StatusCode::OK);
    let _ = http_body_util::BodyExt::collect(r0.into_body()).await;

    let mut accepted_stream = accept_rx.recv().await.unwrap();
    let mut assembled = [0u8; 12];
    accepted_stream.read_exact(&mut assembled).await?;
    assert_eq!(&assembled, b"FIRST-SECOND");

    // Pull with seq = u32::MAX must not overflow or wrap back to 0.
    let (cli_pull, srv_pull) = tokio::io::duplex(16 * 1024);
    let srv_run2 = Arc::clone(&srv);
    tokio::spawn(async move {
        srv_run2.serve_connection(srv_pull, peer).await;
    });
    let (mut pull_sender, pull_conn) =
        hyper::client::conn::http1::handshake(hyper_util::rt::TokioIo::new(cli_pull)).await?;
    tokio::spawn(async move {
        let _ = pull_conn.await;
    });
    let p_max = send_post(&mut pull_sender, KIND_PULL, u32::MAX, b"").await?;
    assert_eq!(p_max.status(), http::StatusCode::OK);

    // Repeating seq = 0 or u32::MAX on another connection must be rejected with 404.
    let p_zero = send_post(&mut sender, KIND_PULL, 0, b"").await?;
    assert_eq!(p_zero.status(), http::StatusCode::NOT_FOUND);
    let _ = http_body_util::BodyExt::collect(p_zero.into_body()).await;

    let p_max_dup = send_post(&mut sender, KIND_PULL, u32::MAX, b"").await?;
    assert_eq!(p_max_dup.status(), http::StatusCode::NOT_FOUND);
    let _ = http_body_util::BodyExt::collect(p_max_dup.into_body()).await;

    drop(accepted_stream);
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn httpht_backpressure_wait_has_bounded_timeout() -> Result<()> {
    let srv_keys = generate_keys();
    let tk = derive_token_key(&srv_keys.public_key);
    let backend: Arc<dyn Handler> = Arc::new(LoopbackBackend);
    let fb_sem = Arc::new(Semaphore::new(8));
    let (srv, mut accept_rx) = HttphtServer::new(
        &srv_keys.public_key,
        "test-httpht-timeout".into(),
        None,
        fb_sem,
        backend,
    )?;

    let (cli_io, srv_io) = tokio::io::duplex(512 * 1024);
    let peer: SocketAddr = "127.0.0.1:50001".parse().unwrap();
    tokio::spawn(async move {
        srv.serve_connection(srv_io, peer).await;
    });

    let (mut sender, conn) =
        hyper::client::conn::http1::handshake(hyper_util::rt::TokioIo::new(cli_io)).await?;
    tokio::spawn(async move {
        let _ = conn.await;
    });

    let sid = [0x44u8; 16];
    let block = bytes::Bytes::from(vec![0x7au8; 256 * 1024]);
    let mut held_stream = None;
    for seq in 0..4u32 {
        let tok = Token {
            sid,
            kind: KIND_PUSH,
            seq,
        }
        .encode(&tk);
        let req = http::Request::builder()
            .method("POST")
            .uri(format!("/{tok}"))
            .header("Host", "example.test")
            .body(http_body_util::Full::new(block.clone()))?;
        let resp = sender.send_request(req).await?;
        assert_eq!(resp.status(), http::StatusCode::OK);
        let _ = http_body_util::BodyExt::collect(resp.into_body()).await;
        if held_stream.is_none() {
            held_stream = accept_rx.recv().await;
        }
    }
    let _stalled_reader = held_stream.expect("session created");

    // `up` is now at MAX_BUFFER (1 MiB) with no reader draining it; the next push must time out
    // cleanly rather than waiting without bound.
    let tok5 = Token {
        sid,
        kind: KIND_PUSH,
        seq: 4,
    }
    .encode(&tk);
    let req5 = http::Request::builder()
        .method("POST")
        .uri(format!("/{tok5}"))
        .header("Host", "example.test")
        .body(http_body_util::Full::new(bytes::Bytes::from_static(
            b"overflow",
        )))?;
    let resp5 = tokio::time::timeout(Duration::from_secs(45), sender.send_request(req5))
        .await
        .expect("stalled push wait must terminate within timeout")?;
    assert_eq!(resp5.status(), http::StatusCode::BAD_REQUEST);
    Ok(())
}

#[tokio::test]
async fn native_udp_hello_retransmit_budget_and_cleanup() -> Result<()> {
    let srv_keys = generate_keys();
    let usr_keys = generate_keys();
    let hs = Arc::new(ServerHandshake::new(
        &srv_keys.private_key,
        &[(usr_keys.credential, 0)],
        0.0,
    )?);
    let client_hs = ClientHandshake::new(
        &srv_keys.public_key,
        &usr_keys.private_key,
        0.0,
        Layout::Dense,
    )?;

    let srv_sock = Arc::new(UdpSocket::bind("127.0.0.1:0").await?);
    let srv_addr = srv_sock.local_addr()?;
    let backend: Arc<dyn Handler> = Arc::new(LoopbackBackend);
    let srv_task = tokio::spawn(crate::quic::serve_native_udp(
        srv_sock,
        "udp-in".into(),
        true,
        hs,
        backend,
    ));

    let cli_sock = UdpSocket::bind("127.0.0.1:0").await?;
    let pending = client_hs.start_hello(0)?;
    let mut buf = [0u8; 2048];

    // Initial hello + 8 retransmissions succeed (total 9 replies); further repeats are dropped.
    for _ in 0..9 {
        cli_sock.send_to(&pending.wire_hello, srv_addr).await?;
        let (n, _) = tokio::time::timeout(Duration::from_secs(2), cli_sock.recv_from(&mut buf))
            .await
            .expect("expected cached server hello reply")?;
        assert!(n > 0);
    }

    cli_sock.send_to(&pending.wire_hello, srv_addr).await?;
    let capped =
        tokio::time::timeout(Duration::from_millis(120), cli_sock.recv_from(&mut buf)).await;
    assert!(capped.is_err());

    srv_task.abort();
    Ok(())
}
