//! End-to-end sniffer verification through the actual CLI, SOCKS5 TCP/UDP, and controller API.
mod common;

use aes::Aes128;
use aes::cipher::{BlockEncrypt, KeyInit, generic_array::GenericArray};
use aes_gcm::{AeadInPlace, Aes128Gcm, Nonce};
use anyhow::{Result, ensure};
use hkdf::Hkdf;
use sha2::Sha256;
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

async fn reserve() -> Result<TcpListener> {
    Ok(common::listen().await?)
}

async fn api(address: SocketAddr, method: &str, path: &str, body: &str) -> Result<String> {
    let mut conn = TcpStream::connect(address).await?;
    let request = format!(
        "{method} {path} HTTP/1.1\r\nHost: {address}\r\nAuthorization: Bearer test-secret\r\nContent-Type: application/json\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{body}",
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

async fn socks_connect_ip(
    address: SocketAddr,
    ip: Ipv4Addr,
    port: u16,
    expect_ok: bool,
) -> Result<TcpStream> {
    let mut conn = TcpStream::connect(address).await?;
    conn.write_all(&[5, 1, 0]).await?;
    assert_eq!(conn.read_u16().await?, 0x0500);
    conn.write_all(&[5, 1, 0, 1]).await?;
    conn.write_all(&ip.octets()).await?;
    conn.write_u16(port).await?;
    let mut reply = [0u8; 10];
    conn.read_exact(&mut reply).await?;
    assert_eq!(reply[0], 5);
    assert_eq!(reply[1] == 0, expect_ok);
    Ok(conn)
}

#[derive(Debug, PartialEq, Eq)]
enum SocksTarget {
    Domain(String, u16),
    Ipv4(Ipv4Addr, u16),
}

async fn accept_upstream_tcp(server: &TcpListener) -> Result<(TcpStream, SocksTarget)> {
    let (mut socket, _) = server.accept().await?;
    let mut greeting = [0u8; 3];
    socket.read_exact(&mut greeting).await?;
    assert_eq!(greeting, [5, 1, 0]);
    socket.write_all(&[5, 0]).await?;

    let mut head = [0u8; 4];
    socket.read_exact(&mut head).await?;
    assert_eq!(&head[..3], &[5, 1, 0]);
    let target = match head[3] {
        1 => {
            let mut ip = [0u8; 4];
            socket.read_exact(&mut ip).await?;
            let port = socket.read_u16().await?;
            SocksTarget::Ipv4(Ipv4Addr::from(ip), port)
        }
        3 => {
            let len = socket.read_u8().await? as usize;
            let mut domain = vec![0u8; len];
            socket.read_exact(&mut domain).await?;
            let port = socket.read_u16().await?;
            SocksTarget::Domain(String::from_utf8(domain)?, port)
        }
        other => anyhow::bail!("unexpected socks5 atyp {other}"),
    };
    socket.write_all(&[5, 0, 0, 1, 127, 0, 0, 1, 0, 0]).await?;
    Ok((socket, target))
}

async fn serve_upstream_udp(server: &TcpListener) -> Result<(TcpStream, SocksTarget, Vec<u8>)> {
    let (mut ctrl, _) = server.accept().await?;
    let mut greeting = [0u8; 3];
    ctrl.read_exact(&mut greeting).await?;
    assert_eq!(greeting, [5, 1, 0]);
    ctrl.write_all(&[5, 0]).await?;

    let mut req = [0u8; 10];
    ctrl.read_exact(&mut req).await?;
    assert_eq!(&req[..4], &[5, 3, 0, 1]);

    let relay = UdpSocket::bind("127.0.0.1:0").await?;
    let relay_addr = relay.local_addr()?;
    let ip = match relay_addr {
        SocketAddr::V4(v4) => v4.ip().octets(),
        SocketAddr::V6(_) => unreachable!(),
    };
    let mut reply = vec![5, 0, 0, 1];
    reply.extend_from_slice(&ip);
    reply.extend_from_slice(&relay_addr.port().to_be_bytes());
    ctrl.write_all(&reply).await?;

    let mut buf = vec![0u8; 4096];
    let (n, peer) = relay.recv_from(&mut buf).await?;
    buf.truncate(n);
    ensure!(buf.len() >= 7 && buf[0] == 0 && buf[1] == 0 && buf[2] == 0);
    let (target, hdr_len) = match buf[3] {
        3 => {
            let dlen = buf[4] as usize;
            let domain = String::from_utf8(buf[5..5 + dlen].to_vec())?;
            let port = u16::from_be_bytes([buf[5 + dlen], buf[6 + dlen]]);
            (SocksTarget::Domain(domain, port), 7 + dlen)
        }
        1 => {
            let ip = Ipv4Addr::new(buf[4], buf[5], buf[6], buf[7]);
            let port = u16::from_be_bytes([buf[8], buf[9]]);
            (SocksTarget::Ipv4(ip, port), 10)
        }
        other => anyhow::bail!("unexpected udp atyp {other}"),
    };
    let payload = buf[hdr_len..].to_vec();

    // Echo back a fixed response with the same SOCKS5 UDP header.
    let mut resp = buf[..hdr_len].to_vec();
    resp.extend_from_slice(b"QUIC-OK");
    relay.send_to(&resp, peer).await?;

    // Later packets must keep the same relay, target and payload.
    let mut next = [0; 4096];
    let (n, next_peer) = relay.recv_from(&mut next).await?;
    assert_eq!(next_peer, peer);
    assert_eq!(&next[..hdr_len], &buf[..hdr_len]);
    assert_eq!(&next[hdr_len..n], b"second");
    relay.send_to(&next[..n], peer).await?;
    // Keep the SOCKS5 control connection open until the client receives the reply.
    Ok((ctrl, target, payload))
}

fn build_client_hello_handshake(sni: &str) -> Vec<u8> {
    let name_bytes = sni.as_bytes();
    let list_len = (3 + name_bytes.len()) as u16;
    let ext_len = 2 + list_len;
    let mut exts = Vec::new();
    exts.extend_from_slice(&0x0000u16.to_be_bytes());
    exts.extend_from_slice(&ext_len.to_be_bytes());
    exts.extend_from_slice(&list_len.to_be_bytes());
    exts.push(0x00);
    exts.extend_from_slice(&(name_bytes.len() as u16).to_be_bytes());
    exts.extend_from_slice(name_bytes);

    let mut body = Vec::new();
    body.extend_from_slice(&[0x03, 0x03]);
    body.extend_from_slice(&[0x11; 32]);
    body.push(0);
    body.extend_from_slice(&2u16.to_be_bytes());
    body.extend_from_slice(&[0x13, 0x01]);
    body.push(1);
    body.push(0);
    body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
    body.extend_from_slice(&exts);

    let mut hs = Vec::with_capacity(4 + body.len());
    hs.push(0x01);
    let len = body.len();
    hs.push(((len >> 16) & 0xff) as u8);
    hs.push(((len >> 8) & 0xff) as u8);
    hs.push((len & 0xff) as u8);
    hs.extend_from_slice(&body);
    hs
}

fn wrap_tls_record(payload: &[u8]) -> Vec<u8> {
    let mut rec = Vec::with_capacity(5 + payload.len());
    rec.push(0x16);
    rec.extend_from_slice(&[0x03, 0x01]);
    rec.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    rec.extend_from_slice(payload);
    rec
}

fn build_quic_v1_initial(sni: &str) -> Vec<u8> {
    let hs = build_client_hello_handshake(sni);
    let dcid = b"\x83\x94\xc8\xf0\x3e\x51\x57\x08";
    let salt = [
        0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17, 0x9a, 0xe6, 0xa4, 0xc8, 0x0c,
        0xad, 0xcc, 0xbb, 0x7f, 0x0a,
    ];
    let push_varint = |out: &mut Vec<u8>, v: u64| {
        if v < 64 {
            out.push(v as u8);
        } else {
            out.extend_from_slice(&((v as u16) | 0x4000).to_be_bytes());
        }
    };
    let mut plaintext = Vec::new();
    plaintext.push(0x06);
    push_varint(&mut plaintext, 0);
    push_varint(&mut plaintext, hs.len() as u64);
    plaintext.extend_from_slice(&hs);

    let pn: u32 = 1;
    let pn_bytes = pn.to_be_bytes();
    let payload_len = (pn_bytes.len() + plaintext.len() + 16) as u64;

    let mut header = Vec::new();
    header.push(0xc3); // Long header + fixed bit + Initial + 4-byte PN
    header.extend_from_slice(&0x0000_0001u32.to_be_bytes());
    header.push(dcid.len() as u8);
    header.extend_from_slice(dcid);
    header.push(0);
    header.push(0);
    push_varint(&mut header, payload_len);
    let pn_offset = header.len();
    header.extend_from_slice(&pn_bytes);

    let expand = |hkdf: &Hkdf<Sha256>, label: &[u8], out: &mut [u8]| {
        let mut info = Vec::new();
        info.extend_from_slice(&(out.len() as u16).to_be_bytes());
        info.push((6 + label.len()) as u8);
        info.extend_from_slice(b"tls13 ");
        info.extend_from_slice(label);
        info.push(0);
        hkdf.expand(&info, out).unwrap();
    };
    let initial_hkdf = Hkdf::<Sha256>::new(Some(&salt), dcid);
    let mut client_secret = [0u8; 32];
    expand(&initial_hkdf, b"client in", &mut client_secret);
    let client_hkdf = Hkdf::<Sha256>::from_prk(&client_secret).unwrap();
    let mut key = [0u8; 16];
    let mut iv = [0u8; 12];
    let mut hp_key = [0u8; 16];
    expand(&client_hkdf, b"quic key", &mut key);
    expand(&client_hkdf, b"quic iv", &mut iv);
    expand(&client_hkdf, b"quic hp", &mut hp_key);

    let mut nonce = iv;
    let pn_u64 = (pn as u64).to_be_bytes();
    for i in 0..8 {
        nonce[4 + i] ^= pn_u64[i];
    }
    let aead = Aes128Gcm::new_from_slice(&key).unwrap();
    let tag = aead
        .encrypt_in_place_detached(Nonce::from_slice(&nonce), &header, &mut plaintext)
        .unwrap();

    let mut packet = header;
    packet.extend_from_slice(&plaintext);
    packet.extend_from_slice(&tag);

    let sample = &packet[pn_offset + 4..pn_offset + 20];
    let hp = Aes128::new_from_slice(&hp_key).unwrap();
    let mut mask = GenericArray::clone_from_slice(sample);
    hp.encrypt_block(&mut mask);
    packet[0] ^= mask[0] & 0x0f;
    for i in 0..4 {
        packet[pn_offset + i] ^= mask[1 + i];
    }
    packet
}

#[tokio::test]
async fn sniffer_tls_http_quic_timeout_and_api_toggle() -> Result<()> {
    timeout(Duration::from_secs(20), exercise()).await?
}

async fn exercise() -> Result<()> {
    let socks = common::reserve()?;
    let api_listener = common::reserve()?;
    let up_tls = reserve().await?;
    let up_http = reserve().await?;
    let up_fallback = reserve().await?;
    let up_quic = reserve().await?;

    let socks_addr = socks.local_addr()?;
    let controller = api_listener.local_addr()?;
    drop((socks, api_listener));

    let dir = tempfile::tempdir()?;
    let config_path = dir.path().join("config.yaml");
    std::fs::write(
        &config_path,
        format!(
            r#"
api:
  enable: true
  listen: {controller}
  secret: test-secret
dns:
  enable: false
sniffer:
  enable: true
  timeout: 80
  override-dest: true
  sniff:
    tls:
      ports: [443]
    http:
      ports: [80]
      override-dest: false
    quic:
      ports: [443]
inbounds:
  - name: local
    type: socks5
    listen: {socks_addr}
outbounds:
  - name: up_tls
    type: socks5
    server: 127.0.0.1
    port: {}
  - name: up_http
    type: socks5
    server: 127.0.0.1
    port: {}
  - name: up_fallback
    type: socks5
    server: 127.0.0.1
    port: {}
  - name: up_quic
    type: socks5
    server: 127.0.0.1
    port: {}
route:
  - DOMAIN,tls-sniffed.example,up_tls
  - DOMAIN,http-sniffed.example,up_http
  - DOMAIN,quic-sniffed.example,up_quic
  - DST-IP-CIDR,198.51.100.30/32,up_fallback,no-resolve
  - MATCH,REJECT
"#,
            up_tls.local_addr()?.port(),
            up_http.local_addr()?.port(),
            up_fallback.local_addr()?.port(),
            up_quic.local_addr()?.port(),
        ),
    )?;

    let mut child = Command::new(env!("CARGO_BIN_EXE_calibox-core"))
        .arg("-c")
        .arg(&config_path)
        .kill_on_drop(true)
        .spawn()?;

    // Wait for controller to become ready.
    let mut ready = false;
    for _ in 0..50 {
        if api(controller, "GET", "/configs", "").await.is_ok() {
            ready = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    ensure!(ready, "calibox-core controller did not start");

    let cfg_resp = api(controller, "GET", "/configs", "").await?;
    ensure!(
        cfg_resp.contains("\"sniffing\":true"),
        "expected sniffing=true: {cfg_resp}"
    );

    // 1. TLS SNI sniffing (fragmented across two writes) + override-destination: true
    let hello = wrap_tls_record(&build_client_hello_handshake("tls-sniffed.example"));
    let (client_res, server_res) = tokio::join!(
        async {
            let mut client =
                socks_connect_ip(socks_addr, Ipv4Addr::new(198, 51, 100, 10), 443, true).await?;
            client.write_all(&hello[..12]).await?;
            tokio::time::sleep(Duration::from_millis(10)).await;
            client.write_all(&hello[12..]).await?;
            let mut reply = [0u8; 6];
            client.read_exact(&mut reply).await?;
            assert_eq!(&reply, b"TLS-OK");
            Ok::<_, anyhow::Error>(())
        },
        async {
            let (mut sock, target) = accept_upstream_tcp(&up_tls).await?;
            assert_eq!(
                target,
                SocksTarget::Domain("tls-sniffed.example".into(), 443)
            );
            let mut got = vec![0u8; hello.len()];
            sock.read_exact(&mut got).await?;
            assert_eq!(got, hello);
            sock.write_all(b"TLS-OK").await?;
            Ok::<_, anyhow::Error>(())
        }
    );
    client_res?;
    server_res?;

    // 2. HTTP Host sniffing with per-protocol override-destination: false
    let http_req = b"GET /test HTTP/1.1\r\nHost: http-sniffed.example\r\n\r\n";
    let (client_res, server_res) = tokio::join!(
        async {
            let mut client =
                socks_connect_ip(socks_addr, Ipv4Addr::new(198, 51, 100, 20), 80, true).await?;
            client.write_all(http_req).await?;
            let mut reply = [0u8; 7];
            client.read_exact(&mut reply).await?;
            assert_eq!(&reply, b"HTTP-OK");
            // The return trip ensures the proxy has recorded the upstream write.
            let response = api(controller, "GET", "/connections", "").await?;
            let (_, body) = response.split_once("\r\n\r\n").unwrap();
            let snapshot: serde_json::Value = serde_json::from_str(body)?;
            let active = snapshot["connections"]
                .as_array()
                .unwrap()
                .iter()
                .find(|conn| conn["chains"][0] == "up_http")
                .unwrap();
            assert_eq!(active["metadata"]["host"], "198.51.100.20");
            assert_eq!(active["metadata"]["sniffHost"], "http-sniffed.example");
            assert_eq!(active["upload"], http_req.len());
            Ok::<_, anyhow::Error>(())
        },
        async {
            let (mut sock, target) = accept_upstream_tcp(&up_http).await?;
            assert_eq!(
                target,
                SocksTarget::Ipv4(Ipv4Addr::new(198, 51, 100, 20), 80)
            );
            let mut got = vec![0u8; http_req.len()];
            sock.read_exact(&mut got).await?;
            assert_eq!(got, http_req);
            sock.write_all(b"HTTP-OK").await?;
            assert_eq!(sock.read(&mut [0]).await?, 0);
            Ok::<_, anyhow::Error>(())
        }
    );
    client_res?;
    server_res?;

    // 3. Server-speaks-first fallback on sniff timeout
    let (client_res, server_res) = tokio::join!(
        async {
            let mut client =
                socks_connect_ip(socks_addr, Ipv4Addr::new(198, 51, 100, 30), 443, true).await?;
            let mut banner = [0u8; 8];
            client.read_exact(&mut banner).await?;
            assert_eq!(&banner, b"BANNER\r\n");
            Ok::<_, anyhow::Error>(())
        },
        async {
            let (mut sock, target) = accept_upstream_tcp(&up_fallback).await?;
            assert_eq!(
                target,
                SocksTarget::Ipv4(Ipv4Addr::new(198, 51, 100, 30), 443)
            );
            sock.write_all(b"BANNER\r\n").await?;
            Ok::<_, anyhow::Error>(())
        }
    );
    client_res?;
    server_res?;

    // 4. QUIC v1 Initial UDP sniffing via SOCKS5 UDP ASSOCIATE
    let quic_pkt = build_quic_v1_initial("quic-sniffed.example");
    let (client_res, server_res) = tokio::join!(
        async {
            let mut ctrl = TcpStream::connect(socks_addr).await?;
            ctrl.write_all(&[5, 1, 0]).await?;
            assert_eq!(ctrl.read_u16().await?, 0x0500);
            ctrl.write_all(&[5, 3, 0, 1, 0, 0, 0, 0, 0, 0]).await?;
            let mut reply = [0u8; 10];
            ctrl.read_exact(&mut reply).await?;
            assert_eq!(&reply[..4], &[5, 0, 0, 1]);
            let relay_ip = Ipv4Addr::new(reply[4], reply[5], reply[6], reply[7]);
            let relay_port = u16::from_be_bytes([reply[8], reply[9]]);
            let relay_addr = SocketAddr::from((relay_ip, relay_port));

            let udp = UdpSocket::bind("127.0.0.1:0").await?;
            let mut dgram = vec![0, 0, 0, 1, 198, 51, 100, 40];
            dgram.extend_from_slice(&443u16.to_be_bytes());
            dgram.extend_from_slice(&quic_pkt);
            udp.send_to(&dgram, relay_addr).await?;

            let mut resp = vec![0u8; 128];
            let n = udp.recv(&mut resp).await?;
            assert_eq!(&resp[..10], &dgram[..10]);
            assert_eq!(&resp[10..n], b"QUIC-OK");
            dgram.truncate(10);
            dgram.extend_from_slice(b"second");
            udp.send_to(&dgram, relay_addr).await?;
            let n = udp.recv(&mut resp).await?;
            assert_eq!(&resp[..n], &dgram);
            Ok::<_, anyhow::Error>(())
        },
        serve_upstream_udp(&up_quic)
    );
    client_res?;
    let (_control, target, payload) = server_res?;
    assert_eq!(
        target,
        SocksTarget::Domain("quic-sniffed.example".into(), 443)
    );
    assert_eq!(payload, quic_pkt);

    // 5. Runtime toggle via PATCH /configs {"sniffing": false}
    api(controller, "PATCH", "/configs", r#"{"sniffing":false}"#).await?;
    let cfg_resp = api(controller, "GET", "/configs", "").await?;
    ensure!(
        cfg_resp.contains("\"sniffing\":false"),
        "expected sniffing=false: {cfg_resp}"
    );
    // With sniffing off, 198.51.100.10:443 hits MATCH,REJECT immediately at SOCKS5 connect.
    let _ = socks_connect_ip(socks_addr, Ipv4Addr::new(198, 51, 100, 10), 443, false).await?;

    let _ = child.kill().await;
    Ok(())
}
