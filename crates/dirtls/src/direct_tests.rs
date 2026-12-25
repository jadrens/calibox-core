//! Loopback tests for Vision CommandPaddingDirect and its boundary rules.
use crate::{
    config::Id,
    transport::{Connection, Transport},
    vision::{CONTINUE, DIRECT, END, Reader, Records, Seed, Switch, Traffic, Writer},
    vless,
};
use anyhow::Result;
use calibox_reality::{
    RealityClientConfig, RealityClientConnection, RealityServerConfig, RealityServerConnection,
};
use std::{
    sync::{Arc, Mutex, atomic::Ordering},
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt, duplex},
    net::{TcpListener, TcpStream},
    time::timeout,
};
use x25519_dalek::{PublicKey, StaticSecret};

pub(crate) fn record(kind: u8, body: &[u8]) -> Vec<u8> {
    let mut data = vec![kind, 3, 3];
    data.extend((body.len() as u16).to_be_bytes());
    data.extend(body);
    data
}
pub(crate) fn random(n: usize) -> Vec<u8> {
    (0..n).map(|_| rand::random()).collect()
}
pub(crate) fn client_hello() -> Vec<u8> {
    let mut body = vec![1, 0, 0, 120];
    body.extend(random(120));
    let mut data = record(22, &body);
    data[2] = 1;
    data
}
pub(crate) fn server_hello(cipher: u16, tls13: bool) -> Vec<u8> {
    let mut body = vec![3, 3];
    body.extend(random(32));
    body.push(32);
    body.extend(random(32));
    body.extend(cipher.to_be_bytes());
    body.push(0);
    let mut extensions = vec![0xff, 1, 0, 1, 0];
    if tls13 {
        extensions.extend([0, 43, 0, 2, 3, 4, 0, 51, 0, 36, 0, 29, 0, 32]);
        extensions.extend(random(32));
    }
    body.extend((extensions.len() as u16).to_be_bytes());
    body.extend(extensions);
    let mut handshake = vec![2, 0];
    handshake.extend((body.len() as u16).to_be_bytes());
    handshake.extend(body);
    record(22, &handshake)
}
pub(crate) const CCS: [u8; 6] = [20, 3, 3, 0, 1, 1];

pub(crate) type Tap = Arc<Mutex<Vec<u8>>>;
/// REALITY client and server transports joined through a byte-recording relay.
pub(crate) async fn tunnel() -> Result<(Transport, Transport, Tap, Tap)> {
    let private = StaticSecret::random_from_rng(rand::rngs::OsRng);
    let short_id = rand::random();
    let client = RealityClientConnection::new(RealityClientConfig {
        public_key: PublicKey::from(&private).to_bytes(),
        server_name: "test.example".into(),
        short_id,
        cipher_suites: vec![],
        mldsa65_verify: None,
        client_version: calibox_reality::DEFAULT_CLIENT_VERSION,
    })?;
    let config = RealityServerConfig {
        private_key: private.to_bytes(),
        short_ids: vec![short_id],
        dest: "test.example".into(),
        max_time_diff: Some(60000),
        min_client_version: None,
        max_client_version: None,
        cipher_suites: vec![],
        mldsa65_seed: None,
    };
    let server = TcpListener::bind("127.0.0.1:0").await?;
    let relay = TcpListener::bind("127.0.0.1:0").await?;
    let (up, down) = (Tap::default(), Tap::default());
    let target = server.local_addr()?;
    let socket = TcpStream::connect(relay.local_addr()?).await?;
    let (inbound, _) = relay.accept().await?;
    let outbound = TcpStream::connect(target).await?;
    let (mut peer, _) = server.accept().await?;
    let (ir, iw) = inbound.into_split();
    let (or, ow) = outbound.into_split();
    for (mut from, mut to, tap) in [
        (
            Box::new(ir) as Box<dyn tokio::io::AsyncRead + Send + Unpin>,
            Box::new(ow) as Box<dyn tokio::io::AsyncWrite + Send + Unpin>,
            up.clone(),
        ),
        (Box::new(or), Box::new(iw), down.clone()),
    ] {
        tokio::spawn(async move {
            let mut data = [0; 4096];
            while let Ok(n) = from.read(&mut data).await {
                if n == 0 {
                    break;
                }
                tap.lock().unwrap().extend(&data[..n]);
                if to.write_all(&data[..n]).await.is_err() {
                    break;
                }
            }
            let _ = to.shutdown().await;
        });
    }
    let accept = async {
        let hello = crate::record(&mut peer).await?;
        let mut conn = RealityServerConnection::new(config)?;
        conn.validate_client_hello(&hello)?;
        conn.build_server_response(vec![])?;
        Ok::<_, anyhow::Error>(Connection::Server(conn).handshake(peer).await?)
    };
    let connect = async { Ok(Connection::Client(client).handshake(socket).await?) };
    let (server, client) = tokio::try_join!(accept, connect)?;
    Ok((client, server, up, down))
}
fn contains(tap: &Tap, needle: &[u8]) -> bool {
    tap.lock()
        .unwrap()
        .windows(needle.len())
        .any(|w| w == needle)
}
async fn expect(io: &mut (impl AsyncReadExt + Unpin), data: &[u8]) -> Result<()> {
    let mut got = vec![0; data.len()];
    timeout(Duration::from_secs(5), io.read_exact(&mut got)).await??;
    anyhow::ensure!(got == data, "payload mismatch");
    Ok(())
}

/// Runs a fake inner TLS session through both Vision relays. Returns whether
/// the post-handshake records crossed the wire without outer encryption.
async fn session(cipher: u16, tls13: bool, direct: bool) -> Result<(bool, bool)> {
    let (client, mut server, up, down) = tunnel().await?;
    let id: Id = rand::random();
    let (mut app, app_side) = duplex(65536);
    let (mut origin, origin_side) = duplex(65536);
    server.write_all(&[0, 0]).await?;
    server.flush().await?;
    let hello = client_hello();
    let c = tokio::spawn(vless::relay(
        vless::VlessStream::plain(client),
        app_side,
        id,
        Seed::standard(),
        true,
        direct,
        &[],
    ));
    let s = tokio::spawn(vless::relay(
        vless::VlessStream::plain(server),
        origin_side,
        id,
        Seed::standard(),
        false,
        direct,
        &[],
    ));
    app.write_all(&hello).await?;
    expect(&mut origin, &hello).await?;
    // Server flight in two writes that split a record: no switch mid-record.
    let mut flight = server_hello(cipher, tls13);
    flight.extend(CCS);
    let encrypted = record(if tls13 { 23 } else { 22 }, &random(1500));
    flight.extend(&encrypted[..700]);
    origin.write_all(&flight).await?;
    origin.flush().await?;
    expect(&mut app, &flight).await?;
    origin.write_all(&encrypted[700..]).await?;
    expect(&mut app, &encrypted[700..]).await?;
    let mut finished = CCS.to_vec();
    finished.extend(record(if tls13 { 23 } else { 22 }, &random(64)));
    app.write_all(&finished).await?;
    expect(&mut origin, &finished).await?;
    if !tls13 {
        // TLS 1.2 ends padding with the first application data record.
        let first = record(23, &random(200));
        app.write_all(&first).await?;
        expect(&mut origin, &first).await?;
        origin.write_all(&first).await?;
        expect(&mut app, &first).await?;
    }
    let (request, response) = (
        record(23, &random(3000)),
        record(23, &random(40000 % 16000)),
    );
    for _ in 0..3 {
        app.write_all(&request).await?;
        expect(&mut origin, &request).await?;
        origin.write_all(&response).await?;
        expect(&mut app, &response).await?;
    }
    let result = (contains(&up, &request), contains(&down, &response));
    // The handshake itself must never be visible.
    assert!(!contains(&up, &hello[..64]) && !contains(&down, &flight[..64]));
    drop(app);
    drop(origin);
    timeout(Duration::from_secs(5), c).await???;
    timeout(Duration::from_secs(5), s).await???;
    Ok(result)
}

#[tokio::test]
async fn tls13_switches_both_directions_to_direct_copy() -> Result<()> {
    for cipher in [0x1301, 0x1302, 0x1303] {
        assert_eq!(session(cipher, true, true).await?, (true, true));
    }
    Ok(())
}
#[tokio::test]
async fn no_direct_copy_for_tls12_ccm8_or_disabled_xtls() -> Result<()> {
    assert_eq!(session(0xc02f, false, true).await?, (false, false));
    assert_eq!(session(0x1305, true, true).await?, (false, false));
    assert_eq!(session(0x1301, true, false).await?, (false, false));
    Ok(())
}

fn frame(id: Option<Id>, command: u8, content: &[u8], pad: usize) -> Vec<u8> {
    let mut data = id.map(Vec::from).unwrap_or_default();
    data.push(command);
    data.extend((content.len() as u16).to_be_bytes());
    data.extend((pad as u16).to_be_bytes());
    data.extend(content);
    data.resize(data.len() + pad, 0);
    data
}
/// Reads every chunk the reader yields from `wire`.
async fn read_all(wire: &[u8], id: Id, switch: Option<Arc<Switch>>) -> Result<Vec<u8>> {
    let mut reader = Reader::with(wire, id, false, Traffic::shared(), switch);
    let mut out = Vec::new();
    while let Some(chunk) = reader.read().await? {
        out.extend(chunk);
    }
    Ok(out)
}

#[tokio::test]
async fn reader_enforces_direct_boundary() -> Result<()> {
    let id: Id = rand::random();
    let mut inner = CCS.to_vec();
    inner.extend(record(23, &random(300)));
    let switch = || Some(Arc::new(Switch::default()));

    // Accepted: frame ends the padded stream exactly on a ciphertext boundary.
    let flag = switch();
    let mut wire = frame(Some(id), CONTINUE, &inner[..100], 7);
    wire.extend(frame(None, DIRECT, &inner[100..], 30));
    assert_eq!(read_all(&wire, id, flag.clone()).await?, inner);
    assert!(flag.unwrap().read.load(Ordering::Acquire));

    // Command 2 is not command 1: without a switchable transport it is refused.
    let err = read_all(&wire, id, None).await.unwrap_err().to_string();
    assert!(err.contains("XTLS is disabled"), "{err}");
    let mut legacy = Reader::new(wire.as_slice(), id, false);
    assert!(legacy.read().await.is_ok());
    assert!(legacy.read().await.is_err());
    // The same bytes with command 1 are fine and do not switch.
    let flag = switch();
    let mut ended = frame(Some(id), END, &inner, 3);
    ended.extend(b"tail");
    assert_eq!(
        read_all(&ended, id, flag.clone()).await?.len(),
        inner.len() + 4
    );
    assert!(!flag.unwrap().read.load(Ordering::Acquire));

    // Rejected: bytes behind the direct frame inside the outer plaintext.
    let mut trailing = wire.clone();
    trailing.extend(record(23, &random(20)));
    assert!(read_all(&trailing, id, switch()).await.is_err());
    // Rejected: switch in the middle of a record.
    let cut = frame(Some(id), DIRECT, &inner[..inner.len() - 1], 0);
    assert!(read_all(&cut, id, switch()).await.is_err());
    // Rejected: no encrypted record seen yet (still plaintext handshake).
    let early = frame(Some(id), DIRECT, &client_hello(), 0);
    assert!(read_all(&early, id, switch()).await.is_err());
    // Rejected: not TLS at all, unknown command, truncated frame.
    assert!(
        read_all(
            &frame(Some(id), DIRECT, b"GET / HTTP/1.1\r\n", 0),
            id,
            switch()
        )
        .await
        .is_err()
    );
    assert!(
        read_all(&frame(Some(id), 3, &inner, 0), id, switch())
            .await
            .is_err()
    );
    assert!(
        read_all(&wire[..wire.len() - 1], id, switch())
            .await
            .is_err()
    );

    // Interop with sing-box / Mihomo (sing-vmess): once TLS 1.3 XTLS has been
    // negotiated via ServerHello on the shared Traffic state, the peer may emit
    // CommandPaddingDirect right after ClientHello + CCS (or as an empty DIRECT
    // frame) and send its first ApplicationData (type 23) record raw.
    let shared_traffic = Traffic::shared();
    {
        let mut sink = Vec::new();
        let mut down_writer = Writer::with(
            &mut sink,
            id,
            Seed::standard(),
            shared_traffic.clone(),
            Some(Arc::new(Switch::default())),
        );
        down_writer.send(&server_hello(0x1301, true)).await?;
    }
    let (mut client, server, _, _) = tunnel().await?;
    let srv_switch = server.switch();
    let mut reader = Reader::with(server, id, false, shared_traffic, Some(srv_switch.clone()));
    let ch = client_hello();
    client
        .write_all(&frame(Some(id), CONTINUE, &ch, 16))
        .await?;
    client.write_all(&frame(None, DIRECT, &CCS, 8)).await?;
    client.flush().await?;
    assert_eq!(reader.read().await?.unwrap(), ch);
    assert_eq!(reader.read().await?.unwrap(), &CCS[..]);
    assert!(reader.direct() && srv_switch.read.load(Ordering::Acquire));
    client.switch().write.store(true, Ordering::Release);
    let raw_finished = record(23, &random(64));
    client.write_all(&raw_finished).await?;
    assert_eq!(reader.read().await?.unwrap(), raw_finished);

    // Interop with sing-vmess 4096-byte buffer split: a 16 KiB TLS 1.3
    // ApplicationData record has its first 4096 bytes wrapped in DIRECT and
    // its remaining 12,310 bytes + subsequent records sent raw.
    let (mut client2, server2, _, _) = tunnel().await?;
    let srv_switch2 = server2.switch();
    let mut reader2 = Reader::with(server2, id, false, Traffic::shared(), Some(srv_switch2));
    let big_app = record(23, &random(16401));
    let next_app = record(23, &random(256));
    client2
        .write_all(&frame(Some(id), CONTINUE, &CCS, 16))
        .await?;
    client2
        .write_all(&frame(None, DIRECT, &big_app[..4096], 3))
        .await?;
    client2.flush().await?;
    assert_eq!(reader2.read().await?.unwrap(), &CCS[..]);
    let mut got_big = reader2.read().await?.unwrap().to_vec();
    assert!(reader2.direct());
    client2.switch().write.store(true, Ordering::Release);
    client2.write_all(&big_app[4096..]).await?;
    client2.write_all(&next_app).await?;
    client2.flush().await?;
    while got_big.len() < big_app.len() + next_app.len() {
        got_big.extend_from_slice(&reader2.read().await?.unwrap());
    }
    assert_eq!(&got_big[..big_app.len()], &big_app[..]);
    assert_eq!(&got_big[big_app.len()..], &next_app[..]);
    // Non-ApplicationData after the split record finishes is still rejected!
    client2.write_all(b"\x16\x03\x03\x00\x05hello").await?;
    assert!(reader2.read().await.is_err());
    Ok(())
}

#[tokio::test]
async fn direct_uplink_must_stay_tls_ciphertext() -> Result<()> {
    let (mut client, server, _, _) = tunnel().await?;
    let id: Id = rand::random();
    let switch = server.switch();
    let mut reader = Reader::with(server, id, false, Traffic::shared(), Some(switch));
    let mut inner = CCS.to_vec();
    inner.extend(record(23, &random(80)));
    client
        .write_all(&frame(Some(id), DIRECT, &inner, 11))
        .await?;
    client.flush().await?;
    assert_eq!(reader.read().await?.unwrap(), inner);
    assert!(reader.direct());
    let raw = client.switch();
    raw.write.store(true, Ordering::Release);
    let good = record(23, &random(500));
    client.write_all(&good).await?;
    assert_eq!(reader.read().await?.unwrap(), good);
    client.write_all(b"\x16\x03\x03\x00\x05hello").await?;
    assert!(reader.read().await.is_err());
    Ok(())
}

#[tokio::test]
async fn outer_record_after_direct_frame_stays_opaque() -> Result<()> {
    let (mut client, server, _, _) = tunnel().await?;
    let id: Id = rand::random();
    let switch = server.switch();
    let mut reader = Reader::with(server, id, false, Traffic::shared(), Some(switch));
    let mut inner = CCS.to_vec();
    inner.extend(record(23, &random(80)));
    // A second outer record after the direct frame instead of raw bytes.
    client
        .write_all(&frame(Some(id), DIRECT, &inner, 0))
        .await?;
    client.flush().await?;
    client.write_all(&record(23, &random(40))).await?;
    client.flush().await?;
    assert_eq!(reader.read().await?.unwrap(), inner);
    // The outer record is itself well-formed ciphertext, so it is relayed as
    // opaque bytes; it is never decrypted or interpreted as Vision again.
    let next = reader.read().await?.unwrap();
    assert_eq!(next[..3], [23, 3, 3]);
    Ok(())
}

#[tokio::test]
async fn writer_emits_direct_only_on_a_record_boundary() -> Result<()> {
    let id: Id = rand::random();
    let commands = |wire: &[u8]| {
        let mut data = &wire[16..];
        let mut out = Vec::new();
        while data.len() >= 5 {
            let len = u16::from_be_bytes([data[1], data[2]]) as usize
                + u16::from_be_bytes([data[3], data[4]]) as usize;
            out.push(data[0]);
            if data[0] != CONTINUE {
                break;
            }
            data = &data[5 + len..];
        }
        out
    };
    let run = async |cipher: u16, tls13: bool, direct: bool| -> Result<Vec<u8>> {
        let mut wire = Vec::new();
        let switch = direct.then(Arc::<Switch>::default);
        let traffic = Traffic::shared();
        let mut writer = Writer::with(&mut wire, id, Seed::standard(), traffic, switch);
        let hello = server_hello(cipher, tls13);
        let app = record(23, &random(9000));
        writer.send(&hello).await?;
        writer.send(&app[..5000]).await?;
        assert!(!writer.direct());
        writer.send(&app[5000..]).await?;
        assert_eq!(writer.direct(), direct && tls13 && cipher != 0x1305);
        writer.send(&app).await?;
        drop(writer);
        assert!(wire.ends_with(&app));
        Ok(commands(&wire))
    };
    // hello, 5000 bytes of a record, then its remainder (two frames: > 8 KiB room).
    assert_eq!(run(0x1301, true, true).await?, [CONTINUE, CONTINUE, DIRECT]);
    assert_eq!(run(0x1301, true, false).await?, [CONTINUE, END]);
    assert_eq!(run(0x1305, true, true).await?, [CONTINUE, END]);
    assert_eq!(run(0xc02f, false, true).await?, [CONTINUE, END]);
    let mut scanner = Records::default();
    scanner.scan(&CCS, false);
    assert!(!scanner.boundary());
    scanner.scan(&record(23, &[1; 9]), false);
    assert!(scanner.boundary());
    scanner.scan(&[23, 3, 3], false);
    assert!(!scanner.boundary());
    Ok(())
}

/// XUDP framing as written by Xray's xudp.PacketWriter and mux server.
#[tokio::test]
async fn xudp_matches_xray_frames() -> Result<()> {
    use calibox_transport::Flow;
    let (client, mut server, _, _) = tunnel().await?;
    let id: Id = rand::random();
    let flow = Flow {
        user: None,
        inbound: String::new(),
        source: "127.0.0.1:1".parse()?,
        host: "dns.example".into(),
        port: 53,
        ingress: Default::default(),
    };
    let mut xudp = vless::Xudp::new(
        vless::VlessStream::plain(client),
        id,
        Seed::standard(),
        true,
    );
    let target = vless::address(&flow)?;
    xudp.send_to(&target, b"one".to_vec(), Some([5; 8])).await?;
    xudp.send_to(&target, b"two".to_vec(), Some([5; 8])).await?;
    let mut peer = Reader::new(&mut server, id, false);
    let mut wire = Vec::new();
    while wire.len() < 62 {
        wire.extend(peer.read().await?.unwrap());
    }
    let address = b"\x00\x35\x02\x0bdns.example";
    let mut expected = vec![0, 28, 0, 0, 1, 1, 2];
    expected.extend(address);
    expected.extend([5; 8]);
    expected.extend(b"\x00\x03one");
    // Keep frames repeat the UDP address.
    expected.extend([0, 20, 0, 0, 2, 1, 2]);
    expected.extend(address);
    expected.extend(b"\x00\x03two");
    assert_eq!(wire, expected);
    drop(peer);

    // Replies: a KeepAlive with payload is discarded, a reply from the
    // resolved IP address is accepted, a foreign session is refused.
    server.write_all(&[0, 0]).await?;
    let mut writer = Writer::new(&mut server, id, Seed::standard());
    let mut reply = vec![0, 4, 0, 0, 4, 1, 0, 2, 9, 9];
    reply.extend([
        0, 12, 0, 0, 2, 1, 2, 0, 53, 1, 192, 0, 2, 1, 0, 2, b'o', b'k',
    ]);
    reply.extend([0, 4, 0, 0, 2, 1, 0, 3, b'y', b'e', b's']);
    reply.extend([0, 4, 0, 7, 2, 1, 0, 1, b'x']);
    writer.send(&reply).await?;
    assert_eq!(
        xudp.receive().await?,
        (Some("192.0.2.1:53".parse()?), b"ok".to_vec())
    );
    assert_eq!(xudp.receive().await?, (None, b"yes".to_vec()));
    assert!(xudp.receive().await.is_err());
    Ok(())
}
