use crate::{
    Server,
    config::Id,
    encryption::EncryptedStream,
    splice,
    transport::Transport,
    vision::{Reader, Seed, Switch, Traffic, Writer},
};
use anyhow::{Context, Result, ensure};
use bytes::{Buf, BytesMut};
use calibox_transport::{Flow, Handler, udp::Sessions};
use std::{
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    pin::Pin,
    sync::Arc,
    task::{Context as TaskContext, Poll},
    time::Duration,
};
use tokio::io::{
    AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf, ReadHalf, WriteHalf, split,
};

pub enum VlessStream {
    Plain(Box<Transport>),
    Encrypted(Box<EncryptedStream<Transport>>),
}

impl VlessStream {
    pub(crate) fn plain(stream: Transport) -> Self {
        Self::Plain(Box::new(stream))
    }

    fn switch(&self) -> Arc<Switch> {
        match self {
            Self::Plain(stream) => stream.switch(),
            Self::Encrypted(stream) => stream.switch(),
        }
    }
}

impl AsyncRead for VlessStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Plain(s) => Pin::new(s.as_mut()).poll_read(cx, buf),
            Self::Encrypted(s) => Pin::new(s.as_mut()).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for VlessStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        match self.get_mut() {
            Self::Plain(s) => Pin::new(s.as_mut()).poll_write(cx, buf),
            Self::Encrypted(s) => Pin::new(s.as_mut()).poll_write(cx, buf),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Plain(s) => Pin::new(s.as_mut()).poll_flush(cx),
            Self::Encrypted(s) => Pin::new(s.as_mut()).poll_flush(cx),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Plain(s) => Pin::new(s.as_mut()).poll_shutdown(cx),
            Self::Encrypted(s) => Pin::new(s.as_mut()).poll_shutdown(cx),
        }
    }
}

// VLESS v0 addons contain protobuf field 1 (flow) and optional field 2 (seed).
const VISION_FLOW: &str = "xtls-rprx-vision";
const VISION: &[u8] = b"\x0a\x10xtls-rprx-vision";
const TCP: u8 = 1;
const MUX: u8 = 3;

#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct Addons {
    pub flow: String,
    pub seed: Vec<u8>,
}

fn read_varint(buf: &mut &[u8]) -> Result<u64> {
    let mut value = 0u64;
    for shift in (0..64).step_by(7) {
        ensure!(!buf.is_empty(), "truncated protobuf varint");
        let byte = buf[0];
        *buf = &buf[1..];
        if shift == 63 && byte > 0x01 {
            anyhow::bail!("protobuf varint overflow");
        }
        value |= u64::from(byte & 0x7f) << shift;
        if byte & 0x80 == 0 {
            return Ok(value);
        }
    }
    anyhow::bail!("protobuf varint too long")
}

pub(crate) fn decode_addons(mut bytes: &[u8]) -> Result<Addons> {
    let mut addons = Addons::default();
    while !bytes.is_empty() {
        let tag = read_varint(&mut bytes)?;
        let field_number = tag >> 3;
        let wire_type = (tag & 0x07) as u8;
        ensure!(field_number != 0, "invalid protobuf field number 0");
        match wire_type {
            0 => {
                let _ = read_varint(&mut bytes)?;
            }
            1 => {
                ensure!(bytes.len() >= 8, "truncated protobuf 64-bit field");
                bytes = &bytes[8..];
            }
            2 => {
                let len = usize::try_from(read_varint(&mut bytes)?)
                    .context("protobuf length overflow")?;
                ensure!(
                    bytes.len() >= len,
                    "truncated protobuf length-delimited field"
                );
                let (value, rest) = bytes.split_at(len);
                bytes = rest;
                match field_number {
                    1 => {
                        addons.flow = std::str::from_utf8(value)
                            .context("non-UTF-8 VLESS addons flow")?
                            .to_owned();
                    }
                    2 => addons.seed = value.to_vec(),
                    _ => {}
                }
            }
            5 => {
                ensure!(bytes.len() >= 4, "truncated protobuf 32-bit field");
                bytes = &bytes[4..];
            }
            _ => anyhow::bail!("unsupported protobuf wire type {wire_type}"),
        }
    }
    Ok(addons)
}

pub(super) fn address(flow: &Flow) -> Result<Vec<u8>> {
    splice::validate(&flow.host, flow.port)?;
    let mut data = flow.port.to_be_bytes().to_vec();
    match flow.host.parse::<IpAddr>() {
        Ok(IpAddr::V4(ip)) => {
            data.push(1);
            data.extend(ip.octets());
        }
        Ok(IpAddr::V6(ip)) => {
            data.push(3);
            data.extend(ip.octets());
        }
        Err(_) => {
            data.extend([2, flow.host.len() as u8]);
            data.extend(flow.host.as_bytes());
        }
    }
    Ok(data)
}
async fn destination(
    input: &mut (impl AsyncRead + Unpin),
    source: SocketAddr,
    inbound: String,
) -> Result<Flow> {
    let port = input.read_u16().await?;
    let host = match input.read_u8().await? {
        1 => Ipv4Addr::from(input.read_u32().await?).to_string(),
        3 => Ipv6Addr::from(input.read_u128().await?).to_string(),
        2 => {
            let mut name = vec![0; input.read_u8().await? as usize];
            input.read_exact(&mut name).await?;
            String::from_utf8(name)?
        }
        _ => anyhow::bail!("invalid VLESS address type"),
    };
    splice::validate(&host, port)?;
    Ok(Flow {
        user: None,
        host,
        port,
        source,
        inbound,
    })
}
pub async fn request(stream: &mut VlessStream, id: Id, tcp: Option<&Flow>) -> Result<()> {
    let mut data = vec![0];
    data.extend(id);
    data.push(VISION.len() as u8);
    data.extend(VISION);
    if let Some(flow) = tcp {
        data.push(TCP);
        data.extend(address(flow)?);
    } else {
        data.push(MUX);
    }
    stream.write_all(&data).await?;
    stream.flush().await?;
    Ok(())
}

pub enum AcceptOutcome {
    Vless(Id, usize, Box<Seed>, Option<Flow>),
    Fallback(Vec<u8>),
}

pub async fn accept(
    server: &Server,
    stream: &mut VlessStream,
    source: SocketAddr,
    inbound: String,
) -> Result<AcceptOutcome> {
    let mut recorded = Vec::with_capacity(64);
    let version = stream.read_u8().await?;
    recorded.push(version);
    if version != 0 {
        if !server.fallbacks.is_empty() {
            if version.is_ascii_alphabetic() {
                while recorded.len() < 1024 && !recorded.ends_with(b"\n") {
                    match tokio::time::timeout(Duration::from_millis(50), stream.read_u8()).await {
                        Ok(Ok(b)) => recorded.push(b),
                        _ => break,
                    }
                }
            }
            return Ok(AcceptOutcome::Fallback(recorded));
        }
        anyhow::bail!("invalid VLESS version");
    }
    let mut id = [0; 16];
    stream.read_exact(&mut id).await?;
    recorded.extend_from_slice(&id);
    let Some((user, seed)) = server.users.get(&id).cloned() else {
        if !server.fallbacks.is_empty() {
            return Ok(AcceptOutcome::Fallback(recorded));
        }
        anyhow::bail!("unknown VLESS user");
    };
    let addons_len = stream.read_u8().await?;
    recorded.push(addons_len);
    let mut addons = vec![0; addons_len as usize];
    stream.read_exact(&mut addons).await?;
    recorded.extend_from_slice(&addons);
    let valid_flow = decode_addons(&addons)
        .map(|parsed| parsed.flow == VISION_FLOW)
        .unwrap_or(false);
    if !valid_flow {
        if !server.fallbacks.is_empty() {
            return Ok(AcceptOutcome::Fallback(recorded));
        }
        anyhow::bail!("expected Vision flow");
    }
    let cmd = stream.read_u8().await?;
    recorded.push(cmd);
    let mut flow = match cmd {
        TCP => Some(destination(stream, source, inbound).await?),
        MUX if server.udp => None,
        _ => {
            if !server.fallbacks.is_empty() {
                return Ok(AcceptOutcome::Fallback(recorded));
            }
            anyhow::bail!("unsupported VLESS command");
        }
    };
    stream.write_all(&[0, 0]).await?;
    stream.flush().await?;
    if let Some(flow) = &mut flow {
        flow.user = Some(user);
    }
    Ok(AcceptOutcome::Vless(id, user, Box::new(seed), flow))
}

pub async fn relay(
    stream: VlessStream,
    plain: impl AsyncRead + AsyncWrite + Unpin,
    id: Id,
    seed: Seed,
    client: bool,
    direct: bool,
    prefix: &[u8],
) -> Result<()> {
    // Direct copy needs both halves to agree on what the inner handshake was.
    let traffic = Traffic::shared();
    let switch = direct.then(|| stream.switch());
    let (read, write) = split(stream);
    let reader = Reader::with(read, id, client, traffic.clone(), switch.clone());
    let writer = Writer::with(write, id, seed, traffic, switch);
    pump(reader, writer, plain, prefix).await
}

/// The uplink still needs Vision's ciphertext checks. Only a fully flushed
/// CommandPaddingDirect permits raw writes on the downstream socket.
#[cfg(target_os = "linux")]
pub async fn relay_direct(
    stream: Transport,
    output: tokio::net::TcpStream,
    path: calibox_transport::splice::Direct<'_>,
    id: Id,
    seed: Seed,
) -> Result<()> {
    let traffic = Traffic::shared();
    let switch = stream.switch();
    let (read, write) = split(stream);
    let mut reader = Reader::with(read, id, false, traffic.clone(), Some(switch.clone()));
    let mut writer = Writer::with(write, id, seed, traffic, Some(switch));
    let (mut source, mut sink) = path.socket.split();
    let send = async {
        let mut data = vec![0; 16384];
        loop {
            let n = source.read(&mut data).await?;
            if n == 0 {
                return writer.shutdown().await;
            }
            path.meter.download(n);
            writer.send(&data[..n]).await?;
            if writer.direct()
                && let Ok(pipe) = calibox_transport::splice::Pipe::new()
            {
                tracing::debug!("Vision direct download splice");
                pipe.copy(source.as_ref(), &output, |n| path.meter.download(n))
                    .await?;
                return Ok(());
            }
        }
    };
    let receive = async {
        while let Some(data) = reader.read().await? {
            let mut remaining = &data[..];
            while !remaining.is_empty() {
                let n = sink.write(remaining).await?;
                ensure!(n > 0, "empty Vision TCP write");
                path.meter.upload(n);
                remaining = &remaining[n..];
            }
        }
        sink.shutdown().await?;
        Ok::<_, anyhow::Error>(())
    };
    tokio::try_join!(send, receive)?;
    Ok(())
}

/// Vision over a connection upgraded in place: no VLESS header in either
/// direction, no direct copy, and `id` is the per-connection Vision ID.
pub async fn upgraded(
    stream: Transport,
    plain: impl AsyncRead + AsyncWrite + Unpin,
    id: Id,
    seed: Seed,
    client: bool,
    prefix: &[u8],
) -> Result<()> {
    let traffic = Traffic::legacy();
    let (read, write) = split(stream);
    let reader = Reader::with(read, id, client, traffic.clone(), None).bare();
    let writer = Writer::with(write, id, seed, traffic, None);
    pump(reader, writer, plain, prefix).await
}

async fn pump<S: AsyncRead + AsyncWrite + Unpin>(
    mut reader: Reader<ReadHalf<S>>,
    mut writer: Writer<WriteHalf<S>>,
    plain: impl AsyncRead + AsyncWrite + Unpin,
    prefix: &[u8],
) -> Result<()> {
    let (mut source, mut sink) = split(plain);
    let send = async {
        writer.send(prefix).await?;
        let mut data = vec![0; 16384];
        loop {
            let n = source.read(&mut data).await?;
            if n == 0 {
                return writer.shutdown().await;
            }
            writer.send(&data[..n]).await?;
        }
    };
    let receive = async {
        while let Some(data) = reader.read().await? {
            sink.write_all(&data).await?;
            sink.flush().await?;
        }
        sink.shutdown().await?;
        Ok::<_, anyhow::Error>(())
    };
    tokio::try_join!(send, receive)?;
    Ok(())
}

/// Inbound frame parsed on a client XUDP / Mux tunnel.
pub(super) enum XudpFrame {
    Keep {
        session: [u8; 2],
        sender: Option<SocketAddr>,
        payload: Vec<u8>,
    },
    End {
        session: [u8; 2],
    },
}

/// One XUDP / Mux tunnel, supporting both single-session and multi-session UDP.
pub struct Xudp {
    reader: Reader<ReadHalf<VlessStream>>,
    writer: Writer<WriteHalf<VlessStream>>,
    pending: BytesMut,
    session: [u8; 2],
    started: bool,
}
impl Xudp {
    pub fn new(stream: VlessStream, id: Id, seed: Seed, client: bool) -> Self {
        let (read, write) = split(stream);
        Self {
            reader: Reader::new(read, id, client),
            writer: Writer::new(write, id, seed),
            pending: BytesMut::new(),
            session: [0, 0],
            started: false,
        }
    }
    async fn fill(&mut self, size: usize) -> Result<()> {
        while self.pending.len() < size {
            let chunk = self.reader.read().await?.context("XUDP closed")?;
            self.pending.extend(chunk);
        }
        Ok(())
    }
    async fn raw_frame(&mut self) -> Result<(BytesMut, Option<Vec<u8>>)> {
        loop {
            self.fill(2).await?;
            let len = u16::from_be_bytes([self.pending[0], self.pending[1]]) as usize;
            ensure!((4..=272).contains(&len), "invalid XUDP header");
            self.fill(len + 2).await?;
            // Option bit 1 announces a length-prefixed payload.
            let n = if self.pending[5] & 1 == 1 {
                self.fill(len + 4).await?;
                2 + u16::from_be_bytes([self.pending[2 + len], self.pending[3 + len]]) as usize
            } else {
                0
            };
            self.fill(len + 2 + n).await?;
            self.pending.advance(2);
            let meta = self.pending.split_to(len);
            let mut packet = self.pending.split_to(n);
            // Xray discards KeepAlive frames together with their payload.
            if meta[2] == 4 {
                continue;
            }
            let payload = if n >= 2 {
                packet.advance(2);
                Some(packet.to_vec())
            } else {
                None
            };
            return Ok((meta, payload));
        }
    }

    pub(super) async fn send_session_new(
        &mut self,
        session: [u8; 2],
        target: &[u8],
        payload: Vec<u8>,
        global: Option<[u8; 8]>,
    ) -> Result<()> {
        let mut data = vec![0, 0];
        data.extend(session);
        data.extend([1, 1, 2]);
        data.extend(target);
        if let Some(id) = global {
            data.extend(id);
        }
        let len = u16::try_from(data.len() - 2)?;
        data[..2].copy_from_slice(&len.to_be_bytes());
        data.extend(u16::try_from(payload.len())?.to_be_bytes());
        data.extend(payload);
        self.writer.send(&data).await
    }

    pub(super) async fn send_session_keep(
        &mut self,
        session: [u8; 2],
        target: Option<&[u8]>,
        payload: Vec<u8>,
    ) -> Result<()> {
        let mut data = vec![0, 0];
        data.extend(session);
        data.extend([2, 1]);
        if let Some(target) = target {
            data.push(2);
            data.extend(target);
        }
        let len = u16::try_from(data.len() - 2)?;
        data[..2].copy_from_slice(&len.to_be_bytes());
        data.extend(u16::try_from(payload.len())?.to_be_bytes());
        data.extend(payload);
        self.writer.send(&data).await
    }

    pub(super) async fn send_session_end(&mut self, session: [u8; 2]) -> Result<()> {
        let data = [0, 4, session[0], session[1], 3, 0];
        self.writer.send(&data).await
    }

    pub(super) async fn send_to(
        &mut self,
        target: &[u8],
        payload: Vec<u8>,
        global: Option<[u8; 8]>,
    ) -> Result<()> {
        if self.started {
            self.send_session_keep(self.session, Some(target), payload)
                .await
        } else {
            self.send_session_new(self.session, target, payload, global)
                .await?;
            self.started = true;
            Ok(())
        }
    }

    pub(super) async fn receive_frame(&mut self) -> Result<XudpFrame> {
        let (meta, payload) = self.raw_frame().await?;
        let session = [meta[0], meta[1]];
        match meta[2] {
            2 => {
                let payload = payload.context("expected XUDP data")?;
                let sender = if meta.len() == 4 {
                    None
                } else {
                    ensure!(meta[4] == 2, "invalid XUDP destination");
                    let mut addr = &meta[5..];
                    let peer = destination(&mut addr, SocketAddr::from(([0; 4], 0)), String::new())
                        .await?;
                    ensure!(addr.is_empty(), "invalid XUDP reply");
                    peer.host
                        .parse()
                        .ok()
                        .map(|ip| SocketAddr::new(ip, peer.port))
                };
                Ok(XudpFrame::Keep {
                    session,
                    sender,
                    payload,
                })
            }
            3 => Ok(XudpFrame::End { session }),
            _ => anyhow::bail!("unexpected XUDP frame status"),
        }
    }

    pub(super) async fn receive(&mut self) -> Result<(Option<SocketAddr>, Vec<u8>)> {
        match self.receive_frame().await? {
            XudpFrame::Keep {
                session,
                sender,
                payload,
            } => {
                ensure!(session == self.session, "unexpected XUDP session");
                Ok((sender, payload))
            }
            XudpFrame::End { .. } => anyhow::bail!("XUDP session ended"),
        }
    }

    pub async fn serve(
        mut self,
        source: SocketAddr,
        inbound: String,
        handler: Arc<dyn Handler>,
        user: usize,
    ) -> Result<()> {
        type SessionEntry = (Flow, tokio::sync::mpsc::Sender<(Flow, Vec<u8>)>);
        let idle = Duration::from_secs(60);
        let mut active: std::collections::HashMap<[u8; 2], SessionEntry> =
            std::collections::HashMap::new();
        let (reply_tx, mut reply_rx) =
            tokio::sync::mpsc::channel::<([u8; 2], String, u16, Vec<u8>)>(256);

        let deadline = tokio::time::sleep(idle);
        tokio::pin!(deadline);

        loop {
            tokio::select! {
                _ = &mut deadline => return Ok(()),
                frame = self.raw_frame() => {
                    deadline.as_mut().reset(tokio::time::Instant::now() + idle);
                    let (meta, payload) = frame?;
                    let session = [meta[0], meta[1]];
                    match meta[2] {
                        1 => {
                            ensure!(
                                meta.len() > 5 && meta[4] == 2,
                                "expected XUDP start"
                            );
                            let mut addr = &meta[5..];
                            let mut first =
                                destination(&mut addr, source, inbound.clone()).await?;
                            first.user = Some(user);
                            let session_handler = if addr.is_empty() || addr == [0; 8] {
                                handler.clone()
                            } else {
                                let id = addr.try_into().context("invalid XUDP GlobalID")?;
                                handler.clone().udp_endpoint(id).unwrap_or_else(|| handler.clone())
                            };
                            let (tx, mut rx) = tokio::sync::mpsc::channel::<(Flow, Vec<u8>)>(64);
                            let reply_tx = reply_tx.clone();
                            tokio::spawn(async move {
                                let mut sessions = Sessions::<(String, u16)>::new(2048);
                                sessions.set_reply_peer(|target, peer| {
                                    *target = (peer.ip().to_string(), peer.port())
                                });
                                loop {
                                    tokio::select! {
                                        pkt = rx.recv() => {
                                            let Some((flow, data)) = pkt else { break };
                                            sessions.send(
                                                (flow.host.clone(), flow.port),
                                                &session_handler,
                                                flow,
                                                data,
                                            );
                                        }
                                        ((host, port), reply) = sessions.recv() => {
                                            if reply_tx.send((session, host, port, reply)).await.is_err() {
                                                break;
                                            }
                                        }
                                    }
                                }
                            });
                            if let Some(packet) = payload {
                                let _ = tx.try_send((first.clone(), packet));
                            }
                            active.insert(session, (first, tx));
                        }
                        2 => {
                            let Some((first, tx)) = active.get(&session) else {
                                // Notify peer that this session is unknown/closed.
                                let _ = self.send_session_end(session).await;
                                continue;
                            };
                            let packet = payload.context("expected XUDP data")?;
                            let mut flow = if meta.len() == 4 {
                                first.clone()
                            } else {
                                ensure!(meta[4] == 2, "invalid XUDP network");
                                let mut addr = &meta[5..];
                                let flow = destination(&mut addr, source, inbound.clone()).await?;
                                ensure!(addr.is_empty(), "invalid XUDP Keep frame");
                                flow
                            };
                            flow.user = Some(user);
                            // Never wait here: the session task may itself be waiting
                            // for this loop to drain its replies.
                            if let Err(tokio::sync::mpsc::error::TrySendError::Closed(_)) =
                                tx.try_send((flow, packet))
                            {
                                active.remove(&session);
                            }
                        }
                        3 => {
                            active.remove(&session);
                        }
                        _ => anyhow::bail!("unexpected XUDP status"),
                    }
                }
                reply = reply_rx.recv() => {
                    let Some((session, host, port, data)) = reply else {
                        return Ok(());
                    };
                    if let Some((first, _)) = active.get(&session) {
                        deadline.as_mut().reset(tokio::time::Instant::now() + idle);
                        let target = address(&Flow {
                            host,
                            port,
                            ..first.clone()
                        })?;
                        tokio::time::timeout(
                            idle,
                            self.send_session_keep(session, Some(&target), data),
                        )
                        .await??;
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod addons_tests {
    use super::*;
    use crate::{
        config::sample_with_fallback,
        direct_tests::tunnel,
        vision::{CONTINUE, END, Reader, Writer},
    };
    use tokio::io::duplex;

    #[test]
    fn decode_addons_parses_protobuf_fields_and_rejects_malformed() {
        let standard = decode_addons(VISION).unwrap();
        assert_eq!(standard.flow, VISION_FLOW);
        assert!(standard.seed.is_empty());

        // Field 2 (Seed) before field 1 (Flow) plus unknown varint (field 3), fixed64 (field 4),
        // fixed32 (field 5), and unknown length-delimited (field 6).
        let mut custom = vec![
            0x12, 0x04, 1, 2, 3, 4, // field 2 Seed
            0x18, 0xac, 0x02, // field 3 varint
            0x21, 1, 2, 3, 4, 5, 6, 7, 8, // field 4 fixed64
            0x2d, 1, 2, 3, 4, // field 5 fixed32
            0x32, 0x03, b'f', b'o', b'o', // field 6 bytes
        ];
        custom.extend_from_slice(VISION);
        let decoded = decode_addons(&custom).unwrap();
        assert_eq!(decoded.flow, VISION_FLOW);
        assert_eq!(decoded.seed, vec![1, 2, 3, 4]);

        // Field 1 followed by field 2.
        let mut ordered = VISION.to_vec();
        ordered.extend_from_slice(&[0x12, 0x02, 0xaa, 0xbb]);
        let decoded = decode_addons(&ordered).unwrap();
        assert_eq!(decoded.flow, VISION_FLOW);
        assert_eq!(decoded.seed, vec![0xaa, 0xbb]);

        assert_eq!(decode_addons(&[]).unwrap(), Addons::default());

        // Malformed wire cases.
        assert!(decode_addons(&[0x08]).is_err()); // truncated varint value
        assert!(decode_addons(&[0x0a, 0x05, b'a', b'b']).is_err()); // length past end
        assert!(decode_addons(&[0x00, 0x01]).is_err()); // field number 0
        assert!(decode_addons(&[0x0b]).is_err()); // deprecated group wire type 3
        assert!(decode_addons(&[0x0c]).is_err()); // wire type 4
        assert!(decode_addons(&[0x0e]).is_err()); // wire type 6
        assert!(decode_addons(&[0x0f]).is_err()); // wire type 7
        assert!(decode_addons(&[0x0a, 0x02, 0xff, 0xfe]).is_err()); // non-UTF-8 flow
    }

    #[tokio::test]
    async fn accept_supports_protobuf_addons_and_fallback() -> Result<()> {
        let (_out, server, _) = sample_with_fallback(
            443,
            "127.0.0.1:9",
            0,
            vec![crate::config::Fallback {
                name: None,
                alpn: None,
                path: None,
                dest: "127.0.0.1:10".into(),
                xver: 0,
            }],
            None,
            None,
            None,
        )?;
        let id = *server.users.keys().next().unwrap();
        let source: SocketAddr = "127.0.0.1:50000".parse()?;

        // Request with Flow + Seed + unknown protobuf field.
        let (mut client_tr, server_tr, _, _) = tunnel().await?;
        let mut addons = vec![0x12, 0x04, 9, 8, 7, 6, 0x18, 0x01];
        addons.extend_from_slice(VISION);
        let mut req = vec![0u8];
        req.extend_from_slice(&id);
        req.push(addons.len() as u8);
        req.extend_from_slice(&addons);
        req.push(TCP);
        req.extend_from_slice(&443u16.to_be_bytes());
        req.push(2);
        req.push(11);
        req.extend_from_slice(b"example.com");
        client_tr.write_all(&req).await?;
        client_tr.flush().await?;

        let mut vstream = VlessStream::plain(server_tr);
        let outcome = accept(&server, &mut vstream, source, "in".into()).await?;
        match outcome {
            AcceptOutcome::Vless(got_id, _, _, Some(flow)) => {
                assert_eq!(got_id, id);
                assert_eq!(flow.host, "example.com");
                assert_eq!(flow.port, 443);
            }
            _ => anyhow::bail!("expected accepted VLESS flow"),
        }

        // Malformed protobuf addons falls back cleanly when fallbacks exist.
        let (mut client_tr2, server_tr2, _, _) = tunnel().await?;
        let bad_addons = [0x0f, 0x01];
        let mut req2 = vec![0u8];
        req2.extend_from_slice(&id);
        req2.push(bad_addons.len() as u8);
        req2.extend_from_slice(&bad_addons);
        client_tr2.write_all(&req2).await?;
        client_tr2.flush().await?;
        let mut vstream2 = VlessStream::plain(server_tr2);
        let outcome2 = accept(&server, &mut vstream2, source, "in".into()).await?;
        assert!(matches!(outcome2, AcceptOutcome::Fallback(_)));
        Ok(())
    }

    #[tokio::test]
    async fn vision_reader_parses_nonempty_response_addons_and_rejects_malformed() -> Result<()> {
        let id: Id = rand::random();
        let (c_io, mut s_io) = duplex(8192);
        let resp_addons = [
            0x0a, 0x10, b'x', b't', b'l', b's', b'-', b'r', b'p', b'r', b'x', b'-', b'v', b'i',
            b's', b'i', b'o', b'n', 0x12, 0x02, 0xde, 0xad,
        ];
        s_io.write_all(&[0, resp_addons.len() as u8]).await?;
        s_io.write_all(&resp_addons).await?;
        let mut writer = Writer::new(s_io, id, Seed::standard());
        let payload = b"hello-response-addons";
        // Write a framed CONTINUE + END payload directly via Writer.
        writer.send(payload).await?;
        drop(writer);

        let mut reader = Reader::new(c_io, id, true);
        let mut out = Vec::new();
        while let Some(chunk) = reader.read().await? {
            out.extend_from_slice(&chunk);
        }
        assert_eq!(out, payload);

        // Malformed response addons must fail instead of skipping unchecked bytes.
        let (c_bad, mut s_bad) = duplex(4096);
        let bad = [0x0f, 0x01];
        s_bad.write_all(&[0, bad.len() as u8]).await?;
        s_bad.write_all(&bad).await?;
        s_bad.write_all(&id).await?;
        s_bad.write_all(&[END, 0, 1, 0, 0, CONTINUE]).await?;
        let mut bad_reader = Reader::new(c_bad, id, true);
        assert!(bad_reader.read().await.is_err());
        Ok(())
    }
}
