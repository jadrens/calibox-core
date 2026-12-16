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

    fn switch(&self) -> Option<Arc<Switch>> {
        match self {
            Self::Plain(stream) => Some(stream.switch()),
            Self::Encrypted(_) => None,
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

// VLESS v0 addons contain protobuf field 1 (flow). The UDP/443 suffix is local policy.
const VISION: &[u8] = b"\x0a\x10xtls-rprx-vision";
const TCP: u8 = 1;
const MUX: u8 = 3;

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
    if addons != VISION {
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
    let switch = direct.then(|| stream.switch()).flatten();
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

/// One XUDP tunnel, with an explicit UDP destination on Keep frames.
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
    async fn packet(&mut self) -> Result<(BytesMut, Vec<u8>)> {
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
            ensure!(n >= 2, "expected XUDP data");
            packet.advance(2);
            return Ok((meta, packet.to_vec()));
        }
    }
    pub(super) async fn send_to(
        &mut self,
        target: &[u8],
        payload: Vec<u8>,
        global: Option<[u8; 8]>,
    ) -> Result<()> {
        let mut data = vec![0, 0];
        data.extend(self.session);
        data.extend([if self.started { 2 } else { 1 }, 1, 2]);
        data.extend(target);
        if !self.started
            && let Some(id) = global
        {
            data.extend(id);
        }
        let len = u16::try_from(data.len() - 2)?;
        data[..2].copy_from_slice(&len.to_be_bytes());
        data.extend(u16::try_from(payload.len())?.to_be_bytes());
        data.extend(payload);
        self.writer.send(&data).await?;
        self.started = true;
        Ok(())
    }

    pub(super) async fn receive(&mut self) -> Result<(Option<SocketAddr>, Vec<u8>)> {
        let (meta, packet) = self.packet().await?;
        ensure!(
            meta[..2] == self.session && meta[2] == 2,
            "unexpected XUDP session"
        );
        if meta.len() == 4 {
            return Ok((None, packet));
        }
        ensure!(meta[4] == 2, "invalid XUDP destination");
        let mut addr = &meta[5..];
        let peer = destination(&mut addr, SocketAddr::from(([0; 4], 0)), String::new()).await?;
        ensure!(addr.is_empty(), "invalid XUDP reply");
        Ok((
            peer.host
                .parse()
                .ok()
                .map(|ip| SocketAddr::new(ip, peer.port)),
            packet,
        ))
    }

    pub async fn serve(
        mut self,
        source: SocketAddr,
        inbound: String,
        handler: Arc<dyn Handler>,
        user: usize,
    ) -> Result<()> {
        let idle = Duration::from_secs(60);
        let (meta, packet) = tokio::time::timeout(idle, self.packet()).await??;
        ensure!(
            meta.len() > 5 && meta[2] == 1 && meta[4] == 2,
            "expected XUDP start"
        );
        self.session.copy_from_slice(&meta[..2]);
        self.started = true;
        let mut addr = &meta[5..];
        let mut first = destination(&mut addr, source, inbound.clone()).await?;
        first.user = Some(user);
        let handler = if addr.is_empty() || addr == [0; 8] {
            handler
        } else {
            let id = addr.try_into().context("invalid XUDP GlobalID")?;
            handler.clone().udp_endpoint(id).unwrap_or(handler)
        };
        let mut sessions = Sessions::<(String, u16)>::new(2048);
        sessions.set_reply_peer(|target, peer| *target = (peer.ip().to_string(), peer.port()));
        sessions.send(
            (first.host.clone(), first.port),
            &handler,
            first.clone(),
            packet,
        );
        loop {
            tokio::select! {
                _ = tokio::time::sleep(idle) => return Ok(()),
                packet = self.packet() => {
                    let (meta, packet) = packet?;
                    ensure!(meta[..2] == self.session && meta[2] == 2, "unexpected XUDP session");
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
                    sessions.send((flow.host.clone(), flow.port), &handler, flow, packet);
                },
                ((host, port), reply) = sessions.recv() => {
                    let target = address(&Flow { host, port, ..first.clone() })?;
                    tokio::time::timeout(idle, self.send_to(&target, reply, None)).await??;
                },
            }
        }
    }
}
