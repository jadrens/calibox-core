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
    future::Future,
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    pin::Pin,
    sync::Arc,
    task::{Context as TaskContext, Poll, ready},
    time::Duration,
};
use tokio::io::{
    AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf, ReadHalf, WriteHalf, split,
};

pub enum VlessStream {
    Plain(Box<Transport>),
    Encrypted(Box<EncryptedStream<Transport>>),
    Raw(calibox_transport::Stream),
}

impl From<Transport> for VlessStream {
    fn from(stream: Transport) -> Self {
        Self::Plain(Box::new(stream))
    }
}

impl VlessStream {
    pub(crate) fn plain(stream: Transport) -> Self {
        Self::Plain(Box::new(stream))
    }

    pub(crate) fn raw(stream: calibox_transport::Stream) -> Self {
        Self::Raw(stream)
    }

    #[cfg(any(target_os = "linux", target_os = "android"))]
    pub fn duplicate_socket(&self) -> io::Result<tokio::net::TcpStream> {
        match self {
            Self::Plain(stream) => stream.duplicate_socket(),
            _ => Err(io::Error::from(io::ErrorKind::Unsupported)),
        }
    }

    pub(crate) fn into_raw(self) -> Result<calibox_transport::Stream> {
        match self {
            Self::Raw(stream) => Ok(stream),
            _ => anyhow::bail!("expected raw VLESS stream"),
        }
    }

    pub(crate) fn is_0rtt(&self) -> bool {
        match self {
            Self::Encrypted(stream) => stream.is_0rtt(),
            _ => false,
        }
    }

    fn switch(&self) -> Arc<Switch> {
        match self {
            Self::Plain(stream) => stream.switch(),
            Self::Encrypted(stream) => stream.switch(),
            Self::Raw(_) => Arc::default(),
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
            Self::Raw(s) => Pin::new(s.as_mut()).poll_read(cx, buf),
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
            Self::Raw(s) => Pin::new(s.as_mut()).poll_write(cx, buf),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Plain(s) => Pin::new(s.as_mut()).poll_flush(cx),
            Self::Encrypted(s) => Pin::new(s.as_mut()).poll_flush(cx),
            Self::Raw(s) => Pin::new(s.as_mut()).poll_flush(cx),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Plain(s) => Pin::new(s.as_mut()).poll_shutdown(cx),
            Self::Encrypted(s) => Pin::new(s.as_mut()).poll_shutdown(cx),
            Self::Raw(s) => Pin::new(s.as_mut()).poll_shutdown(cx),
        }
    }
}

enum ResponseHeaderState {
    Header { buf: [u8; 2], filled: usize },
    Addons { buf: Vec<u8>, filled: usize },
    Ready,
}

pub(crate) type StandardRetryFn = Box<
    dyn FnOnce() -> Pin<Box<dyn Future<Output = Result<calibox_transport::Stream>> + Send>> + Send,
>;
type StandardRetryFut = Pin<Box<dyn Future<Output = Result<calibox_transport::Stream>> + Send>>;

const MAX_ZERO_RTT_REPLAY: usize = 65536;
const EARLY_DATA_COALESCE_DELAY: Duration = Duration::from_millis(20);

enum CoalesceState {
    Idle,
    Waiting(Pin<Box<tokio::time::Sleep>>),
    Flushing,
}

pub(crate) struct StandardClientStream {
    inner: calibox_transport::Stream,
    state: ResponseHeaderState,
    pending_write: Vec<u8>,
    coalesce: CoalesceState,
    retry: Option<StandardRetryFn>,
    replay_buf: Vec<u8>,
    reconnecting: Option<StandardRetryFut>,
}

impl StandardClientStream {
    pub(crate) fn with_options(
        inner: calibox_transport::Stream,
        pending_write: Vec<u8>,
        retry: Option<StandardRetryFn>,
    ) -> Self {
        Self {
            inner,
            state: ResponseHeaderState::Header {
                buf: [0; 2],
                filled: 0,
            },
            pending_write,
            coalesce: CoalesceState::Idle,
            retry,
            replay_buf: Vec::new(),
            reconnecting: None,
        }
    }

    fn poll_reconnecting(&mut self, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        if let Some(fut) = &mut self.reconnecting {
            match ready!(fut.as_mut().poll(cx)) {
                Ok(stream) => {
                    self.inner = stream;
                    self.reconnecting = None;
                    self.state = ResponseHeaderState::Header {
                        buf: [0; 2],
                        filled: 0,
                    };
                }
                Err(e) => {
                    self.reconnecting = None;
                    return Poll::Ready(Err(io::Error::other(e.to_string())));
                }
            }
        }
        Poll::Ready(Ok(()))
    }

    fn poll_drain_pending(&mut self, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        while !self.pending_write.is_empty() {
            let n = ready!(Pin::new(self.inner.as_mut()).poll_write(cx, &self.pending_write))?;
            if n == 0 {
                return Poll::Ready(Err(io::Error::from(io::ErrorKind::WriteZero)));
            }
            self.pending_write.drain(..n);
        }
        Poll::Ready(Ok(()))
    }
}

impl AsyncRead for StandardClientStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        dst: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if dst.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        let this = self.get_mut();
        'outer: loop {
            if this.reconnecting.is_some() {
                ready!(this.poll_reconnecting(cx))?;
            }
            // When 0-RTT WebSocket early-data defers the VLESS header until the first
            // client write, server-first protocols (SSH/SMTP/MySQL) never write before
            // reading the greeting. Bound coalescing to EARLY_DATA_COALESCE_DELAY so the
            // VLESS header and WS upgrade still flush cleanly on server-first streams.
            if !this.pending_write.is_empty() || matches!(this.coalesce, CoalesceState::Flushing) {
                if matches!(this.coalesce, CoalesceState::Idle) {
                    this.coalesce = CoalesceState::Waiting(Box::pin(tokio::time::sleep(
                        EARLY_DATA_COALESCE_DELAY,
                    )));
                }
                if let CoalesceState::Waiting(timer) = &mut this.coalesce {
                    ready!(timer.as_mut().poll(cx));
                    this.coalesce = CoalesceState::Flushing;
                }
                if matches!(this.coalesce, CoalesceState::Flushing) {
                    ready!(this.poll_drain_pending(cx))?;
                    ready!(Pin::new(this.inner.as_mut()).poll_flush(cx))?;
                    this.coalesce = CoalesceState::Idle;
                }
            }
            match &mut this.state {
                ResponseHeaderState::Header { buf, filled } => {
                    while *filled < 2 {
                        let mut rb = ReadBuf::new(&mut buf[*filled..]);
                        match Pin::new(this.inner.as_mut()).poll_read(cx, &mut rb) {
                            Poll::Pending => return Poll::Pending,
                            Poll::Ready(Ok(())) => {}
                            Poll::Ready(Err(e)) => {
                                if *filled == 0
                                    && crate::encryption::is_new_handshake_needed_io(&e)
                                    && let Some(retry_fn) = this.retry.take()
                                {
                                    let replay = std::mem::take(&mut this.replay_buf);
                                    this.reconnecting = Some(Box::pin(async move {
                                        let mut stream = retry_fn().await?;
                                        if !replay.is_empty() {
                                            stream.write_all(&replay).await?;
                                            stream.flush().await?;
                                        }
                                        Ok(stream)
                                    }));
                                    continue 'outer;
                                }
                                return Poll::Ready(Err(e));
                            }
                        }
                        let n = rb.filled().len();
                        if n == 0 {
                            return Poll::Ready(Err(io::Error::new(
                                io::ErrorKind::UnexpectedEof,
                                "truncated VLESS response header",
                            )));
                        }
                        *filled += n;
                    }
                    if buf[0] != 0 {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "invalid VLESS response version",
                        )));
                    }
                    let addons_len = buf[1] as usize;
                    if addons_len == 0 {
                        this.state = ResponseHeaderState::Ready;
                        this.retry = None;
                        this.replay_buf.clear();
                    } else {
                        this.state = ResponseHeaderState::Addons {
                            buf: vec![0u8; addons_len],
                            filled: 0,
                        };
                    }
                }
                ResponseHeaderState::Addons { buf, filled } => {
                    while *filled < buf.len() {
                        let mut rb = ReadBuf::new(&mut buf[*filled..]);
                        let poll = Pin::new(this.inner.as_mut()).poll_read(cx, &mut rb);
                        if let Poll::Ready(res) = poll {
                            res?;
                        } else {
                            return Poll::Pending;
                        }
                        let n = rb.filled().len();
                        if n == 0 {
                            return Poll::Ready(Err(io::Error::new(
                                io::ErrorKind::UnexpectedEof,
                                "truncated VLESS response addons",
                            )));
                        }
                        *filled += n;
                    }
                    decode_addons(buf)
                        .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?;
                    this.state = ResponseHeaderState::Ready;
                    this.retry = None;
                    this.replay_buf.clear();
                }
                ResponseHeaderState::Ready => {
                    return Pin::new(this.inner.as_mut()).poll_read(cx, dst);
                }
            }
        }
    }
}

impl AsyncWrite for StandardClientStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        loop {
            if this.reconnecting.is_some() {
                ready!(this.poll_reconnecting(cx))?;
            }
            if !this.pending_write.is_empty() {
                let prefix_len = this.pending_write.len();
                let mut combined = Vec::with_capacity(prefix_len + buf.len());
                combined.extend_from_slice(&this.pending_write);
                combined.extend_from_slice(buf);
                let n = ready!(Pin::new(this.inner.as_mut()).poll_write(cx, &combined))?;
                if n == 0 {
                    return Poll::Ready(Err(io::Error::from(io::ErrorKind::WriteZero)));
                }
                if n >= prefix_len {
                    this.pending_write.clear();
                    this.coalesce = CoalesceState::Idle;
                    let app_written = n - prefix_len;
                    if this.retry.is_some() && app_written > 0 {
                        if this.replay_buf.len() + app_written <= MAX_ZERO_RTT_REPLAY {
                            this.replay_buf.extend_from_slice(&buf[..app_written]);
                        } else {
                            this.retry = None;
                            this.replay_buf.clear();
                        }
                    }
                    if app_written > 0 || buf.is_empty() {
                        return Poll::Ready(Ok(app_written));
                    }
                    continue;
                }
                this.pending_write.drain(..n);
                continue;
            }
            let n = ready!(Pin::new(this.inner.as_mut()).poll_write(cx, buf))?;
            if this.retry.is_some() && n > 0 {
                if this.replay_buf.len() + n <= MAX_ZERO_RTT_REPLAY {
                    this.replay_buf.extend_from_slice(&buf[..n]);
                } else {
                    this.retry = None;
                    this.replay_buf.clear();
                }
            }
            return Poll::Ready(Ok(n));
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if this.reconnecting.is_some() {
            ready!(this.poll_reconnecting(cx))?;
        }
        ready!(this.poll_drain_pending(cx))?;
        this.coalesce = CoalesceState::Idle;
        Pin::new(this.inner.as_mut()).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if this.reconnecting.is_some() {
            ready!(this.poll_reconnecting(cx))?;
        }
        ready!(this.poll_drain_pending(cx))?;
        this.coalesce = CoalesceState::Idle;
        Pin::new(this.inner.as_mut()).poll_shutdown(cx)
    }
}

// VLESS v0 addons contain protobuf field 1 (flow) and optional field 2 (seed).
const VISION_FLOW: &str = "xtls-rprx-vision";
const VISION: &[u8] = b"\x0a\x10xtls-rprx-vision";
const TCP: u8 = 1;
const UDP: u8 = 2;
const MUX: u8 = 3;

pub enum StandardCommand {
    Tcp(Flow),
    Udp(Flow),
    Mux,
}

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
        ingress: Default::default(),
    })
}
pub(crate) fn encode_request(id: Id, addons: &[u8], tcp: Option<&Flow>) -> Result<Vec<u8>> {
    let mut data = vec![0];
    data.extend(id);
    data.push(addons.len() as u8);
    data.extend(addons);
    if let Some(flow) = tcp {
        data.push(TCP);
        data.extend(address(flow)?);
    } else {
        data.push(MUX);
    }
    Ok(data)
}

async fn send_request(
    stream: &mut VlessStream,
    id: Id,
    addons: &[u8],
    tcp: Option<&Flow>,
) -> Result<()> {
    let data = encode_request(id, addons, tcp)?;
    stream.write_all(&data).await?;
    stream.flush().await?;
    Ok(())
}

pub async fn request(stream: &mut VlessStream, id: Id, tcp: Option<&Flow>) -> Result<()> {
    send_request(stream, id, VISION, tcp).await
}

pub async fn request_standard(stream: &mut VlessStream, id: Id, tcp: Option<&Flow>) -> Result<()> {
    send_request(stream, id, &[], tcp).await
}

pub(crate) fn encode_request_standard(id: Id, tcp: Option<&Flow>) -> Result<Vec<u8>> {
    encode_request(id, &[], tcp)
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
    let fallbacks = server.fallbacks();
    let mut recorded = Vec::with_capacity(64);
    let version = stream.read_u8().await?;
    recorded.push(version);
    if version != 0 {
        if !fallbacks.is_empty() {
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
        if !fallbacks.is_empty() {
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
        if !fallbacks.is_empty() {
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
            if !fallbacks.is_empty() {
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

pub async fn accept_standard(
    server: &Server,
    stream: &mut VlessStream,
    source: SocketAddr,
    inbound: String,
) -> Result<(usize, StandardCommand)> {
    let version = stream.read_u8().await?;
    ensure!(version == 0, "invalid VLESS version");
    let mut id = [0; 16];
    stream.read_exact(&mut id).await?;
    let (user, _) = server
        .users
        .get(&id)
        .cloned()
        .context("unknown VLESS user")?;
    let addons_len = stream.read_u8().await?;
    if addons_len > 0 {
        let mut addons = vec![0; addons_len as usize];
        stream.read_exact(&mut addons).await?;
        let parsed = decode_addons(&addons)?;
        ensure!(
            parsed.flow.is_empty(),
            "unexpected VLESS flow for standard inbound"
        );
    }
    let cmd = stream.read_u8().await?;
    let parsed = match cmd {
        TCP => {
            let mut flow = destination(stream, source, inbound).await?;
            flow.user = Some(user);
            StandardCommand::Tcp(flow)
        }
        UDP if server.udp => {
            let mut flow = destination(stream, source, inbound).await?;
            flow.user = Some(user);
            StandardCommand::Udp(flow)
        }
        MUX if server.udp => StandardCommand::Mux,
        _ => anyhow::bail!("unsupported VLESS command"),
    };
    stream.write_all(&[0, 0]).await?;
    stream.flush().await?;
    Ok((user, parsed))
}

pub async fn serve_udp_stream(
    stream: &mut calibox_transport::Stream,
    flow: Flow,
    handler: Arc<dyn Handler>,
) -> Result<()> {
    let idle = Duration::from_secs(60);
    if let Some(mut assoc) = handler.associate(flow.clone()).await? {
        let mut len_buf = [0u8; 2];
        let mut len_read = 0usize;
        let idle_sleep = tokio::time::sleep(idle);
        tokio::pin!(idle_sleep);
        loop {
            tokio::select! {
                read_res = stream.read(&mut len_buf[len_read..]) => {
                    match read_res {
                        Ok(0) => return Ok(()),
                        Ok(n) => {
                            len_read += n;
                            idle_sleep.as_mut().reset(tokio::time::Instant::now() + idle);
                            if len_read < 2 {
                                continue;
                            }
                            len_read = 0;
                            let len = usize::from(u16::from_be_bytes(len_buf));
                            let mut payload = vec![0u8; len];
                            if len > 0 {
                                tokio::time::timeout(idle, stream.read_exact(&mut payload)).await??;
                            }
                            assoc.send(payload).await?;
                        }
                        Err(err) if err.kind() == io::ErrorKind::UnexpectedEof => return Ok(()),
                        Err(err) => return Err(err.into()),
                    }
                }
                () = &mut idle_sleep => return Ok(()),
                reply = assoc.recv() => {
                    let payload = reply?;
                    idle_sleep.as_mut().reset(tokio::time::Instant::now() + idle);
                    let Ok(len) = u16::try_from(payload.len()) else {
                        continue;
                    };
                    stream.write_all(&len.to_be_bytes()).await?;
                    if !payload.is_empty() {
                        stream.write_all(&payload).await?;
                    }
                    stream.flush().await?;
                }
            }
        }
    }

    let mut len_buf = [0u8; 2];
    loop {
        match tokio::time::timeout(idle, stream.read_exact(&mut len_buf)).await {
            Ok(Ok(_)) => {
                let len = usize::from(u16::from_be_bytes(len_buf));
                let mut payload = vec![0u8; len];
                if len > 0 {
                    tokio::time::timeout(idle, stream.read_exact(&mut payload)).await??;
                }
                let reply = handler.exchange(flow.clone(), payload).await?;
                let Ok(rlen) = u16::try_from(reply.len()) else {
                    continue;
                };
                stream.write_all(&rlen.to_be_bytes()).await?;
                if !reply.is_empty() {
                    stream.write_all(&reply).await?;
                }
                stream.flush().await?;
            }
            Ok(Err(err)) if err.kind() == io::ErrorKind::UnexpectedEof => return Ok(()),
            Ok(Err(err)) => return Err(err.into()),
            Err(_) => return Ok(()),
        }
    }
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
    let activity = crate::HalfCloseActivity::new();
    let (read, write) = split(crate::ActivityIo::new(stream, activity.clone()));
    let reader = Reader::with(read, id, client, traffic.clone(), switch.clone());
    let writer = Writer::with(write, id, seed, traffic, switch);
    pump(reader, writer, plain, prefix, activity).await
}

/// The uplink still needs Vision's ciphertext checks. Only a fully flushed
/// CommandPaddingDirect permits raw writes on the downstream socket.
#[cfg(any(target_os = "linux", target_os = "android"))]
pub async fn relay_direct(
    stream: Transport,
    output: tokio::net::TcpStream,
    path: calibox_transport::splice::Direct<'_>,
    id: Id,
    seed: Seed,
) -> Result<()> {
    relay_direct_with(stream.into(), output, path, id, seed, false, &[]).await
}

#[cfg(any(target_os = "linux", target_os = "android"))]
pub async fn relay_direct_with(
    stream: VlessStream,
    output: tokio::net::TcpStream,
    path: calibox_transport::splice::Direct<'_>,
    id: Id,
    seed: Seed,
    client: bool,
    prefix: &[u8],
) -> Result<()> {
    let activity = crate::HalfCloseActivity::new();
    let out_activity = activity.clone();
    let in_activity = activity.clone();
    let traffic = Traffic::shared();
    let switch = stream.switch();
    let (read, write) = split(crate::ActivityIo::new(stream, activity.clone()));
    let mut reader = Reader::with(read, id, client, traffic.clone(), Some(switch.clone()));
    let mut writer = Writer::with(write, id, seed, traffic, Some(switch));
    let (mut source, mut sink) = path.socket.split();
    let record_out = |n: usize| {
        if n > 0 {
            out_activity.touch();
        }
        if client {
            path.meter.upload(n);
        } else {
            path.meter.download(n);
        }
    };
    let record_in = |n: usize| {
        if n > 0 {
            in_activity.touch();
        }
        if client {
            path.meter.download(n);
        } else {
            path.meter.upload(n);
        }
    };
    let send = async {
        if !prefix.is_empty() {
            out_activity.touch();
            writer.send(prefix).await?;
        }
        let mut data = vec![0; 16384];
        loop {
            let n = source.read(&mut data).await?;
            if n == 0 {
                return writer.shutdown().await;
            }
            record_out(n);
            writer.send(&data[..n]).await?;
            if writer.direct()
                && let Ok(pipe) = calibox_transport::splice::Pipe::new()
            {
                tracing::debug!("Vision direct splice");
                pipe.copy(source.as_ref(), &output, record_out).await?;
                return Ok(());
            }
        }
    };
    let receive = async {
        while let Some(data) = reader.read().await? {
            if !data.is_empty() {
                in_activity.touch();
            }
            let mut remaining = &data[..];
            while !remaining.is_empty() {
                let n = sink.write(remaining).await?;
                ensure!(n > 0, "empty Vision TCP write");
                record_in(n);
                remaining = &remaining[n..];
            }
        }
        sink.shutdown().await?;
        Ok::<_, anyhow::Error>(())
    };
    crate::join_half_close(send, receive, activity).await?;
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
    let activity = crate::HalfCloseActivity::new();
    let (read, write) = split(crate::ActivityIo::new(stream, activity.clone()));
    let reader = Reader::with(read, id, client, traffic.clone(), None).bare();
    let writer = Writer::with(write, id, seed, traffic, None);
    pump(reader, writer, plain, prefix, activity).await
}

async fn pump<S: AsyncRead + AsyncWrite + Unpin>(
    mut reader: Reader<ReadHalf<S>>,
    mut writer: Writer<WriteHalf<S>>,
    plain: impl AsyncRead + AsyncWrite + Unpin,
    prefix: &[u8],
    activity: crate::HalfCloseActivity,
) -> Result<()> {
    let send_activity = activity.clone();
    let recv_activity = activity.clone();
    let (mut source, mut sink) = split(crate::ActivityIo::new(plain, activity.clone()));
    let send = async {
        if !prefix.is_empty() {
            send_activity.touch();
        }
        writer.send(prefix).await?;
        let mut data = vec![0; 16384];
        loop {
            let n = source.read(&mut data).await?;
            if n == 0 {
                return writer.shutdown().await;
            }
            send_activity.touch();
            writer.send(&data[..n]).await?;
        }
    };
    let receive = async {
        while let Some(data) = reader.read().await? {
            if !data.is_empty() {
                recv_activity.touch();
            }
            sink.write_all(&data).await?;
        }
        sink.shutdown().await?;
        Ok::<_, anyhow::Error>(())
    };
    crate::join_half_close(send, receive, activity).await?;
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

enum MuxReader {
    Vision(Reader<ReadHalf<VlessStream>>),
    Raw {
        socket: ReadHalf<VlessStream>,
        response: bool,
        buf: BytesMut,
    },
}

impl MuxReader {
    async fn read(&mut self) -> Result<Option<BytesMut>> {
        match self {
            Self::Vision(reader) => reader.read().await,
            Self::Raw {
                socket,
                response,
                buf,
            } => {
                while *response {
                    if buf.len() >= 2 {
                        ensure!(buf[0] == 0, "invalid VLESS response");
                        let total = 2 + usize::from(buf[1]);
                        if buf.len() >= total {
                            if buf[1] > 0 {
                                decode_addons(&buf[2..total])
                                    .context("invalid VLESS response addons")?;
                            }
                            buf.advance(total);
                            *response = false;
                            if !buf.is_empty() {
                                return Ok(Some(buf.split()));
                            }
                            break;
                        }
                    }
                    if socket.read_buf(buf).await? == 0 {
                        if buf.is_empty() {
                            anyhow::bail!("truncated VLESS response");
                        }
                        anyhow::bail!("truncated VLESS response addons");
                    }
                }
                if !buf.is_empty() {
                    return Ok(Some(buf.split()));
                }
                buf.reserve(4096);
                if socket.read_buf(buf).await? == 0 {
                    return Ok(None);
                }
                Ok(Some(buf.split()))
            }
        }
    }
}

enum MuxWriter {
    Vision(Writer<WriteHalf<VlessStream>>),
    Raw(WriteHalf<VlessStream>),
}

impl MuxWriter {
    async fn send(&mut self, data: &[u8]) -> Result<()> {
        match self {
            Self::Vision(writer) => writer.send(data).await,
            Self::Raw(socket) => {
                socket.write_all(data).await?;
                socket.flush().await?;
                Ok(())
            }
        }
    }
}

/// One XUDP / Mux tunnel, supporting both single-session and multi-session UDP.
pub struct Xudp {
    reader: MuxReader,
    writer: MuxWriter,
    pending: BytesMut,
    session: [u8; 2],
    started: bool,
}
impl Xudp {
    pub fn new(stream: VlessStream, id: Id, seed: Seed, client: bool) -> Self {
        let (read, write) = split(stream);
        Self {
            reader: MuxReader::Vision(Reader::new(read, id, client)),
            writer: MuxWriter::Vision(Writer::new(write, id, seed)),
            pending: BytesMut::new(),
            session: [0, 0],
            started: false,
        }
    }

    pub fn new_raw(stream: VlessStream, client: bool) -> Self {
        let (read, write) = split(stream);
        Self {
            reader: MuxReader::Raw {
                socket: read,
                response: client,
                buf: BytesMut::with_capacity(4096),
            },
            writer: MuxWriter::Raw(write),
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
            ensure!((4..=512).contains(&len), "invalid XUDP header");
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
        loop {
            let (meta, payload) = self.raw_frame().await?;
            let session = [meta[0], meta[1]];
            match meta[2] {
                2 => {
                    let Some(payload) = payload else {
                        continue;
                    };
                    let sender = if meta.len() == 4 {
                        None
                    } else {
                        ensure!(meta[4] == 2, "invalid XUDP destination");
                        let mut addr = &meta[5..];
                        let peer =
                            destination(&mut addr, SocketAddr::from(([0; 4], 0)), String::new())
                                .await?;
                        ensure!(addr.is_empty(), "invalid XUDP reply");
                        peer.host
                            .parse()
                            .ok()
                            .map(|ip| SocketAddr::new(ip, peer.port))
                    };
                    return Ok(XudpFrame::Keep {
                        session,
                        sender,
                        payload,
                    });
                }
                3 => return Ok(XudpFrame::End { session }),
                _ => anyhow::bail!("unexpected XUDP frame status"),
            }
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
                            const MAX_XUDP_SESSIONS: usize = 512;
                            if active.len() >= MAX_XUDP_SESSIONS {
                                active.retain(|_, (_, tx)| !tx.is_closed());
                                if active.len() >= MAX_XUDP_SESSIONS {
                                    continue;
                                }
                            }
                            let mut addr = &meta[5..];
                            let mut first =
                                destination(&mut addr, source, inbound.clone()).await?;
                            first.user = Some(user);
                            let option_data = meta[3] & 1 == 1;
                            let session_handler =
                                if option_data && addr.len() >= 8 && addr[..8] != [0; 8] {
                                    let id: [u8; 8] = addr[..8].try_into().unwrap();
                                    handler
                                        .clone()
                                        .udp_endpoint(id)
                                        .unwrap_or_else(|| handler.clone())
                                } else {
                                    handler.clone()
                                };
                            let (tx, mut rx) = tokio::sync::mpsc::channel::<(Flow, Vec<u8>)>(64);
                            let reply_tx = reply_tx.clone();
                            tokio::spawn(async move {
                                let mut sessions = Sessions::<(String, u16)>::new(2048);
                                sessions.set_reply_peer(|target, peer| {
                                    *target = (peer.ip().to_string(), peer.port())
                                });
                                let session_deadline = tokio::time::sleep(idle);
                                tokio::pin!(session_deadline);
                                loop {
                                    tokio::select! {
                                        pkt = rx.recv() => {
                                            let Some((flow, data)) = pkt else { break };
                                            session_deadline.as_mut().reset(tokio::time::Instant::now() + idle);
                                            sessions.send(
                                                (flow.host.clone(), flow.port),
                                                &session_handler,
                                                flow,
                                                data,
                                            );
                                        }
                                        ((host, port), reply) = sessions.recv() => {
                                            session_deadline.as_mut().reset(tokio::time::Instant::now() + idle);
                                            if reply_tx.send((session, host, port, reply)).await.is_err() {
                                                break;
                                            }
                                        }
                                        _ = &mut session_deadline => break,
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
                            let Some(packet) = payload else {
                                continue;
                            };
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
                rxcap: None,
                txcap: None,
            }],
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

    #[tokio::test]
    async fn deferred_pending_write_flushes_on_server_first_read() -> Result<()> {
        let id: Id = rand::random();
        let flow = Flow {
            user: None,
            host: "127.0.0.1".into(),
            port: 2222,
            source: "127.0.0.1:50000".parse()?,
            inbound: "in".into(),
            ingress: Default::default(),
        };
        let header = encode_request_standard(id, Some(&flow))?;
        let (c_raw, s_raw) = duplex(16384);
        let ws_opts = crate::ws::WsConfig {
            path: Some("/ws".into()),
            max_early_data: Some(2048),
            ..Default::default()
        }
        .validate(false)?;

        let srv_opts = ws_opts.clone();
        let server_task = tokio::spawn(async move {
            let mut ws_srv = crate::ws::accept_ws(s_raw, &srv_opts).await?;
            let mut got_hdr = vec![0u8; header.len()];
            ws_srv.read_exact(&mut got_hdr).await?;
            assert_eq!(got_hdr, header);
            ws_srv.write_all(&[0, 0]).await?;
            ws_srv.write_all(b"SSH-2.0-ServerFirst\r\n").await?;
            ws_srv.flush().await?;
            Ok::<_, anyhow::Error>(())
        });

        let ws_cli = crate::ws::connect_ws(c_raw, "localhost", 80, false, &ws_opts).await?;
        let mut client = StandardClientStream::with_options(
            ws_cli,
            encode_request_standard(id, Some(&flow))?,
            None,
        );
        let mut banner = [0u8; 21];
        tokio::time::timeout(Duration::from_secs(2), client.read_exact(&mut banner)).await??;
        assert_eq!(&banner, b"SSH-2.0-ServerFirst\r\n");
        server_task.await??;
        Ok(())
    }
}
