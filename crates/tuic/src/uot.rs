//! `sing/common/uot` (UDP-over-TCP) v1 and v2 support for TUIC `udp-over-stream`.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Result, bail, ensure};
use async_trait::async_trait;
use bytes::{Buf, BytesMut};
use calibox_transport::udp::Datagram;
use calibox_transport::{AddressFormat, Flow, Handler, Host, Origin, Stream, Target};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::mpsc::{self, error::TrySendError};
use tokio::task::JoinSet;
use tokio::time::timeout;

pub const UOT_V2_MAGIC: &str = "sp.v2.udp-over-tcp.arpa";
pub const UOT_V1_MAGIC: &str = "sp.udp-over-tcp.arpa";

const SETUP_TIMEOUT: Duration = Duration::from_secs(10);
const IDLE: Duration = Duration::from_secs(120);
const MAX_SESSIONS: usize = 512;
const QUEUE_DEPTH: usize = 16;
const MAX_PACKET: usize = u16::MAX as usize;

/// `sing/common/uot` packet address format (`ipv4 = 0`, `ipv6 = 1`, `domain = 2`).
pub const PACKET_ADDRESS: AddressFormat = AddressFormat {
    ipv4: 0,
    ipv6: 1,
    domain: 2,
    port_first: false,
};

pub fn v2_target() -> Target {
    Target::new(Host::Domain(UOT_V2_MAGIC.to_string()), 0)
}

pub fn v1_target() -> Target {
    Target::new(Host::Domain(UOT_V1_MAGIC.to_string()), 0)
}

pub fn is_uot_magic(target: &Target) -> Option<u8> {
    let Host::Domain(domain) = &target.host else {
        return None;
    };
    if domain.eq_ignore_ascii_case(UOT_V2_MAGIC) {
        Some(2)
    } else if domain.eq_ignore_ascii_case(UOT_V1_MAGIC) {
        Some(1)
    } else {
        None
    }
}

async fn write_frame<W: AsyncWrite + Unpin>(
    writer: &mut W,
    addr: Option<&Target>,
    data: &[u8],
) -> Result<()> {
    ensure!(data.len() <= MAX_PACKET, "oversized UoT UDP payload");
    let mut header = Vec::with_capacity(64 + data.len());
    if let Some(addr) = addr {
        PACKET_ADDRESS.put(&mut header, addr)?;
    }
    header.extend_from_slice(&(data.len() as u16).to_be_bytes());
    header.extend_from_slice(data);
    writer.write_all(&header).await?;
    writer.flush().await?;
    Ok(())
}

struct FrameReader {
    buf: BytesMut,
}

impl FrameReader {
    fn new() -> Self {
        Self {
            buf: BytesMut::with_capacity(4096),
        }
    }

    async fn read_frame<R: AsyncRead + Unpin>(
        &mut self,
        reader: &mut R,
        with_addr: bool,
    ) -> Result<(Option<Target>, Vec<u8>)> {
        loop {
            if let Some((consumed, addr, data)) = try_parse_frame(&self.buf, with_addr)? {
                self.buf.advance(consumed);
                return Ok((addr, data));
            }
            if reader.read_buf(&mut self.buf).await? == 0 {
                bail!("unexpected EOF reading UoT frame");
            }
        }
    }
}

type ParsedFrame = (usize, Option<Target>, Vec<u8>);

pub(crate) fn try_parse_frame(buf: &[u8], with_addr: bool) -> Result<Option<ParsedFrame>> {
    let (addr, rest) = if with_addr {
        let Some((addr, rest)) = PACKET_ADDRESS.split(buf)? else {
            return Ok(None);
        };
        (Some(addr), rest)
    } else {
        (None, buf)
    };
    let Some((len, rest)) = rest.split_first_chunk::<2>() else {
        return Ok(None);
    };
    let Some((data, rest)) = rest.split_at_checked(u16::from_be_bytes(*len).into()) else {
        return Ok(None);
    };
    Ok(Some((buf.len() - rest.len(), addr, data.to_vec())))
}

/// Client-side UoT v2 datagram association over a TUIC `Connect` stream.
pub struct UotDatagram {
    stream: Stream,
    reader: FrameReader,
    target: Target,
    is_connect: bool,
    last_peer: Option<SocketAddr>,
}

impl UotDatagram {
    pub fn connect_v1(stream: Stream, target: Target) -> Self {
        Self {
            stream,
            reader: FrameReader::new(),
            target,
            is_connect: false,
            last_peer: None,
        }
    }

    pub async fn connect(stream: Stream, target: Target) -> Result<Self> {
        Self::connect_with_mode(stream, target, false).await
    }

    pub async fn connect_with_mode(
        mut stream: Stream,
        target: Target,
        is_connect: bool,
    ) -> Result<Self> {
        let mut header = Vec::with_capacity(32);
        header.push(u8::from(is_connect));
        AddressFormat::SOCKS.put(&mut header, &target)?;
        stream.write_all(&header).await?;
        stream.flush().await?;
        Ok(Self {
            stream,
            reader: FrameReader::new(),
            target,
            is_connect,
            last_peer: None,
        })
    }
}

#[async_trait]
impl Datagram for UotDatagram {
    async fn send(&mut self, packet: Vec<u8>) -> Result<()> {
        let addr = (!self.is_connect).then_some(&self.target);
        timeout(SETUP_TIMEOUT, write_frame(&mut self.stream, addr, &packet)).await?
    }

    async fn recv(&mut self) -> Result<Vec<u8>> {
        let Self {
            stream,
            reader,
            is_connect,
            last_peer,
            target,
        } = self;
        timeout(IDLE, async {
            let (addr, data) = reader.read_frame(stream, !*is_connect).await?;
            *last_peer = addr.and_then(|a| a.addr()).or_else(|| target.addr());
            Ok(data)
        })
        .await?
    }

    fn reply_peer(&self) -> Option<SocketAddr> {
        self.last_peer
    }
}

/// Server-side UoT v2/v1 stream handler over a TUIC `Connect` stream.
pub async fn serve_stream(
    mut stream: Stream,
    version: u8,
    origin: Origin,
    handler: Arc<dyn Handler>,
) -> Result<()> {
    let fixed_target = if version == 2 {
        let is_connect = timeout(SETUP_TIMEOUT, stream.read_u8()).await?? != 0;
        let dest = timeout(SETUP_TIMEOUT, AddressFormat::SOCKS.read(&mut stream)).await??;
        if is_connect { Some(dest) } else { None }
    } else {
        None
    };

    if let Some(target) = fixed_target {
        serve_connect(stream, origin, target, handler).await
    } else {
        serve_packet(stream, origin, handler).await
    }
}

async fn serve_connect(
    stream: Stream,
    origin: Origin,
    target: Target,
    handler: Arc<dyn Handler>,
) -> Result<()> {
    let flow = Flow::new(target, origin);
    let (mut reader, mut writer) = tokio::io::split(stream);
    let mut frame_reader = FrameReader::new();
    let upstream = timeout(SETUP_TIMEOUT, handler.associate(flow.clone())).await??;
    if let Some(mut session) = upstream {
        loop {
            tokio::select! {
                incoming = timeout(IDLE, frame_reader.read_frame(&mut reader, false)) => {
                    let (_, data) = match incoming {
                        Ok(Ok(frame)) => frame,
                        Ok(Err(_)) | Err(_) => return Ok(()),
                    };
                    timeout(SETUP_TIMEOUT, session.send(data)).await??;
                }
                reply = session.recv() => {
                    let data = reply?;
                    timeout(SETUP_TIMEOUT, write_frame(&mut writer, None, &data)).await??;
                }
            }
        }
    }
    loop {
        let Ok(Ok((_, data))) = timeout(IDLE, frame_reader.read_frame(&mut reader, false)).await
        else {
            return Ok(());
        };
        let reply = timeout(SETUP_TIMEOUT, handler.exchange(flow.clone(), data)).await??;
        timeout(SETUP_TIMEOUT, write_frame(&mut writer, None, &reply)).await??;
    }
}

async fn serve_packet(stream: Stream, origin: Origin, handler: Arc<dyn Handler>) -> Result<()> {
    let (mut reader, mut writer) = tokio::io::split(stream);
    let mut frame_reader = FrameReader::new();
    let (reply_tx, mut reply_rx) = mpsc::channel::<(Target, Vec<u8>)>(QUEUE_DEPTH * 8);
    let mut routes: HashMap<Target, mpsc::Sender<Vec<u8>>> = HashMap::new();
    let mut tasks: JoinSet<Target> = JoinSet::new();

    loop {
        tokio::select! {
            Some(result) = tasks.join_next(), if !tasks.is_empty() => {
                match result {
                    Ok(addr) => {
                        if routes.get(&addr).is_some_and(mpsc::Sender::is_closed) {
                            routes.remove(&addr);
                        }
                    }
                    Err(_) => routes.retain(|_, tx| !tx.is_closed()),
                }
            }
            Some((addr, data)) = reply_rx.recv() => {
                timeout(SETUP_TIMEOUT, write_frame(&mut writer, Some(&addr), &data)).await??;
            }
            incoming = timeout(IDLE, frame_reader.read_frame(&mut reader, true)) => {
                let (addr, packet) = match incoming {
                    Ok(Ok((Some(addr), data))) => (addr, data),
                    Ok(Ok((None, _))) => continue,
                    Ok(Err(_)) | Err(_) => return Ok(()),
                };
                let first = match routes.get(&addr) {
                    Some(tx) => match tx.try_send(packet) {
                        Ok(()) | Err(TrySendError::Full(_)) => continue,
                        Err(TrySendError::Closed(data)) => data,
                    },
                    None => packet,
                };
                if tasks.len() >= MAX_SESSIONS {
                    continue;
                }
                let flow = Flow::new(addr.clone(), origin.clone());
                let (tx, mut rx) = mpsc::channel(QUEUE_DEPTH);
                routes.insert(addr.clone(), tx);
                let handler = handler.clone();
                let reply_tx = reply_tx.clone();
                tasks.spawn(async move {
                    let _ = async {
                        let upstream = timeout(SETUP_TIMEOUT, handler.associate(flow.clone())).await??;
                        if let Some(mut session) = upstream {
                            timeout(SETUP_TIMEOUT, session.send(first)).await??;
                            loop {
                                tokio::select! {
                                    packet = rx.recv() => {
                                        let Some(data) = packet else { return Ok::<(), anyhow::Error>(()) };
                                        timeout(SETUP_TIMEOUT, session.send(data)).await??;
                                    }
                                    reply = session.recv() => {
                                        let data = reply?;
                                        let source = session
                                            .reply_peer()
                                            .map(Target::from)
                                            .unwrap_or_else(|| addr.clone());
                                        if reply_tx.send((source, data)).await.is_err() {
                                            return Ok(());
                                        }
                                    }
                                    _ = tokio::time::sleep(IDLE) => return Ok(()),
                                }
                            }
                        } else {
                            let mut packet = Some(first);
                            while let Some(data) = packet {
                                let reply = timeout(SETUP_TIMEOUT, handler.exchange(flow.clone(), data)).await??;
                                if reply_tx.send((addr.clone(), reply)).await.is_err() {
                                    return Ok(());
                                }
                                packet = timeout(IDLE, rx.recv()).await?;
                            }
                            Ok(())
                        }
                    }.await;
                    addr
                });
            }
        }
    }
}
