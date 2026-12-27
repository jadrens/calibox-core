use std::{collections::HashMap, net::SocketAddr, sync::Arc, time::Duration};

use anyhow::{Result, anyhow, bail, ensure};
use async_trait::async_trait;
use bytes::{Buf, BytesMut};
use calibox_transport::{
    AddressFormat, Handler, Stream, Target,
    udp::{Association, Datagram},
};
use shadowsocks::relay::Address;
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    sync::mpsc::{self, error::TrySendError},
    task::JoinSet,
    time::timeout,
};

use crate::{Endpoint, SETUP_TIMEOUT, inbound_flow, tcp};

pub(crate) const MAGIC_V2: &str = "sp.v2.udp-over-tcp.arpa";
pub(crate) const MAGIC_V1: &str = "sp.udp-over-tcp.arpa";

const IDLE: Duration = Duration::from_secs(120);
const MAX_SESSIONS: usize = 512;
const QUEUE_DEPTH: usize = 8;
const MAX_PACKET: usize = u16::MAX as usize;

/// The address of each packet (sing/common/uot AddrParser). The v2 request has a SOCKS5 one.
const PACKET_ADDRESS: AddressFormat = AddressFormat {
    ipv4: 0,
    ipv6: 1,
    domain: 2,
    port_first: false,
};

pub(crate) fn magic_version(target: &Target) -> Option<u8> {
    match target.host.domain()? {
        MAGIC_V2 => Some(2),
        MAGIC_V1 => Some(1),
        _ => None,
    }
}

fn magic_address(version: u8) -> Address {
    let host = if version == 1 { MAGIC_V1 } else { MAGIC_V2 };
    Address::DomainNameAddress(host.to_owned(), 0)
}

async fn write_frame<W: AsyncWrite + Unpin>(
    writer: &mut W,
    addr: Option<&Target>,
    data: &[u8],
) -> Result<()> {
    ensure!(data.len() <= MAX_PACKET, "oversized UoT UDP payload");
    let mut header = Vec::with_capacity(64);
    if let Some(addr) = addr {
        PACKET_ADDRESS.put(&mut header, addr)?;
    }
    header.extend_from_slice(&(data.len() as u16).to_be_bytes());
    writer.write_all(&header).await?;
    if !data.is_empty() {
        writer.write_all(data).await?;
    }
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
    let Some((len, rest)) = rest.split_first_chunk() else {
        return Ok(None);
    };
    let Some((data, rest)) = rest.split_at_checked(u16::from_be_bytes(*len).into()) else {
        return Ok(None);
    };
    Ok(Some((buf.len() - rest.len(), addr, data.to_vec())))
}

struct Client {
    stream: Stream,
    reader: FrameReader,
    target: Target,
    is_connect: bool,
    reply_peer: Option<SocketAddr>,
}

/// Open a UDP-over-TCP outbound association (v1 or v2) over the Shadowsocks TCP transport.
pub(crate) async fn connect(
    endpoint: &Endpoint,
    target: Target,
    version: u8,
) -> Result<Association> {
    let mut stream = tcp::connect(endpoint, magic_address(version)).await?;
    let is_connect = version == 2;
    if is_connect {
        let mut req = Vec::with_capacity(64);
        req.push(1u8); // isConnect = true
        AddressFormat::SOCKS.put(&mut req, &target)?;
        stream.write_all(&req).await?;
        stream.flush().await?;
    }
    Ok(Box::new(Client {
        stream,
        reader: FrameReader::new(),
        target,
        is_connect,
        reply_peer: None,
    }))
}

#[async_trait]
impl Datagram for Client {
    async fn send(&mut self, packet: Vec<u8>) -> Result<()> {
        let addr = (!self.is_connect).then_some(&self.target);
        timeout(SETUP_TIMEOUT, write_frame(&mut self.stream, addr, &packet)).await?
    }

    async fn recv(&mut self) -> Result<Vec<u8>> {
        let Client {
            stream,
            reader,
            is_connect,
            reply_peer,
            ..
        } = self;
        timeout(IDLE, async {
            let (addr, data) = reader.read_frame(stream, !*is_connect).await?;
            *reply_peer = addr.and_then(|addr| addr.addr());
            Ok(data)
        })
        .await?
    }

    fn reply_peer(&self) -> Option<SocketAddr> {
        self.reply_peer
    }
}

/// Handle an inbound Shadowsocks TCP stream carrying a UoT v1 or v2 session.
pub(crate) async fn serve_stream<S>(
    mut stream: S,
    version: u8,
    name: &str,
    source: SocketAddr,
    handler: Arc<dyn Handler>,
) -> Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let (is_connect, fixed_target) = if version == 2 {
        let is_connect = timeout(SETUP_TIMEOUT, stream.read_u8()).await?? != 0;
        let dest = timeout(SETUP_TIMEOUT, AddressFormat::SOCKS.read(&mut stream)).await??;
        (is_connect, if is_connect { Some(dest) } else { None })
    } else {
        (false, None)
    };

    if is_connect {
        let target = fixed_target.ok_or_else(|| anyhow!("missing UoT v2 connect target"))?;
        serve_connect(stream, name, source, target, handler).await
    } else {
        serve_packet(stream, name, source, handler).await
    }
}

async fn serve_connect<S>(
    stream: S,
    name: &str,
    source: SocketAddr,
    target: Target,
    handler: Arc<dyn Handler>,
) -> Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let flow = inbound_flow(name, source, target)?;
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

async fn serve_packet<S>(
    stream: S,
    name: &str,
    source: SocketAddr,
    handler: Arc<dyn Handler>,
) -> Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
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
                let Ok(flow) = inbound_flow(name, source, addr.clone()) else {
                    continue;
                };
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
