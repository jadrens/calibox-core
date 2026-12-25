use std::{
    collections::HashMap,
    net::{Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::Arc,
    time::Duration,
};

use anyhow::{Result, anyhow, bail, ensure};
use async_trait::async_trait;
use bytes::{Buf, BytesMut};
use calibox_transport::{
    Handler, Stream,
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

// UoT per-packet address family bytes (sing/common/uot AddrParser):
// 0x00 = IPv4, 0x01 = IPv6, 0x02 = Domain.
const UOT_ATYP_IPV4: u8 = 0x00;
const UOT_ATYP_IPV6: u8 = 0x01;
const UOT_ATYP_DOMAIN: u8 = 0x02;

// Standard SOCKS5 address family bytes used in UoT v2 Request header:
// 0x01 = IPv4, 0x03 = Domain, 0x04 = IPv6.
const SOCKS_ATYP_IPV4: u8 = 0x01;
const SOCKS_ATYP_DOMAIN: u8 = 0x03;
const SOCKS_ATYP_IPV6: u8 = 0x04;

pub(crate) fn magic_version(addr: &Address) -> Option<u8> {
    match addr {
        Address::DomainNameAddress(domain, _) if domain == MAGIC_V2 => Some(2),
        Address::DomainNameAddress(domain, _) if domain == MAGIC_V1 => Some(1),
        _ => None,
    }
}

fn magic_address(version: u8) -> Address {
    let host = if version == 1 { MAGIC_V1 } else { MAGIC_V2 };
    Address::DomainNameAddress(host.to_owned(), 0)
}

fn write_socks_addr(buf: &mut Vec<u8>, addr: &Address) -> Result<()> {
    match addr {
        Address::SocketAddress(SocketAddr::V4(v4)) => {
            buf.push(SOCKS_ATYP_IPV4);
            buf.extend_from_slice(&v4.ip().octets());
            buf.extend_from_slice(&v4.port().to_be_bytes());
        }
        Address::SocketAddress(SocketAddr::V6(v6)) => {
            buf.push(SOCKS_ATYP_IPV6);
            buf.extend_from_slice(&v6.ip().octets());
            buf.extend_from_slice(&v6.port().to_be_bytes());
        }
        Address::DomainNameAddress(domain, port) => {
            let len = u8::try_from(domain.len()).map_err(|_| anyhow!("UoT domain too long"))?;
            buf.push(SOCKS_ATYP_DOMAIN);
            buf.push(len);
            buf.extend_from_slice(domain.as_bytes());
            buf.extend_from_slice(&port.to_be_bytes());
        }
    }
    Ok(())
}

async fn read_socks_addr<R: AsyncRead + Unpin>(reader: &mut R) -> Result<Address> {
    let atyp = reader.read_u8().await?;
    match atyp {
        SOCKS_ATYP_IPV4 => {
            let mut ip = [0u8; 4];
            reader.read_exact(&mut ip).await?;
            let port = reader.read_u16().await?;
            Ok(Address::SocketAddress(SocketAddr::from((
                Ipv4Addr::from(ip),
                port,
            ))))
        }
        SOCKS_ATYP_IPV6 => {
            let mut ip = [0u8; 16];
            reader.read_exact(&mut ip).await?;
            let port = reader.read_u16().await?;
            Ok(Address::SocketAddress(SocketAddr::from((
                Ipv6Addr::from(ip),
                port,
            ))))
        }
        SOCKS_ATYP_DOMAIN => {
            let len = usize::from(reader.read_u8().await?);
            let mut domain = vec![0u8; len];
            reader.read_exact(&mut domain).await?;
            let domain = String::from_utf8(domain).map_err(|_| anyhow!("invalid UoT domain"))?;
            let port = reader.read_u16().await?;
            Ok(Address::DomainNameAddress(domain, port))
        }
        other => bail!("invalid UoT v2 request ATYP: {other}"),
    }
}

fn write_uot_addr(buf: &mut Vec<u8>, addr: &Address) -> Result<()> {
    match addr {
        Address::SocketAddress(SocketAddr::V4(v4)) => {
            buf.push(UOT_ATYP_IPV4);
            buf.extend_from_slice(&v4.ip().octets());
            buf.extend_from_slice(&v4.port().to_be_bytes());
        }
        Address::SocketAddress(SocketAddr::V6(v6)) => {
            buf.push(UOT_ATYP_IPV6);
            buf.extend_from_slice(&v6.ip().octets());
            buf.extend_from_slice(&v6.port().to_be_bytes());
        }
        Address::DomainNameAddress(domain, port) => {
            let len = u8::try_from(domain.len()).map_err(|_| anyhow!("UoT domain too long"))?;
            buf.push(UOT_ATYP_DOMAIN);
            buf.push(len);
            buf.extend_from_slice(domain.as_bytes());
            buf.extend_from_slice(&port.to_be_bytes());
        }
    }
    Ok(())
}

async fn write_frame<W: AsyncWrite + Unpin>(
    writer: &mut W,
    addr: Option<&Address>,
    data: &[u8],
) -> Result<()> {
    ensure!(data.len() <= MAX_PACKET, "oversized UoT UDP payload");
    let mut header = Vec::with_capacity(64);
    if let Some(addr) = addr {
        write_uot_addr(&mut header, addr)?;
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
    ) -> Result<(Option<Address>, Vec<u8>)> {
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

type ParsedFrame = (usize, Option<Address>, Vec<u8>);

fn try_parse_frame(buf: &[u8], with_addr: bool) -> Result<Option<ParsedFrame>> {
    let mut offset = 0usize;
    let addr = if with_addr {
        let Some(&atyp) = buf.get(offset) else {
            return Ok(None);
        };
        offset += 1;
        match atyp {
            UOT_ATYP_IPV4 => {
                if buf.len() < offset + 6 {
                    return Ok(None);
                }
                let ip = Ipv4Addr::new(
                    buf[offset],
                    buf[offset + 1],
                    buf[offset + 2],
                    buf[offset + 3],
                );
                let port = u16::from_be_bytes([buf[offset + 4], buf[offset + 5]]);
                offset += 6;
                Some(Address::SocketAddress(SocketAddr::from((ip, port))))
            }
            UOT_ATYP_IPV6 => {
                if buf.len() < offset + 18 {
                    return Ok(None);
                }
                let mut ip = [0u8; 16];
                ip.copy_from_slice(&buf[offset..offset + 16]);
                let port = u16::from_be_bytes([buf[offset + 16], buf[offset + 17]]);
                offset += 18;
                Some(Address::SocketAddress(SocketAddr::from((
                    Ipv6Addr::from(ip),
                    port,
                ))))
            }
            UOT_ATYP_DOMAIN => {
                let Some(&dlen) = buf.get(offset) else {
                    return Ok(None);
                };
                offset += 1;
                let dlen = usize::from(dlen);
                if buf.len() < offset + dlen + 2 {
                    return Ok(None);
                }
                let domain = std::str::from_utf8(&buf[offset..offset + dlen])
                    .map_err(|_| anyhow!("invalid UoT domain"))?
                    .to_owned();
                offset += dlen;
                let port = u16::from_be_bytes([buf[offset], buf[offset + 1]]);
                offset += 2;
                Some(Address::DomainNameAddress(domain, port))
            }
            other => bail!("invalid UoT packet ATYP: {other}"),
        }
    } else {
        None
    };

    if buf.len() < offset + 2 {
        return Ok(None);
    }
    let len = usize::from(u16::from_be_bytes([buf[offset], buf[offset + 1]]));
    offset += 2;
    if buf.len() < offset + len {
        return Ok(None);
    }
    let data = buf[offset..offset + len].to_vec();
    offset += len;
    Ok(Some((offset, addr, data)))
}

struct Client {
    stream: Stream,
    reader: FrameReader,
    target: Address,
    is_connect: bool,
    reply_peer: Option<SocketAddr>,
}

/// Open a UDP-over-TCP outbound association (v1 or v2) over the Shadowsocks TCP transport.
pub(crate) async fn connect(
    endpoint: &Endpoint,
    target: Address,
    version: u8,
) -> Result<Association> {
    let mut stream = tcp::connect(endpoint, magic_address(version)).await?;
    let is_connect = version == 2;
    if is_connect {
        let mut req = Vec::with_capacity(target.serialized_len() + 1);
        req.push(1u8); // isConnect = true
        write_socks_addr(&mut req, &target)?;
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
            *reply_peer = match addr {
                Some(Address::SocketAddress(peer)) => Some(peer),
                _ => None,
            };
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
        let dest = timeout(SETUP_TIMEOUT, read_socks_addr(&mut stream)).await??;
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
    target: Address,
    handler: Arc<dyn Handler>,
) -> Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let flow = inbound_flow(name, source, &target)?;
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
    let (reply_tx, mut reply_rx) = mpsc::channel::<(Address, Vec<u8>)>(QUEUE_DEPTH * 8);
    let mut routes: HashMap<Address, mpsc::Sender<Vec<u8>>> = HashMap::new();
    let mut tasks: JoinSet<Address> = JoinSet::new();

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
                let Ok(flow) = inbound_flow(name, source, &addr) else {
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
                                            .map(Address::SocketAddress)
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
