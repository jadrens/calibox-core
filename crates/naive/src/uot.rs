//! Clean-room `sing-uot` (UDP-over-TCP v1 and v2) framing over Naive `CONNECT` streams.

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

pub const MAGIC_V2: &str = "sp.v2.udp-over-tcp.arpa";
pub const MAGIC_V1: &str = "sp.udp-over-tcp.arpa";

const SETUP_TIMEOUT: Duration = Duration::from_secs(10);
const IDLE_TIMEOUT: Duration = Duration::from_secs(120);
const MAX_PACKET_SESSIONS: usize = 512;
const PACKET_QUEUE_DEPTH: usize = 16;
const MAX_UDP_PAYLOAD: usize = u16::MAX as usize;

/// `sing-uot` packet address encoding (`0x00` = IPv4, `0x01` = IPv6, `0x02` = Domain).
pub const UOT_PACKET_ADDR: AddressFormat = AddressFormat {
    ipv4: 0,
    ipv6: 1,
    domain: 2,
    port_first: false,
};

pub fn target_for_version(version: u8) -> Target {
    let host = if version == 1 { MAGIC_V1 } else { MAGIC_V2 };
    Target::new(Host::Domain(host.to_owned()), 0)
}

pub fn detect_uot_version(target: &Target) -> Option<u8> {
    let Host::Domain(domain) = &target.host else {
        return None;
    };
    if domain.eq_ignore_ascii_case(MAGIC_V2) {
        Some(2)
    } else if domain.eq_ignore_ascii_case(MAGIC_V1) {
        Some(1)
    } else {
        None
    }
}

async fn write_uot_frame<W: AsyncWrite + Unpin>(
    writer: &mut W,
    addr: Option<&Target>,
    payload: &[u8],
) -> Result<()> {
    ensure!(
        payload.len() <= MAX_UDP_PAYLOAD,
        "oversized UoT UDP datagram"
    );
    let mut frame = Vec::with_capacity(32 + payload.len());
    if let Some(addr) = addr {
        UOT_PACKET_ADDR.put(&mut frame, addr)?;
    }
    frame.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    frame.extend_from_slice(payload);
    writer.write_all(&frame).await?;
    writer.flush().await?;
    Ok(())
}

pub(crate) type ParsedUotFrame = (usize, Option<Target>, Vec<u8>);

pub(crate) fn try_decode_uot_frame(buf: &[u8], with_addr: bool) -> Result<Option<ParsedUotFrame>> {
    let (addr, rest) = if with_addr {
        let Some((target, rem)) = UOT_PACKET_ADDR.split(buf)? else {
            return Ok(None);
        };
        (Some(target), rem)
    } else {
        (None, buf)
    };
    let Some((len_bytes, rest)) = rest.split_first_chunk::<2>() else {
        return Ok(None);
    };
    let len = usize::from(u16::from_be_bytes(*len_bytes));
    let Some((payload, rest)) = rest.split_at_checked(len) else {
        return Ok(None);
    };
    Ok(Some((buf.len() - rest.len(), addr, payload.to_vec())))
}

struct UotReader {
    buf: BytesMut,
}

impl UotReader {
    fn new() -> Self {
        Self {
            buf: BytesMut::with_capacity(4096),
        }
    }

    async fn next_frame<R: AsyncRead + Unpin>(
        &mut self,
        reader: &mut R,
        with_addr: bool,
    ) -> Result<(Option<Target>, Vec<u8>)> {
        loop {
            if let Some((consumed, addr, payload)) = try_decode_uot_frame(&self.buf, with_addr)? {
                self.buf.advance(consumed);
                return Ok((addr, payload));
            }
            if reader.read_buf(&mut self.buf).await? == 0 {
                bail!("unexpected EOF on UoT stream");
            }
        }
    }
}

/// Outbound UDP-over-TCP datagram tunnel over an established Naive `CONNECT` stream.
pub struct UotDatagram {
    stream: Stream,
    reader: UotReader,
    target: Target,
    with_frame_addr: bool,
    last_peer: Option<SocketAddr>,
}

impl UotDatagram {
    pub async fn connect(mut stream: Stream, target: Target, version: u8) -> Result<Self> {
        let with_frame_addr = match version {
            1 => true,
            2 => {
                // UoT v2 request header: `is_connect = 0` (non-connect packet mode) + SOCKS5 address,
                // matching `sing-uot` client `ListenPacket` behavior.
                let mut req = Vec::with_capacity(32);
                req.push(0u8);
                AddressFormat::SOCKS.put(&mut req, &target)?;
                stream.write_all(&req).await?;
                stream.flush().await?;
                true
            }
            other => bail!("unsupported UoT version {other}"),
        };
        Ok(Self {
            stream,
            reader: UotReader::new(),
            target,
            with_frame_addr,
            last_peer: None,
        })
    }
}

#[async_trait]
impl Datagram for UotDatagram {
    async fn send(&mut self, packet: Vec<u8>) -> Result<()> {
        let addr = self.with_frame_addr.then_some(&self.target);
        timeout(
            SETUP_TIMEOUT,
            write_uot_frame(&mut self.stream, addr, &packet),
        )
        .await?
    }

    async fn recv(&mut self) -> Result<Vec<u8>> {
        let Self {
            stream,
            reader,
            target,
            with_frame_addr,
            last_peer,
        } = self;
        timeout(IDLE_TIMEOUT, async {
            let (addr, payload) = reader.next_frame(stream, *with_frame_addr).await?;
            *last_peer = addr.and_then(|a| a.addr()).or_else(|| target.addr());
            Ok(payload)
        })
        .await?
    }

    fn reply_peer(&self) -> Option<SocketAddr> {
        self.last_peer
    }
}

/// Inbound handler for `sp.v2.udp-over-tcp.arpa` (`version = 2`) and `sp.udp-over-tcp.arpa` (`version = 1`).
pub async fn serve_uot_stream(
    mut stream: Stream,
    origin: Origin,
    version: u8,
    handler: Arc<dyn Handler>,
) -> Result<()> {
    let fixed_target = if version == 2 {
        let is_connect = timeout(SETUP_TIMEOUT, stream.read_u8()).await?? != 0;
        let dest = timeout(SETUP_TIMEOUT, AddressFormat::SOCKS.read(&mut stream)).await??;
        is_connect.then_some(dest)
    } else {
        None
    };

    if let Some(target) = fixed_target {
        serve_connected_uot(stream, origin, target, handler).await
    } else {
        serve_packet_uot(stream, origin, handler).await
    }
}

async fn serve_connected_uot(
    stream: Stream,
    origin: Origin,
    target: Target,
    handler: Arc<dyn Handler>,
) -> Result<()> {
    let flow = Flow::new(target, origin);
    let Some(mut assoc) = timeout(SETUP_TIMEOUT, handler.associate(flow)).await?? else {
        return Ok(());
    };
    let (mut reader, mut writer) = tokio::io::split(stream);
    let mut uot_reader = UotReader::new();

    if let Some((mut tx_half, mut rx_half)) = assoc.try_split() {
        let c2s = async {
            while let Ok(Ok((_, payload))) =
                timeout(IDLE_TIMEOUT, uot_reader.next_frame(&mut reader, false)).await
            {
                if tx_half.send(payload).await.is_err() {
                    break;
                }
            }
        };
        let s2c = async {
            while let Ok(Ok(reply)) = timeout(IDLE_TIMEOUT, rx_half.recv()).await {
                if write_uot_frame(&mut writer, None, &reply).await.is_err() {
                    break;
                }
            }
        };
        tokio::select! {
            _ = c2s => {}
            _ = s2c => {}
        }
    } else {
        // `calibox_transport::udp::Connected` returns `None` from `try_split()`; drive both
        // directions in a single cancellation-safe `select!` loop without mutex contention.
        let mut pending_outbound: Option<Vec<u8>> = None;
        loop {
            if let Some(pkt) = pending_outbound.take() {
                if assoc.send(pkt).await.is_err() {
                    break;
                }
                continue;
            }
            tokio::select! {
                frame = timeout(IDLE_TIMEOUT, uot_reader.next_frame(&mut reader, false)) => {
                    match frame {
                        Ok(Ok((_, payload))) => pending_outbound = Some(payload),
                        _ => break,
                    }
                }
                reply = timeout(IDLE_TIMEOUT, assoc.recv()) => {
                    match reply {
                        Ok(Ok(data)) => {
                            if write_uot_frame(&mut writer, None, &data).await.is_err() {
                                break;
                            }
                        }
                        _ => break,
                    }
                }
            }
        }
    }
    Ok(())
}

async fn serve_packet_uot(stream: Stream, origin: Origin, handler: Arc<dyn Handler>) -> Result<()> {
    let (mut reader, mut writer) = tokio::io::split(stream);
    let mut uot_reader = UotReader::new();
    let (reply_tx, mut reply_rx) = mpsc::channel::<(Target, Vec<u8>)>(256);
    let mut sessions: std::collections::HashMap<Target, mpsc::Sender<Vec<u8>>> =
        std::collections::HashMap::new();
    let mut workers = JoinSet::new();

    loop {
        tokio::select! {
            Some(_) = workers.join_next(), if !workers.is_empty() => {}
            reply = reply_rx.recv() => {
                let Some((src_addr, payload)) = reply else { break };
                if write_uot_frame(&mut writer, Some(&src_addr), &payload).await.is_err() {
                    break;
                }
            }
            incoming = timeout(IDLE_TIMEOUT, uot_reader.next_frame(&mut reader, true)) => {
                let (Some(target), payload) = (match incoming {
                    Ok(Ok(pair)) => pair,
                    _ => break,
                }) else {
                    break;
                };
                if let Some(tx) = sessions.get(&target) {
                    match tx.try_send(payload) {
                        Ok(()) | Err(TrySendError::Full(_)) => continue,
                        Err(TrySendError::Closed(p)) => {
                            sessions.remove(&target);
                            let _ = p;
                            continue;
                        }
                    }
                }
                if sessions.len() >= MAX_PACKET_SESSIONS {
                    sessions.retain(|_, tx| !tx.is_closed());
                    if sessions.len() >= MAX_PACKET_SESSIONS {
                        continue;
                    }
                }
                let (pkt_tx, mut pkt_rx) = mpsc::channel::<Vec<u8>>(PACKET_QUEUE_DEPTH);
                let _ = pkt_tx.try_send(payload);
                sessions.insert(target.clone(), pkt_tx);

                let flow = Flow::new(target.clone(), origin.clone());
                let handler = Arc::clone(&handler);
                let reply_tx = reply_tx.clone();
                workers.spawn(async move {
                    let Ok(Ok(Some(mut assoc))) = timeout(SETUP_TIMEOUT, handler.associate(flow)).await else {
                        return;
                    };
                    loop {
                        tokio::select! {
                            out = pkt_rx.recv() => {
                                let Some(pkt) = out else { break };
                                if assoc.send(pkt).await.is_err() {
                                    break;
                                }
                            }
                            inp = timeout(IDLE_TIMEOUT, assoc.recv()) => {
                                let Ok(Ok(data)) = inp else { break };
                                let from = assoc
                                    .reply_peer()
                                    .map(Target::from)
                                    .unwrap_or_else(|| target.clone());
                                if reply_tx.send((from, data)).await.is_err() {
                                    break;
                                }
                            }
                        }
                    }
                });
            }
        }
    }
    Ok(())
}
