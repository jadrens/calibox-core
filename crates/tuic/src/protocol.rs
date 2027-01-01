//! TUIC v5 wire protocol codec, TLS keying material token derivation,
//! UDP packet fragmentation, and bounded TTL defragmentation.

use anyhow::{Context, Result, bail};
use calibox_transport::{Host, Target};
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::{Duration, Instant};
use subtle::ConstantTimeEq;
use tokio::io::{AsyncRead, AsyncReadExt};
use uuid::Uuid;

pub const VERSION: u8 = 0x05;

pub const CMD_AUTHENTICATE: u8 = 0x00;
pub const CMD_CONNECT: u8 = 0x01;
pub const CMD_PACKET: u8 = 0x02;
pub const CMD_DISSOCIATE: u8 = 0x03;
pub const CMD_HEARTBEAT: u8 = 0x04;
/// Extension, on a stream with an answer: asks for a ticket. See [`crate::early`].
pub const CMD_TICKET: u8 = 0x40;
/// Extension, on a stream of its own: authenticates with a ticket.
pub const CMD_EARLY_AUTHENTICATE: u8 = 0x41;

pub const ATYP_DOMAIN: u8 = 0x00;
pub const ATYP_IPV4: u8 = 0x01;
pub const ATYP_IPV6: u8 = 0x02;
pub const ATYP_NONE: u8 = 0xFF;

pub const AUTHENTICATE_LEN: usize = 2 + 16 + 32;
pub const AUTH_TOKEN_LEN: usize = 32;
pub const DISSOCIATE_LEN: usize = 2 + 2;
pub const HEARTBEAT_LEN: usize = 2;
/// Fixed header before `Address` for `Packet (0x02)`:
/// version(1) + cmd(1) + assoc_id(2) + pkt_id(2) + frag_total(1) + frag_id(1) + size(2) = 10
pub const PACKET_HEADER_LEN: usize = 10;

pub const ERROR_PROTOCOL: u32 = 0xffff_fff0;
pub const ERROR_AUTH_FAILED: u32 = 0xffff_fff1;
pub const ERROR_AUTH_TIMEOUT: u32 = 0xffff_fff2;
pub const ERROR_BAD_COMMAND: u32 = 0xffff_fff3;

pub const MAX_UDP_PAYLOAD: usize = 65507;
pub const DEFAULT_DEFRAG_MAX_PENDING: usize = 256;
pub const DEFAULT_DEFRAG_TTL: Duration = Duration::from_secs(10);

/// TUIC v5 address representation.
///
/// Encoding:
/// - `0xFF`: None (1 byte, no port; used on non-first UDP fragments)
/// - `0x00`: `[0x00, len: u8, domain_bytes..., port: u16 BE]`
/// - `0x01`: `[0x01, ipv4: 4B, port: u16 BE]`
/// - `0x02`: `[0x02, ipv6: 16B, port: u16 BE]`
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Address {
    None,
    Domain(String, u16),
    Socket(SocketAddr),
}

impl Address {
    pub fn from_target(target: &Target) -> Self {
        match &target.host {
            Host::Ip(ip) => Self::Socket(SocketAddr::new(*ip, target.port)),
            Host::Domain(domain) => Self::Domain(domain.clone(), target.port),
        }
    }

    pub fn into_target(self) -> Result<Target> {
        match self {
            Self::None => bail!("tuic address is empty (0xFF)"),
            Self::Domain(domain, port) => Ok(Target::new(Host::Domain(domain), port)),
            Self::Socket(addr) => Ok(Target::from(addr)),
        }
    }

    pub fn socket_addr(&self) -> Option<SocketAddr> {
        match self {
            Self::Socket(addr) => Some(*addr),
            _ => None,
        }
    }

    pub fn encoded_len(&self) -> usize {
        match self {
            Self::None => 1,
            Self::Domain(domain, _) => 1 + 1 + domain.len() + 2,
            Self::Socket(SocketAddr::V4(_)) => 1 + 4 + 2,
            Self::Socket(SocketAddr::V6(_)) => 1 + 16 + 2,
        }
    }

    pub fn encode(&self, out: &mut Vec<u8>) -> Result<()> {
        match self {
            Self::None => out.push(ATYP_NONE),
            Self::Domain(domain, port) => {
                let bytes = domain.as_bytes();
                if bytes.is_empty() || bytes.len() > u8::MAX as usize {
                    bail!("tuic domain length out of range: {}", bytes.len());
                }
                out.push(ATYP_DOMAIN);
                out.push(bytes.len() as u8);
                out.extend_from_slice(bytes);
                out.extend_from_slice(&port.to_be_bytes());
            }
            Self::Socket(SocketAddr::V4(addr)) => {
                out.push(ATYP_IPV4);
                out.extend_from_slice(&addr.ip().octets());
                out.extend_from_slice(&addr.port().to_be_bytes());
            }
            Self::Socket(SocketAddr::V6(addr)) => {
                out.push(ATYP_IPV6);
                out.extend_from_slice(&addr.ip().octets());
                out.extend_from_slice(&addr.port().to_be_bytes());
            }
        }
        Ok(())
    }

    /// Decode an `Address` from the front of `buf`, returning `(address, bytes_consumed)`.
    pub fn decode_slice(buf: &[u8]) -> Result<(Self, usize)> {
        if buf.is_empty() {
            bail!("truncated tuic address type");
        }
        match buf[0] {
            ATYP_NONE => Ok((Self::None, 1)),
            ATYP_DOMAIN => {
                if buf.len() < 2 {
                    bail!("truncated tuic domain length");
                }
                let len = buf[1] as usize;
                if len == 0 {
                    bail!("empty tuic domain");
                }
                let total = 2 + len + 2;
                if buf.len() < total {
                    bail!("truncated tuic domain address");
                }
                let domain = std::str::from_utf8(&buf[2..2 + len])
                    .context("invalid utf-8 in tuic domain")?
                    .to_owned();
                let port = u16::from_be_bytes([buf[2 + len], buf[2 + len + 1]]);
                Ok((Self::Domain(domain, port), total))
            }
            ATYP_IPV4 => {
                if buf.len() < 7 {
                    bail!("truncated tuic ipv4 address");
                }
                let ip = Ipv4Addr::new(buf[1], buf[2], buf[3], buf[4]);
                let port = u16::from_be_bytes([buf[5], buf[6]]);
                Ok((Self::Socket(SocketAddr::new(IpAddr::V4(ip), port)), 7))
            }
            ATYP_IPV6 => {
                if buf.len() < 19 {
                    bail!("truncated tuic ipv6 address");
                }
                let mut octets = [0u8; 16];
                octets.copy_from_slice(&buf[1..17]);
                let ip = Ipv6Addr::from(octets);
                let port = u16::from_be_bytes([buf[17], buf[18]]);
                Ok((Self::Socket(SocketAddr::new(IpAddr::V6(ip), port)), 19))
            }
            other => bail!("unknown tuic address type: {other:#04x}"),
        }
    }

    pub async fn read_async<R: AsyncRead + Unpin>(reader: &mut R) -> Result<Self> {
        let atyp = reader.read_u8().await.context("read tuic address type")?;
        match atyp {
            ATYP_NONE => Ok(Self::None),
            ATYP_DOMAIN => {
                let len = reader.read_u8().await.context("read tuic domain length")? as usize;
                if len == 0 {
                    bail!("empty tuic domain");
                }
                let mut buf = vec![0u8; len + 2];
                reader
                    .read_exact(&mut buf)
                    .await
                    .context("read tuic domain and port")?;
                let domain = std::str::from_utf8(&buf[..len])
                    .context("invalid utf-8 in tuic domain")?
                    .to_owned();
                let port = u16::from_be_bytes([buf[len], buf[len + 1]]);
                Ok(Self::Domain(domain, port))
            }
            ATYP_IPV4 => {
                let mut buf = [0u8; 6];
                reader
                    .read_exact(&mut buf)
                    .await
                    .context("read tuic ipv4 and port")?;
                let ip = Ipv4Addr::new(buf[0], buf[1], buf[2], buf[3]);
                let port = u16::from_be_bytes([buf[4], buf[5]]);
                Ok(Self::Socket(SocketAddr::new(IpAddr::V4(ip), port)))
            }
            ATYP_IPV6 => {
                let mut buf = [0u8; 18];
                reader
                    .read_exact(&mut buf)
                    .await
                    .context("read tuic ipv6 and port")?;
                let mut octets = [0u8; 16];
                octets.copy_from_slice(&buf[..16]);
                let ip = Ipv6Addr::from(octets);
                let port = u16::from_be_bytes([buf[16], buf[17]]);
                Ok(Self::Socket(SocketAddr::new(IpAddr::V6(ip), port)))
            }
            other => bail!("unknown tuic address type: {other:#04x}"),
        }
    }
}

/// Derive the 32-byte TUIC v5 authentication token from TLS 1.3 keying material.
///
/// Matches `sing-quic/tuic` and TUIC v5 spec:
/// `ExportKeyingMaterial(label = uuid_raw_16_bytes, context = password_utf8_bytes, len = 32)`.
pub fn derive_auth_token(
    conn: &quinn::Connection,
    uuid: &Uuid,
    password: &str,
) -> Result<[u8; AUTH_TOKEN_LEN]> {
    let mut token = [0u8; AUTH_TOKEN_LEN];
    conn.export_keying_material(&mut token, uuid.as_bytes(), password.as_bytes())
        .map_err(|_| anyhow::anyhow!("tuic export_keying_material failed (buffer too large)"))?;
    Ok(token)
}

/// Constant-time comparison of authentication tokens.
pub fn verify_auth_token(expected: &[u8; AUTH_TOKEN_LEN], received: &[u8; AUTH_TOKEN_LEN]) -> bool {
    bool::from(expected.ct_eq(received))
}

pub fn encode_authenticate(uuid: &Uuid, token: &[u8; AUTH_TOKEN_LEN]) -> [u8; AUTHENTICATE_LEN] {
    let mut out = [0u8; AUTHENTICATE_LEN];
    out[0] = VERSION;
    out[1] = CMD_AUTHENTICATE;
    out[2..18].copy_from_slice(uuid.as_bytes());
    out[18..50].copy_from_slice(token);
    out
}

pub fn parse_authenticate_body(body: &[u8; 48]) -> (Uuid, [u8; AUTH_TOKEN_LEN]) {
    let mut uuid_bytes = [0u8; 16];
    uuid_bytes.copy_from_slice(&body[..16]);
    let mut token = [0u8; AUTH_TOKEN_LEN];
    token.copy_from_slice(&body[16..48]);
    (Uuid::from_bytes(uuid_bytes), token)
}

pub fn encode_connect(addr: &Address) -> Result<Vec<u8>> {
    if matches!(addr, Address::None) {
        bail!("tuic connect command requires a non-empty address");
    }
    let mut out = Vec::with_capacity(2 + addr.encoded_len());
    out.push(VERSION);
    out.push(CMD_CONNECT);
    addr.encode(&mut out)?;
    Ok(out)
}

pub fn encode_dissociate(assoc_id: u16) -> [u8; DISSOCIATE_LEN] {
    let id = assoc_id.to_be_bytes();
    [VERSION, CMD_DISSOCIATE, id[0], id[1]]
}

pub const fn encode_heartbeat() -> [u8; HEARTBEAT_LEN] {
    [VERSION, CMD_HEARTBEAT]
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PacketFrame {
    pub assoc_id: u16,
    pub pkt_id: u16,
    pub frag_total: u8,
    pub frag_id: u8,
    pub address: Address,
    pub payload: Vec<u8>,
}

impl PacketFrame {
    pub fn encode(&self) -> Result<Vec<u8>> {
        if self.payload.len() > u16::MAX as usize {
            bail!(
                "tuic packet fragment exceeds u16::MAX: {}",
                self.payload.len()
            );
        }
        let mut out =
            Vec::with_capacity(PACKET_HEADER_LEN + self.address.encoded_len() + self.payload.len());
        out.push(VERSION);
        out.push(CMD_PACKET);
        out.extend_from_slice(&self.assoc_id.to_be_bytes());
        out.extend_from_slice(&self.pkt_id.to_be_bytes());
        out.push(self.frag_total);
        out.push(self.frag_id);
        out.extend_from_slice(&(self.payload.len() as u16).to_be_bytes());
        self.address.encode(&mut out)?;
        out.extend_from_slice(&self.payload);
        Ok(out)
    }

    /// Decode a complete `Packet (0x02)` frame from a QUIC datagram (including `[0x05, 0x02]` prefix).
    pub fn decode_datagram(buf: &[u8]) -> Result<Self> {
        if buf.len() < PACKET_HEADER_LEN {
            bail!("truncated tuic packet datagram");
        }
        if buf[0] != VERSION {
            bail!("unsupported tuic version: {:#04x}", buf[0]);
        }
        if buf[1] != CMD_PACKET {
            bail!(
                "unexpected tuic command in packet datagram: {:#04x}",
                buf[1]
            );
        }
        Self::decode_body(&buf[2..])
    }

    /// Decode a `Packet (0x02)` frame body starting immediately after `[0x05, 0x02]`.
    pub fn decode_body(buf: &[u8]) -> Result<Self> {
        if buf.len() < 8 {
            bail!("truncated tuic packet header");
        }
        let assoc_id = u16::from_be_bytes([buf[0], buf[1]]);
        let pkt_id = u16::from_be_bytes([buf[2], buf[3]]);
        let frag_total = buf[4];
        let frag_id = buf[5];
        let size = u16::from_be_bytes([buf[6], buf[7]]) as usize;
        let (address, addr_len) = Address::decode_slice(&buf[8..])?;
        let payload_start = 8 + addr_len;
        let payload_end = payload_start + size;
        if buf.len() < payload_end {
            bail!(
                "truncated tuic packet payload: need {size} bytes, have {}",
                buf.len().saturating_sub(payload_start)
            );
        }
        if frag_total == 0 {
            bail!("invalid tuic frag_total: 0");
        }
        if frag_id >= frag_total {
            bail!("invalid tuic frag_id {frag_id} >= frag_total {frag_total}");
        }
        Ok(Self {
            assoc_id,
            pkt_id,
            frag_total,
            frag_id,
            address,
            payload: buf[payload_start..payload_end].to_vec(),
        })
    }

    /// Read a `Packet (0x02)` frame body from a unidirectional QUIC stream after `[0x05, 0x02]`
    /// has already been consumed.
    pub async fn read_body_async<R: AsyncRead + Unpin>(reader: &mut R) -> Result<Self> {
        let mut hdr = [0u8; 8];
        reader
            .read_exact(&mut hdr)
            .await
            .context("read tuic packet header")?;
        let assoc_id = u16::from_be_bytes([hdr[0], hdr[1]]);
        let pkt_id = u16::from_be_bytes([hdr[2], hdr[3]]);
        let frag_total = hdr[4];
        let frag_id = hdr[5];
        let size = u16::from_be_bytes([hdr[6], hdr[7]]) as usize;
        if frag_total == 0 {
            bail!("invalid tuic frag_total: 0");
        }
        if frag_id >= frag_total {
            bail!("invalid tuic frag_id {frag_id} >= frag_total {frag_total}");
        }
        let address = Address::read_async(reader).await?;
        let mut payload = vec![0u8; size];
        reader
            .read_exact(&mut payload)
            .await
            .context("read tuic packet payload")?;
        Ok(Self {
            assoc_id,
            pkt_id,
            frag_total,
            frag_id,
            address,
            payload,
        })
    }
}

/// Split a UDP packet into one or more TUIC v5 `Packet` datagram frames that each fit
/// within `max_datagram_size`.
///
/// Convention matching `sing-quic/tuic` & TUIC v5 spec:
/// - `frag_id == 0` carries the full target `Address`.
/// - `frag_id > 0` carries `Address::None` (`0xFF`, 1 byte).
pub fn fragment_packet(
    assoc_id: u16,
    pkt_id: u16,
    address: &Address,
    payload: &[u8],
    max_datagram_size: usize,
) -> Result<Vec<Vec<u8>>> {
    if matches!(address, Address::None) {
        bail!("tuic udp packet requires a non-empty destination address");
    }
    if payload.len() > MAX_UDP_PAYLOAD {
        bail!(
            "udp payload too large: {} > {MAX_UDP_PAYLOAD}",
            payload.len()
        );
    }

    let first_overhead = PACKET_HEADER_LEN + address.encoded_len();
    let cont_overhead = PACKET_HEADER_LEN + 1; // Address::None (0xFF)

    if max_datagram_size <= first_overhead {
        bail!("max datagram size {max_datagram_size} too small for tuic header {first_overhead}");
    }

    if first_overhead + payload.len() <= max_datagram_size {
        let frame = PacketFrame {
            assoc_id,
            pkt_id,
            frag_total: 1,
            frag_id: 0,
            address: address.clone(),
            payload: payload.to_vec(),
        };
        return Ok(vec![frame.encode()?]);
    }

    if max_datagram_size <= cont_overhead {
        bail!(
            "max datagram size {max_datagram_size} too small for continuation header {cont_overhead}"
        );
    }

    let first_cap = max_datagram_size - first_overhead;
    let cont_cap = max_datagram_size - cont_overhead;

    let mut chunks: Vec<&[u8]> = Vec::new();
    let (first, mut rest) = payload.split_at(first_cap.min(payload.len()));
    chunks.push(first);
    while !rest.is_empty() {
        let take = cont_cap.min(rest.len());
        let (chunk, next) = rest.split_at(take);
        chunks.push(chunk);
        rest = next;
    }

    if chunks.len() > u8::MAX as usize {
        bail!("tuic udp packet requires {} fragments (>255)", chunks.len());
    }

    let frag_total = chunks.len() as u8;
    let mut frames = Vec::with_capacity(chunks.len());
    for (i, chunk) in chunks.into_iter().enumerate() {
        let frame = PacketFrame {
            assoc_id,
            pkt_id,
            frag_total,
            frag_id: i as u8,
            address: if i == 0 {
                address.clone()
            } else {
                Address::None
            },
            payload: chunk.to_vec(),
        };
        frames.push(frame.encode()?);
    }
    Ok(frames)
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReassembledPacket {
    pub assoc_id: u16,
    pub address: Address,
    pub payload: Vec<u8>,
}

struct PendingPacket {
    frag_total: u8,
    received: usize,
    total_bytes: usize,
    address: Option<Address>,
    fragments: Vec<Option<Vec<u8>>>,
    created_at: Instant,
}

/// Bounded TTL defragmenter for fragmented TUIC v5 UDP packets.
pub struct Defragmenter {
    pending: HashMap<(u16, u16), PendingPacket>,
    max_pending: usize,
    ttl: Duration,
}

impl Default for Defragmenter {
    fn default() -> Self {
        Self::new(DEFAULT_DEFRAG_MAX_PENDING, DEFAULT_DEFRAG_TTL)
    }
}

impl Defragmenter {
    pub fn new(max_pending: usize, ttl: Duration) -> Self {
        Self {
            pending: HashMap::new(),
            max_pending: max_pending.max(1),
            ttl,
        }
    }

    pub fn pending_len(&self) -> usize {
        self.pending.len()
    }

    pub fn prune_expired(&mut self, now: Instant) {
        let ttl = self.ttl;
        self.pending
            .retain(|_, entry| now.duration_since(entry.created_at) < ttl);
    }

    pub fn remove_assoc(&mut self, assoc_id: u16) {
        self.pending.retain(|(id, _), _| *id != assoc_id);
    }

    /// Push a decoded `PacketFrame`. Returns `Ok(Some(packet))` once all fragments
    /// have arrived, `Ok(None)` if waiting for remaining fragments, or `Err` on malformed input.
    pub fn push(&mut self, frame: PacketFrame) -> Result<Option<ReassembledPacket>> {
        if frame.frag_total == 0 || frame.frag_id >= frame.frag_total {
            bail!(
                "invalid fragment indices {}/{}",
                frame.frag_id,
                frame.frag_total
            );
        }

        if frame.frag_total == 1 {
            if matches!(frame.address, Address::None) {
                bail!("single-fragment tuic packet missing address");
            }
            return Ok(Some(ReassembledPacket {
                assoc_id: frame.assoc_id,
                address: frame.address,
                payload: frame.payload,
            }));
        }

        let now = Instant::now();
        self.prune_expired(now);

        let key = (frame.assoc_id, frame.pkt_id);
        if !self.pending.contains_key(&key) {
            if self.pending.len() >= self.max_pending
                && let Some(oldest_key) = self
                    .pending
                    .iter()
                    .min_by_key(|(_, v)| v.created_at)
                    .map(|(k, _)| *k)
            {
                self.pending.remove(&oldest_key);
            }
            self.pending.insert(
                key,
                PendingPacket {
                    frag_total: frame.frag_total,
                    received: 0,
                    total_bytes: 0,
                    address: None,
                    fragments: vec![None; frame.frag_total as usize],
                    created_at: now,
                },
            );
        }

        let entry = self.pending.get_mut(&key).expect("entry inserted above");
        if entry.frag_total != frame.frag_total {
            self.pending.remove(&key);
            bail!("mismatched frag_total for tuic packet {key:?}");
        }

        let idx = frame.frag_id as usize;
        if entry.fragments[idx].is_some() {
            return Ok(None);
        }

        if !matches!(frame.address, Address::None) {
            entry.address = Some(frame.address);
        }

        let next_total = entry.total_bytes.saturating_add(frame.payload.len());
        if next_total > MAX_UDP_PAYLOAD {
            self.pending.remove(&key);
            bail!("reassembled tuic packet exceeds max udp payload");
        }
        entry.total_bytes = next_total;
        entry.fragments[idx] = Some(frame.payload);
        entry.received += 1;

        if entry.received < entry.frag_total as usize {
            return Ok(None);
        }

        let completed = self.pending.remove(&key).expect("entry present");
        let address = completed
            .address
            .context("reassembled tuic packet missing address from fragment 0")?;
        let mut payload = Vec::with_capacity(completed.total_bytes);
        for part in completed.fragments.into_iter().flatten() {
            payload.extend_from_slice(&part);
        }

        Ok(Some(ReassembledPacket {
            assoc_id: frame.assoc_id,
            address,
            payload,
        }))
    }
}
