//! The format on the wire:
//!
//! ```text
//! version (4 bits) | type (3 bits) | addon (1 bit)
//! [ size of all addons (2 bytes) | id, length, value | ... ]   if addon = 1
//! content
//! ```
//!
//! The content of `Open` is the UUID, and that of `Data` is one IP packet, which has its own
//! length. An unknown addon is skipped if its id is odd. If it is even, the receiver has to close.
use crate::varint;
use anyhow::{Context, Result, bail, ensure};
use bytes::{BufMut, BytesMut};
use rand::Rng;
use tokio::io::{AsyncRead, AsyncReadExt};

const VERSION: u8 = 1;

const PADDING: u64 = 1;
const REASON: u64 = 3;
const MTU: u64 = 5;
const PING: u64 = 7;
const PONG: u64 = 9;
const SESSION: u64 = 11;
const IPV6: u64 = 13;

/// The `reason` of a rejection.
pub(crate) const UNKNOWN_USER: u64 = 1;
pub(crate) const NO_ADDRESS: u64 = 2;

pub(crate) type Id = [u8; 16];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Kind {
    Open(Id),
    Reject,
    Data,
    Close,
    Control,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct Addons {
    pub(crate) reason: Option<u64>,
    /// The largest packet that the sender takes.
    pub(crate) mtu: Option<u16>,
    pub(crate) ping: Option<u64>,
    pub(crate) pong: Option<u64>,
    /// Lets a client continue its tunnel on a new connection.
    pub(crate) session: Option<Id>,
    /// Whether the server carries IPv6.
    pub(crate) ipv6: bool,
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Head {
    pub(crate) kind: Kind,
    pub(crate) addons: Addons,
    /// Where the content starts and ends.
    start: usize,
    end: usize,
}

impl Head {
    pub(crate) fn start(&self) -> usize {
        self.start
    }

    pub(crate) fn end(&self) -> usize {
        self.end
    }
}

fn read_addons(mut data: &[u8]) -> Result<Addons> {
    let mut addons = Addons::default();
    while !data.is_empty() {
        let id = varint::take(&mut data).context("incomplete addon")?;
        let len = varint::take(&mut data).context("incomplete addon")?;
        let len = usize::try_from(len)?;
        let (mut value, rest) = data.split_at_checked(len).context("incomplete addon")?;
        data = rest;
        let mut number = || varint::take(&mut value).context("invalid addon");
        match id {
            REASON => addons.reason = Some(number()?),
            MTU => addons.mtu = Some(number()?.try_into()?),
            PING => addons.ping = Some(number()?),
            PONG => addons.pong = Some(number()?),
            SESSION => addons.session = Some(value.try_into()?),
            IPV6 => addons.ipv6 = true,
            _ => ensure!(id % 2 == 1, "unknown addon {id}"),
        }
    }
    Ok(addons)
}

/// The length of the IP packet that `data` starts with.
fn packet_len(data: &[u8]) -> Result<Option<usize>> {
    let Some(first) = data.first() else {
        return Ok(None);
    };
    let (header, field) = match first >> 4 {
        4 => (usize::from(first & 0xf) * 4, 2),
        6 => (40, 4),
        _ => bail!("not an IP packet"),
    };
    let Some(field) = data.get(field..field + 2) else {
        return Ok(None);
    };
    let len = usize::from(u16::from_be_bytes([field[0], field[1]]));
    let len = if first >> 4 == 6 { len + 40 } else { len };
    ensure!(header >= 20 && len >= header, "invalid IP packet");
    Ok(Some(len))
}

/// Returns `None` if more data is needed.
pub(crate) fn parse(data: &[u8]) -> Result<Option<Head>> {
    let Some(&first) = data.first() else {
        return Ok(None);
    };
    ensure!(first >> 4 == VERSION, "not LFP version {VERSION}");
    let kind = first >> 1 & 7;
    ensure!(kind <= 4, "unknown frame type {kind}");
    let mut start = 1;
    let mut addons = Addons::default();
    if first & 1 == 1 {
        let Some(size) = data.get(1..3) else {
            return Ok(None);
        };
        start = 3 + usize::from(u16::from_be_bytes([size[0], size[1]]));
        let Some(area) = data.get(3..start) else {
            return Ok(None);
        };
        addons = read_addons(area)?;
    }
    let content = &data[start..];
    let (kind, len) = match kind {
        0 => match content.first_chunk() {
            Some(id) => (Kind::Open(*id), size_of::<Id>()),
            None => return Ok(None),
        },
        1 => (Kind::Reject, 0),
        2 => match packet_len(content)? {
            Some(len) if len <= content.len() => (Kind::Data, len),
            _ => return Ok(None),
        },
        3 => (Kind::Close, 0),
        _ => (Kind::Control, 0),
    };
    Ok(Some(Head {
        kind,
        addons,
        start,
        end: start + len,
    }))
}

fn put_number(area: &mut BytesMut, id: u64, value: Option<u64>) {
    if let Some(value) = value {
        let mut number = BytesMut::with_capacity(8);
        varint::put(&mut number, value);
        put_bytes(area, id, &number);
    }
}

fn put_bytes(area: &mut BytesMut, id: u64, value: &[u8]) {
    varint::put(area, id);
    varint::put(area, value.len() as u64);
    area.put_slice(value);
}

/// Everything except `Data`, with random padding.
pub(crate) fn put(buf: &mut BytesMut, kind: Kind, addons: &Addons) {
    let (number, content) = match &kind {
        Kind::Open(id) => (0, &id[..]),
        Kind::Reject => (1, &[][..]),
        Kind::Data => unreachable!("packets have no addons"),
        Kind::Close => (3, &[][..]),
        Kind::Control => (4, &[][..]),
    };
    let mut area = BytesMut::with_capacity(320);
    put_number(&mut area, REASON, addons.reason);
    put_number(&mut area, MTU, addons.mtu.map(u64::from));
    put_number(&mut area, PING, addons.ping);
    put_number(&mut area, PONG, addons.pong);
    if let Some(session) = &addons.session {
        put_bytes(&mut area, SESSION, session);
    }
    if addons.ipv6 {
        put_bytes(&mut area, IPV6, &[]);
    }
    let padding = rand::thread_rng().gen_range(16..256);
    put_bytes(&mut area, PADDING, &[0; 256][..padding]);
    buf.put_u8(VERSION << 4 | number << 1 | 1);
    buf.put_u16(area.len() as u16);
    buf.put_slice(&area);
    buf.put_slice(content);
}

/// `packet` must be a complete IP packet.
pub(crate) fn put_packet(buf: &mut BytesMut, packet: &[u8]) {
    buf.put_u8(VERSION << 4 | 2 << 1);
    buf.put_slice(packet);
}

/// Reads frames. Dropping the future of a method loses nothing.
pub(crate) struct Reader<R> {
    io: R,
    buf: BytesMut,
}

impl<R: AsyncRead + Unpin> Reader<R> {
    pub(crate) fn new(io: R) -> Self {
        Self::with_data(io, BytesMut::new())
    }

    /// `buf` has been read from `io` already.
    pub(crate) fn with_data(io: R, buf: BytesMut) -> Self {
        Self { io, buf }
    }

    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    pub(crate) fn into_parts(self) -> (R, BytesMut) {
        (self.io, self.buf)
    }

    /// The next frame if it has arrived already.
    pub(crate) fn buffered(&mut self) -> Result<Option<(Head, BytesMut)>> {
        let Some(head) = parse(&self.buf)? else {
            return Ok(None);
        };
        let mut frame = self.buf.split_to(head.end);
        let content = frame.split_off(head.start);
        Ok(Some((head, content)))
    }

    /// The next frame, which stays in the buffer.
    pub(crate) async fn peek(&mut self) -> Result<Head> {
        loop {
            if let Some(head) = parse(&self.buf)? {
                return Ok(head);
            }
            self.buf.reserve(32 * 1024);
            let read = self.io.read_buf(&mut self.buf).await?;
            ensure!(read > 0, "the connection was closed");
        }
    }

    pub(crate) async fn next(&mut self) -> Result<(Head, BytesMut)> {
        self.peek().await?;
        self.buffered()?.context("the frame is incomplete")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn packet(len: usize) -> Vec<u8> {
        let mut packet = vec![0; len];
        packet[0] = 0x45;
        packet[2..4].copy_from_slice(&(len as u16).to_be_bytes());
        packet
    }

    #[tokio::test]
    async fn reads_what_it_writes() -> Result<()> {
        let addons = Addons {
            reason: Some(UNKNOWN_USER),
            mtu: Some(1500),
            ping: Some(varint::MAX),
            pong: Some(0),
            session: Some([7; 16]),
            ipv6: true,
        };
        let mut v6 = vec![0; 48];
        v6[0] = 0x60;
        v6[5] = 8;
        let mut wire = BytesMut::new();
        put(&mut wire, Kind::Open([9; 16]), &addons);
        put_packet(&mut wire, &packet(1500));
        put_packet(&mut wire, &v6);
        put(&mut wire, Kind::Control, &Addons::default());
        put(&mut wire, Kind::Reject, &addons);
        put(&mut wire, Kind::Close, &Addons::default());
        let (mut tx, rx) = tokio::io::duplex(7);
        let sent = wire.clone();
        tokio::spawn(async move { tokio::io::AsyncWriteExt::write_all(&mut tx, &sent).await });
        let mut reader = Reader::new(rx);
        let (head, _) = reader.next().await?;
        assert_eq!(
            (head.kind, head.addons),
            (Kind::Open([9; 16]), addons.clone())
        );
        assert_eq!(reader.next().await?.1, packet(1500));
        assert_eq!(reader.next().await?.1, v6);
        assert_eq!(reader.next().await?.0.kind, Kind::Control);
        let (head, _) = reader.next().await?;
        assert_eq!((head.kind, head.addons), (Kind::Reject, addons));
        assert_eq!(reader.next().await?.0.kind, Kind::Close);
        assert!(reader.next().await.is_err());
        Ok(())
    }

    #[test]
    fn refuses_what_is_not_lfp() {
        for data in [
            &b"GET / HTTP/1.1\r\n"[..],
            &[22, 3, 1, 2, 0, 1],
            &[0; 17],
            &[0x1a],
            &[0x14, 0x00],
            &[0x14, 0x45, 0, 0, 19],
        ] {
            let refused = parse(data).is_err();
            // A TLS record looks like `Close`, which cannot come first.
            assert!(refused || data[0] == 22, "{data:?}");
        }
        assert!(!matches!(
            parse(&[22, 3, 1, 2, 0, 1]).unwrap().unwrap().kind,
            Kind::Open(_)
        ));
    }

    #[test]
    fn skips_only_odd_unknown_addons() {
        let frame = |id| [VERSION << 4 | 4 << 1 | 1, 0, 3, id, 1, 0];
        assert!(parse(&frame(15)).unwrap().is_some());
        assert!(parse(&frame(2)).is_err());
        assert!(parse(&[VERSION << 4 | 4 << 1 | 1, 0, 2, 15, 1]).is_err());
    }
}
