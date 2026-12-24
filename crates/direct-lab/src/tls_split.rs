use crate::config::{
    ClientHelloSplitPosition, MAX_TLS_RECORD_LEN, SplitPoint, TlsRecordClientHelloSplitOptions,
};
use rand::Rng;
use std::{
    collections::VecDeque,
    io,
    ops::Range,
    pin::Pin,
    task::{Context, Poll, ready},
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    time::Sleep,
};

const TLS_HANDSHAKE_CONTENT_TYPE: u8 = 0x16;
const TLS_CLIENT_HELLO_TYPE: u8 = 0x01;
const TLS_EXT_SERVER_NAME: u16 = 0x0000;
const TLS_SNI_HOST_NAME: u8 = 0x00;

/// Parsed byte offsets inside a TLS ClientHello handshake payload (starting at `0x01`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ClientHelloLayout {
    pub extensions_len_offset: Option<usize>,
    pub sni_range: Option<Range<usize>>,
}

impl ClientHelloLayout {
    /// Permissively locates `extensions_length` and the first `server_name` host_name entry.
    pub fn parse(payload: &[u8]) -> Option<Self> {
        if payload.len() < 4 || payload[0] != TLS_CLIENT_HELLO_TYPE {
            return None;
        }
        let hs_len = u32::from_be_bytes([0, payload[1], payload[2], payload[3]]) as usize;
        let body_end = payload.len().min(4usize.saturating_add(hs_len));
        // legacy_version (2) + random (32)
        let mut cursor = 4 + 2 + 32;
        if cursor >= body_end {
            return Some(Self::default());
        }
        // session_id
        let sid_len = payload[cursor] as usize;
        cursor = cursor.checked_add(1 + sid_len)?;
        // cipher_suites
        if cursor + 2 > body_end {
            return Some(Self::default());
        }
        let cs_len = u16::from_be_bytes([payload[cursor], payload[cursor + 1]]) as usize;
        cursor = cursor.checked_add(2 + cs_len)?;
        // compression_methods
        if cursor + 1 > body_end {
            return Some(Self::default());
        }
        let comp_len = payload[cursor] as usize;
        cursor = cursor.checked_add(1 + comp_len)?;
        // extensions
        if cursor + 2 > body_end {
            return Some(Self::default());
        }
        let mut layout = Self {
            extensions_len_offset: Some(cursor),
            ..Self::default()
        };
        let exts_len = u16::from_be_bytes([payload[cursor], payload[cursor + 1]]) as usize;
        cursor += 2;
        let exts_end = cursor.saturating_add(exts_len).min(body_end);
        while cursor + 4 <= exts_end {
            let ext_type = u16::from_be_bytes([payload[cursor], payload[cursor + 1]]);
            let ext_len = u16::from_be_bytes([payload[cursor + 2], payload[cursor + 3]]) as usize;
            let data_start = cursor + 4;
            let Some(data_end) = data_start.checked_add(ext_len) else {
                break;
            };
            if data_end > exts_end {
                break;
            }
            if ext_type == TLS_EXT_SERVER_NAME {
                if data_end - data_start >= 2 {
                    let list_len =
                        u16::from_be_bytes([payload[data_start], payload[data_start + 1]]) as usize;
                    let mut p = data_start + 2;
                    let list_end = p.saturating_add(list_len).min(data_end);
                    while p + 3 <= list_end {
                        let name_type = payload[p];
                        let name_len =
                            u16::from_be_bytes([payload[p + 1], payload[p + 2]]) as usize;
                        let name_start = p + 3;
                        let Some(name_end) = name_start.checked_add(name_len) else {
                            break;
                        };
                        if name_end > list_end {
                            break;
                        }
                        if name_type == TLS_SNI_HOST_NAME && name_len > 0 {
                            layout.sni_range = Some(name_start..name_end);
                            return Some(layout);
                        }
                        p = name_end;
                    }
                }
                return Some(layout);
            }
            cursor = data_end;
        }
        Some(layout)
    }
}

pub(crate) fn apply_offset(base: usize, delta: i32) -> Option<usize> {
    let val = (base as i64).checked_add(i64::from(delta))?;
    usize::try_from(val).ok()
}

pub(crate) fn midsld_cut(payload: &[u8], sni: &Range<usize>) -> Option<usize> {
    let bytes = payload.get(sni.clone())?;
    let trimmed_len = bytes
        .iter()
        .rposition(|&b| b != b'.')
        .map(|i| i + 1)
        .unwrap_or(bytes.len());
    let host = &bytes[..trimmed_len];
    let mut labels: Vec<Range<usize>> = Vec::new();
    let mut start = 0;
    for (i, &b) in host.iter().enumerate() {
        if b == b'.' {
            if i > start {
                labels.push(start..i);
            }
            start = i + 1;
        }
    }
    if host.len() > start {
        labels.push(start..host.len());
    }
    if labels.is_empty() {
        return Some(sni.start + sni.len() / 2);
    }
    let target = if labels.len() >= 2 {
        &labels[labels.len() - 2]
    } else {
        &labels[0]
    };
    Some(sni.start + target.start + target.len() / 2)
}

pub fn resolve_cut_points(
    payload: &[u8],
    layout: Option<&ClientHelloLayout>,
    position: &ClientHelloSplitPosition,
) -> Vec<usize> {
    if payload.len() < 2 {
        return Vec::new();
    }
    let sni = layout.and_then(|l| l.sni_range.as_ref());
    let ext_off = layout.and_then(|l| l.extensions_len_offset);
    let mut cuts = Vec::with_capacity(position.as_slice().len());
    for point in position.as_slice() {
        let cut = match *point {
            SplitPoint::Offset(n) => Some(n as usize),
            SplitPoint::SubHeader => Some(2),
            SplitPoint::Extensions => ext_off,
            SplitPoint::ExtensionsLen => ext_off.map(|o| o + 1),
            SplitPoint::SniStart | SplitPoint::HostStart => sni.map(|r| r.start),
            SplitPoint::SniMid | SplitPoint::HostMid => Some(match sni {
                Some(r) if r.len() >= 2 => r.start + r.len() / 2,
                Some(r) => r.start,
                None => payload.len() / 2,
            }),
            SplitPoint::MidSld => Some(match sni {
                Some(r) => midsld_cut(payload, r).unwrap_or(r.start + r.len() / 2),
                None => payload.len() / 2,
            }),
            SplitPoint::SniOffset(delta) => sni.and_then(|r| apply_offset(r.start, delta)),
            SplitPoint::ExtensionsOffset(delta) => ext_off.and_then(|o| apply_offset(o, delta)),
            SplitPoint::Mid => Some(payload.len() / 2),
            SplitPoint::Random => {
                let mut rng = rand::thread_rng();
                match sni {
                    Some(r) if r.len() >= 2 => Some(rng.gen_range((r.start + 1)..r.end)),
                    _ => Some(rng.gen_range(1..payload.len())),
                }
            }
        };
        if let Some(c) = cut
            && c >= 1
            && c < payload.len()
        {
            cuts.push(c);
        }
    }
    cuts.sort_unstable();
    cuts.dedup();
    cuts
}

/// Splits one complete TLS ClientHello record (`[0x16, ver_hi, ver_lo, len_hi, len_lo, payload...]`)
/// into multiple valid TLS handshake records according to `opts`.
pub fn split_client_hello_record(
    record: &[u8],
    opts: &TlsRecordClientHelloSplitOptions,
) -> Vec<Vec<u8>> {
    if record.len() < 6 || record[0] != TLS_HANDSHAKE_CONTENT_TYPE {
        return vec![record.to_vec()];
    }
    let rec_len = u16::from_be_bytes([record[3], record[4]]) as usize;
    if record.len() != 5 + rec_len {
        return vec![record.to_vec()];
    }
    let orig_ver = [record[1], record[2]];
    let payload = &record[5..];
    if payload[0] != TLS_CLIENT_HELLO_TYPE {
        return vec![record.to_vec()];
    }
    let layout = ClientHelloLayout::parse(payload);
    let cuts = resolve_cut_points(payload, layout.as_ref(), &opts.position);
    if cuts.is_empty() {
        return vec![record.to_vec()];
    }

    let mut segments = Vec::with_capacity(cuts.len() + 1);
    let mut start = 0;
    for (idx, end) in cuts
        .into_iter()
        .chain(std::iter::once(payload.len()))
        .enumerate()
    {
        let chunk = &payload[start..end];
        let ver = if opts.heterogeneous_version {
            if idx == 0 {
                [0x03, 0x03]
            } else {
                [0x03, 0x01]
            }
        } else {
            orig_ver
        };
        let mut out = Vec::with_capacity(5 + chunk.len());
        out.push(TLS_HANDSHAKE_CONTENT_TYPE);
        out.extend_from_slice(&ver);
        out.extend_from_slice(&(chunk.len() as u16).to_be_bytes());
        out.extend_from_slice(chunk);
        segments.push(out);
        start = end;
    }

    if opts.split_write {
        segments
    } else {
        let total: usize = segments.iter().map(Vec::len).sum();
        let mut merged = Vec::with_capacity(total);
        for seg in segments {
            merged.extend_from_slice(&seg);
        }
        vec![merged]
    }
}

enum SplitState {
    Buffering {
        in_buf: Vec<u8>,
    },
    Draining {
        segments: VecDeque<Vec<u8>>,
        offset: usize,
        delay: Option<Pin<Box<Sleep>>>,
    },
    Passthrough,
}

/// Wraps an outbound stream and splits only the initial TLS ClientHello
/// record before entering zero-overhead passthrough mode.
pub struct TlsRecordSplitStream<S> {
    inner: S,
    opts: TlsRecordClientHelloSplitOptions,
    state: SplitState,
}

impl<S> TlsRecordSplitStream<S> {
    pub fn new(inner: S, opts: TlsRecordClientHelloSplitOptions) -> Self {
        Self {
            inner,
            opts,
            state: SplitState::Buffering {
                in_buf: Vec::with_capacity(512),
            },
        }
    }

    pub fn into_inner(self) -> S {
        self.inner
    }

    pub(crate) fn prefix_is_valid_client_hello_so_far(buf: &[u8]) -> bool {
        if !buf.is_empty() && buf[0] != TLS_HANDSHAKE_CONTENT_TYPE {
            return false;
        }
        if buf.len() >= 2 && buf[1] != 0x03 {
            return false;
        }
        if buf.len() >= 3 && buf[2] > 0x04 {
            return false;
        }
        if buf.len() >= 5 {
            let rec_len = u16::from_be_bytes([buf[3], buf[4]]) as usize;
            if rec_len == 0 || rec_len > MAX_TLS_RECORD_LEN {
                return false;
            }
        }
        if buf.len() >= 6 && buf[5] != TLS_CLIENT_HELLO_TYPE {
            return false;
        }
        true
    }

    fn enter_draining(&mut self, segments: Vec<Vec<u8>>) {
        let mut queue: VecDeque<Vec<u8>> = segments.into_iter().filter(|s| !s.is_empty()).collect();
        if queue.is_empty() {
            self.state = SplitState::Passthrough;
        } else {
            self.state = SplitState::Draining {
                segments: std::mem::take(&mut queue),
                offset: 0,
                delay: None,
            };
        }
    }
}

impl<S: AsyncWrite + Unpin> TlsRecordSplitStream<S> {
    fn poll_drain(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        loop {
            match &mut self.state {
                SplitState::Draining {
                    segments,
                    offset,
                    delay,
                } => {
                    if let Some(sleep) = delay.as_mut() {
                        ready!(sleep.as_mut().poll(cx));
                        *delay = None;
                    }
                    let Some(front) = segments.front() else {
                        self.state = SplitState::Passthrough;
                        return Poll::Ready(Ok(()));
                    };
                    let remaining = &front[*offset..];
                    let written = ready!(Pin::new(&mut self.inner).poll_write(cx, remaining))?;
                    if written == 0 {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::WriteZero,
                            "failed to write split TLS record fragment",
                        )));
                    }
                    *offset += written;
                    if *offset >= front.len() {
                        segments.pop_front();
                        *offset = 0;
                        if segments.is_empty() {
                            self.state = SplitState::Passthrough;
                            return Poll::Ready(Ok(()));
                        }
                        if self.opts.write_delay_ms > 0 {
                            *delay = Some(Box::pin(tokio::time::sleep(Duration::from_millis(
                                self.opts.write_delay_ms,
                            ))));
                        }
                    }
                }
                SplitState::Passthrough => return Poll::Ready(Ok(())),
                SplitState::Buffering { .. } => return Poll::Ready(Ok(())),
            }
        }
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncRead for TlsRecordSplitStream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        // Ensure delayed split fragments continue draining even if the caller starts
        // reading without calling flush() first.
        if matches!(self.state, SplitState::Draining { .. }) {
            let _ = self.poll_drain(cx)?;
        }
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for TlsRecordSplitStream<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }

        if matches!(self.state, SplitState::Passthrough) {
            return Pin::new(&mut self.inner).poll_write(cx, buf);
        }

        if matches!(self.state, SplitState::Draining { .. }) {
            ready!(self.poll_drain(cx))?;
            return Pin::new(&mut self.inner).poll_write(cx, buf);
        }

        // Buffering initial bytes to inspect whether this is a TLS ClientHello record.
        let mut consumed = 0usize;
        let ready_to_drain = match &mut self.state {
            SplitState::Buffering { in_buf } => {
                // Consume only up to the 6-byte handshake header probe first so we never
                // swallow trailing bytes of a non-TLS protocol stream.
                let mut flush_raw = false;
                let mut complete_record = false;
                while consumed < buf.len() {
                    let target_len = if in_buf.len() < 6 {
                        6
                    } else {
                        let rec_len = u16::from_be_bytes([in_buf[3], in_buf[4]]) as usize;
                        5 + rec_len
                    };
                    let need = target_len - in_buf.len();
                    let take = need.min(buf.len() - consumed);
                    in_buf.extend_from_slice(&buf[consumed..consumed + take]);
                    consumed += take;

                    if !Self::prefix_is_valid_client_hello_so_far(in_buf) {
                        flush_raw = true;
                        break;
                    }
                    if in_buf.len() >= 6 {
                        let rec_len = u16::from_be_bytes([in_buf[3], in_buf[4]]) as usize;
                        if in_buf.len() == 5 + rec_len {
                            complete_record = true;
                            break;
                        }
                    }
                }
                if flush_raw {
                    Some(std::mem::take(in_buf))
                } else if complete_record {
                    let raw = std::mem::take(in_buf);
                    let segs = if self.opts.enable {
                        split_client_hello_record(&raw, &self.opts)
                    } else {
                        vec![raw]
                    };
                    self.enter_draining(segs);
                    None
                } else {
                    return Poll::Ready(Ok(consumed));
                }
            }
            _ => unreachable!(),
        };

        if let Some(raw) = ready_to_drain {
            self.enter_draining(vec![raw]);
        }

        // Kick off draining immediately so write_delay_ms == 0 completes in one shot
        // when the socket buffer has room. Propagate fatal write errors; Pending simply
        // leaves the remaining fragments queued in Draining.
        match self.poll_drain(cx) {
            Poll::Ready(Err(err)) => Poll::Ready(Err(err)),
            Poll::Ready(Ok(())) | Poll::Pending => Poll::Ready(Ok(consumed)),
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if matches!(self.state, SplitState::Draining { .. }) {
            ready!(self.poll_drain(cx))?;
        }
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if let SplitState::Buffering { in_buf } = &mut self.state {
            if !in_buf.is_empty() {
                let raw = std::mem::take(in_buf);
                self.enter_draining(vec![raw]);
            } else {
                self.state = SplitState::Passthrough;
            }
        }
        if matches!(self.state, SplitState::Draining { .. }) {
            ready!(self.poll_drain(cx))?;
        }
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}
