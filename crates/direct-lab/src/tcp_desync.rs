use crate::{
    config::{
        ClientHelloSplitPosition, MAX_TLS_RECORD_LEN, SplitPoint, TcpOobOptions, TcpPipelineConfig,
        TcpSplitOptions,
    },
    http_evasion::{
        MAX_HTTP_HEADER_LEN, find_crlf, find_crlf_crlf, find_http_host_range,
        has_http_method_prefix, is_http_request_prefix, is_valid_http1x_request_line,
        transform_http_request,
    },
    tls_split::{
        ClientHelloLayout, TlsRecordSplitStream, apply_offset, midsld_cut,
        split_client_hello_record,
    },
};
use rand::Rng;
use std::{
    collections::VecDeque,
    io,
    pin::Pin,
    task::{Context, Poll, ready},
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    net::TcpStream,
    time::Sleep,
};

const TLS_HANDSHAKE_CONTENT_TYPE: u8 = 0x16;

/// Callback invoked by `DirectLabTcpStream` to send one TCP out-of-band (`MSG_OOB`) byte.
pub type OobSendFn<S> = fn(&mut S, &mut Context<'_>, u8) -> Poll<io::Result<bool>>;

struct TlsWireMap {
    /// Each entry is `(wire_payload_start, hs_start, len)` for consecutive TLS handshake records.
    records: Vec<(usize, usize, usize)>,
    reassembled_hs: Vec<u8>,
    layout: ClientHelloLayout,
}

impl TlsWireMap {
    fn parse(wire: &[u8]) -> Option<Self> {
        let mut records = Vec::new();
        let mut reassembled_hs = Vec::new();
        let mut pos = 0usize;
        while pos + 5 <= wire.len() {
            if wire[pos] != TLS_HANDSHAKE_CONTENT_TYPE
                || wire[pos + 1] != 0x03
                || wire[pos + 2] > 0x04
            {
                break;
            }
            let len = u16::from_be_bytes([wire[pos + 3], wire[pos + 4]]) as usize;
            if len == 0 || len > MAX_TLS_RECORD_LEN || pos + 5 + len > wire.len() {
                break;
            }
            let hs_start = reassembled_hs.len();
            records.push((pos + 5, hs_start, len));
            reassembled_hs.extend_from_slice(&wire[pos + 5..pos + 5 + len]);
            pos += 5 + len;
        }
        if records.is_empty() || pos != wire.len() {
            return None;
        }
        let layout = ClientHelloLayout::parse(&reassembled_hs)?;
        Some(Self {
            records,
            reassembled_hs,
            layout,
        })
    }

    fn map_hs_offset_to_wire(&self, hs_offset: usize) -> Option<usize> {
        for &(wire_payload_start, hs_start, len) in &self.records {
            if hs_offset >= hs_start && hs_offset < hs_start + len {
                return Some(wire_payload_start + (hs_offset - hs_start));
            }
        }
        None
    }
}

fn resolve_point_on_wire(
    wire: &[u8],
    tls: Option<&TlsWireMap>,
    http_host: Option<&std::ops::Range<usize>>,
    point: SplitPoint,
) -> Option<usize> {
    if wire.len() < 2 {
        return None;
    }
    let cut = if let Some(tls) = tls {
        let sni = tls.layout.sni_range.as_ref();
        let ext_off = tls.layout.extensions_len_offset;
        match point {
            SplitPoint::Offset(n) => Some(n as usize),
            SplitPoint::SubHeader => tls.map_hs_offset_to_wire(2),
            SplitPoint::Extensions => ext_off.and_then(|o| tls.map_hs_offset_to_wire(o)),
            SplitPoint::ExtensionsLen => ext_off.and_then(|o| tls.map_hs_offset_to_wire(o + 1)),
            SplitPoint::SniStart | SplitPoint::HostStart => {
                sni.and_then(|r| tls.map_hs_offset_to_wire(r.start))
            }
            SplitPoint::SniMid | SplitPoint::HostMid => match sni {
                Some(r) if r.len() >= 2 => tls.map_hs_offset_to_wire(r.start + r.len() / 2),
                Some(r) => tls.map_hs_offset_to_wire(r.start),
                None => Some(wire.len() / 2),
            },
            SplitPoint::MidSld => match sni {
                Some(r) => midsld_cut(&tls.reassembled_hs, r)
                    .and_then(|c| tls.map_hs_offset_to_wire(c))
                    .or_else(|| tls.map_hs_offset_to_wire(r.start + r.len() / 2)),
                None => Some(wire.len() / 2),
            },
            SplitPoint::SniOffset(delta) => sni
                .and_then(|r| apply_offset(r.start, delta))
                .and_then(|o| tls.map_hs_offset_to_wire(o)),
            SplitPoint::ExtensionsOffset(delta) => ext_off
                .and_then(|o| apply_offset(o, delta))
                .and_then(|o| tls.map_hs_offset_to_wire(o)),
            SplitPoint::Mid => Some(wire.len() / 2),
            SplitPoint::Random => {
                let mut rng = rand::thread_rng();
                match sni {
                    Some(r) if r.len() >= 2 => {
                        let hs_cut = rng.gen_range((r.start + 1)..r.end);
                        tls.map_hs_offset_to_wire(hs_cut)
                    }
                    _ => Some(rng.gen_range(1..wire.len())),
                }
            }
        }
    } else if let Some(host) = http_host {
        match point {
            SplitPoint::Offset(n) => Some(n as usize),
            SplitPoint::HostStart | SplitPoint::SniStart => Some(host.start),
            SplitPoint::HostMid | SplitPoint::SniMid => {
                if host.len() >= 2 {
                    Some(host.start + host.len() / 2)
                } else {
                    Some(host.start)
                }
            }
            SplitPoint::MidSld => {
                midsld_cut(wire, host).or_else(|| Some(host.start + host.len() / 2))
            }
            SplitPoint::SniOffset(delta) => apply_offset(host.start, delta),
            SplitPoint::Mid => Some(wire.len() / 2),
            SplitPoint::Random => {
                let mut rng = rand::thread_rng();
                if host.len() >= 2 {
                    Some(rng.gen_range((host.start + 1)..host.end))
                } else {
                    Some(rng.gen_range(1..wire.len()))
                }
            }
            SplitPoint::SubHeader
            | SplitPoint::Extensions
            | SplitPoint::ExtensionsLen
            | SplitPoint::ExtensionsOffset(_) => None,
        }
    } else {
        // Generic / Other TCP payload: only numeric/mid/random offsets apply.
        match point {
            SplitPoint::Offset(n) => Some(n as usize),
            SplitPoint::Mid => Some(wire.len() / 2),
            SplitPoint::Random => Some(rand::thread_rng().gen_range(1..wire.len())),
            SplitPoint::SubHeader
            | SplitPoint::Extensions
            | SplitPoint::ExtensionsLen
            | SplitPoint::SniStart
            | SplitPoint::SniMid
            | SplitPoint::MidSld
            | SplitPoint::SniOffset(_)
            | SplitPoint::ExtensionsOffset(_)
            | SplitPoint::HostStart
            | SplitPoint::HostMid => None,
        }
    };

    cut.filter(|&c| c >= 1 && c < wire.len())
}

/// Resolves wire-level TCP write cut points for TLS ClientHello (single or already-split records),
/// plaintext HTTP/1.x requests, or generic TCP payloads.
pub fn resolve_tcp_cut_points(wire: &[u8], position: &ClientHelloSplitPosition) -> Vec<usize> {
    if wire.len() < 2 {
        return Vec::new();
    }
    let tls = TlsWireMap::parse(wire);
    let http_host = if tls.is_none() {
        find_http_host_range(wire)
    } else {
        None
    };

    let mut cuts = Vec::with_capacity(position.as_slice().len());
    for &point in position.as_slice() {
        if let Some(c) = resolve_point_on_wire(wire, tls.as_ref(), http_host.as_ref(), point) {
            cuts.push(c);
        }
    }
    cuts.sort_unstable();
    cuts.dedup();
    cuts
}

#[derive(Debug, PartialEq, Eq)]
enum DrainItem {
    Data(Vec<u8>),
    Oob(u8),
}

fn build_drain_items(
    base_segments: Vec<Vec<u8>>,
    tcp_split: &TcpSplitOptions,
    tcp_oob: &TcpOobOptions,
) -> Vec<DrainItem> {
    let total_len: usize = base_segments.iter().map(Vec::len).sum();
    if total_len == 0 {
        return Vec::new();
    }
    if !tcp_split.enable && !tcp_oob.enable {
        return base_segments
            .into_iter()
            .filter(|s| !s.is_empty())
            .map(DrainItem::Data)
            .collect();
    }

    let mut wire = Vec::with_capacity(total_len);
    let mut cuts = Vec::new();
    for (idx, seg) in base_segments.iter().enumerate() {
        if seg.is_empty() {
            continue;
        }
        if idx > 0 && !wire.is_empty() {
            cuts.push(wire.len());
        }
        wire.extend_from_slice(seg);
    }

    if wire.len() < 2 {
        return vec![DrainItem::Data(wire)];
    }

    let tls = TlsWireMap::parse(&wire);
    let http_host = if tls.is_none() {
        find_http_host_range(&wire)
    } else {
        None
    };

    if tcp_split.enable {
        for &point in tcp_split.position.as_slice() {
            if let Some(c) = resolve_point_on_wire(&wire, tls.as_ref(), http_host.as_ref(), point) {
                cuts.push(c);
            }
        }
    }

    let oob_cut = if tcp_oob.enable {
        resolve_point_on_wire(&wire, tls.as_ref(), http_host.as_ref(), tcp_oob.position)
    } else {
        None
    };
    if let Some(c) = oob_cut {
        cuts.push(c);
    }

    cuts.sort_unstable();
    cuts.dedup();

    let mut items = Vec::with_capacity(cuts.len() + 2);
    let mut start = 0usize;
    let mut oob_emitted = false;
    for end in cuts.into_iter().chain(std::iter::once(wire.len())) {
        if end > start {
            items.push(DrainItem::Data(wire[start..end].to_vec()));
            start = end;
        }
        if !oob_emitted && oob_cut == Some(end) {
            items.push(DrainItem::Oob(tcp_oob.byte));
            oob_emitted = true;
        }
    }
    items
}

fn plan_tls_client_hello(record: &[u8], cfg: &TcpPipelineConfig) -> Vec<DrainItem> {
    let base_segments = if cfg.tls_record_split.enable {
        split_client_hello_record(record, &cfg.tls_record_split)
    } else {
        vec![record.to_vec()]
    };
    build_drain_items(base_segments, &cfg.tcp_split, &cfg.tcp_oob)
}

fn plan_http_request(header: &[u8], cfg: &TcpPipelineConfig) -> Vec<DrainItem> {
    let transformed =
        transform_http_request(header, cfg.active_http_host_evasion(), cfg.http_crlf_prefix);
    build_drain_items(vec![transformed], &cfg.tcp_split, &cfg.tcp_oob)
}

fn plan_other_tcp(chunk: &[u8], cfg: &TcpPipelineConfig) -> Vec<DrainItem> {
    build_drain_items(vec![chunk.to_vec()], &cfg.tcp_split, &cfg.tcp_oob)
}

#[cfg(unix)]
fn send_tcp_oob(stream: &mut TcpStream, cx: &mut Context<'_>, byte: u8) -> Poll<io::Result<bool>> {
    use std::os::fd::AsRawFd;
    use tokio::io::Interest;

    loop {
        ready!(stream.poll_write_ready(cx))?;
        let fd = stream.as_raw_fd();
        match stream.try_io(Interest::WRITABLE, || {
            loop {
                let rc = unsafe {
                    libc::send(
                        fd,
                        (&byte as *const u8).cast::<libc::c_void>(),
                        1,
                        libc::MSG_OOB,
                    )
                };
                if rc >= 0 {
                    return Ok(());
                }
                let err = io::Error::last_os_error();
                if err.kind() != io::ErrorKind::Interrupted {
                    return Err(err);
                }
            }
        }) {
            Ok(()) => return Poll::Ready(Ok(true)),
            Err(err) if err.kind() == io::ErrorKind::WouldBlock => continue,
            Err(err) => return Poll::Ready(Err(err)),
        }
    }
}

#[cfg(windows)]
fn send_tcp_oob(stream: &mut TcpStream, cx: &mut Context<'_>, byte: u8) -> Poll<io::Result<bool>> {
    use std::os::windows::io::AsRawSocket;
    use tokio::io::Interest;
    use windows_sys::Win32::Networking::WinSock::{
        MSG_OOB, SOCKET, SOCKET_ERROR, WSAGetLastError, send,
    };

    loop {
        ready!(stream.poll_write_ready(cx))?;
        let sock = stream.as_raw_socket() as SOCKET;
        match stream.try_io(Interest::WRITABLE, || {
            loop {
                let rc = unsafe { send(sock, std::ptr::from_ref(&byte), 1, MSG_OOB) };
                if rc != SOCKET_ERROR {
                    return Ok(());
                }
                let err = io::Error::from_raw_os_error(unsafe { WSAGetLastError() });
                if err.kind() != io::ErrorKind::Interrupted {
                    return Err(err);
                }
            }
        }) {
            Ok(()) => return Poll::Ready(Ok(true)),
            Err(err) if err.kind() == io::ErrorKind::WouldBlock => continue,
            Err(err) => return Poll::Ready(Err(err)),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum DetectMode {
    Initial,
    Tls,
    Http,
}

enum PipelineState {
    Detecting {
        mode: DetectMode,
        in_buf: Vec<u8>,
    },
    Draining {
        items: VecDeque<DrainItem>,
        offset: usize,
        delay: Option<Pin<Box<Sleep>>>,
        write_delay_ms: u64,
    },
    Passthrough,
}

/// Unified userspace initial-payload DPI-evasion pipeline for TCP streams.
///
/// Pipeline execution order:
/// - TLS ClientHello: `tls-record-clienthello-split` -> `tcp-split` / `tcp-oob`
/// - Plaintext HTTP/1.x: `http-host-evasion` -> `http-crlf-prefix` -> `tcp-split` / `tcp-oob`
/// - Other TCP: `tcp-split` (numeric/mid/random) / `tcp-oob` on the initial write chunk
///
/// After draining the initial transformed payload, the stream switches to zero-overhead
/// passthrough mode.
pub struct DirectLabTcpStream<S> {
    inner: S,
    config: TcpPipelineConfig,
    state: PipelineState,
    oob_sender: Option<OobSendFn<S>>,
}

impl<S> DirectLabTcpStream<S> {
    pub fn new(inner: S, config: TcpPipelineConfig) -> Self {
        let state = if config.is_active() {
            PipelineState::Detecting {
                mode: DetectMode::Initial,
                in_buf: Vec::with_capacity(512),
            }
        } else {
            PipelineState::Passthrough
        };
        Self {
            inner,
            config,
            state,
            oob_sender: None,
        }
    }

    pub fn with_oob_sender(mut self, sender: OobSendFn<S>) -> Self {
        self.oob_sender = Some(sender);
        self
    }

    pub fn into_inner(self) -> S {
        self.inner
    }

    fn tls_delay_ms(config: &TcpPipelineConfig) -> u64 {
        let tls_delay = if config.tls_record_split.enable {
            config.tls_record_split.write_delay_ms
        } else {
            0
        };
        let tcp_delay = if config.tcp_split.enable {
            config.tcp_split.write_delay_ms
        } else {
            0
        };
        tls_delay.max(tcp_delay)
    }

    fn tcp_split_delay_ms(config: &TcpPipelineConfig) -> u64 {
        if config.tcp_split.enable {
            config.tcp_split.write_delay_ms
        } else {
            0
        }
    }

    fn enter_draining(&mut self, items: Vec<DrainItem>, write_delay_ms: u64) {
        let queue: VecDeque<DrainItem> = items
            .into_iter()
            .filter(|item| match item {
                DrainItem::Data(b) => !b.is_empty(),
                DrainItem::Oob(_) => true,
            })
            .collect();
        if queue.is_empty() {
            self.state = PipelineState::Passthrough;
        } else {
            self.state = PipelineState::Draining {
                items: queue,
                offset: 0,
                delay: None,
                write_delay_ms,
            };
        }
    }
}

impl DirectLabTcpStream<TcpStream> {
    /// Wraps a `tokio::net::TcpStream` with `MSG_OOB` support enabled on Unix and Windows targets.
    pub fn for_tcp(inner: TcpStream, config: TcpPipelineConfig) -> Self {
        let stream = Self::new(inner, config);
        #[cfg(any(unix, windows))]
        {
            stream.with_oob_sender(send_tcp_oob)
        }
        #[cfg(not(any(unix, windows)))]
        {
            stream
        }
    }
}

impl<S: AsyncWrite + Unpin> DirectLabTcpStream<S> {
    fn poll_drain(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        loop {
            match &mut self.state {
                PipelineState::Draining {
                    items,
                    offset,
                    delay,
                    write_delay_ms,
                } => {
                    if let Some(sleep) = delay.as_mut() {
                        ready!(sleep.as_mut().poll(cx));
                        *delay = None;
                    }
                    let Some(front) = items.front() else {
                        self.state = PipelineState::Passthrough;
                        return Poll::Ready(Ok(()));
                    };
                    match front {
                        DrainItem::Data(chunk) => {
                            let remaining = &chunk[*offset..];
                            let written =
                                ready!(Pin::new(&mut self.inner).poll_write(cx, remaining))?;
                            if written == 0 {
                                return Poll::Ready(Err(io::Error::new(
                                    io::ErrorKind::WriteZero,
                                    "failed to write direct-lab TCP payload segment",
                                )));
                            }
                            *offset += written;
                            if *offset >= chunk.len() {
                                items.pop_front();
                                *offset = 0;
                                if items.is_empty() {
                                    self.state = PipelineState::Passthrough;
                                    return Poll::Ready(Ok(()));
                                }
                                if *write_delay_ms > 0
                                    && matches!(items.front(), Some(DrainItem::Data(_)))
                                {
                                    *delay = Some(Box::pin(tokio::time::sleep(
                                        Duration::from_millis(*write_delay_ms),
                                    )));
                                }
                            }
                        }
                        DrainItem::Oob(byte) => {
                            let byte = *byte;
                            if let Some(sender) = self.oob_sender {
                                match ready!(sender(&mut self.inner, cx, byte)) {
                                    Ok(true) => {
                                        tracing::debug!(
                                            byte,
                                            "direct-lab sent TCP MSG_OOB urgent byte"
                                        );
                                    }
                                    Ok(false) => {
                                        tracing::debug!(
                                            "direct-lab skipped tcp-oob on unsupported stream"
                                        );
                                    }
                                    Err(err) => {
                                        tracing::debug!(
                                            %err,
                                            "direct-lab tcp-oob send failed, continuing stream"
                                        );
                                    }
                                }
                            } else {
                                tracing::debug!(
                                    "direct-lab skipped tcp-oob (non-TcpStream or unsupported platform)"
                                );
                            }
                            items.pop_front();
                            *offset = 0;
                            if items.is_empty() {
                                self.state = PipelineState::Passthrough;
                                return Poll::Ready(Ok(()));
                            }
                            if *write_delay_ms > 0
                                && matches!(items.front(), Some(DrainItem::Data(_)))
                            {
                                *delay = Some(Box::pin(tokio::time::sleep(Duration::from_millis(
                                    *write_delay_ms,
                                ))));
                            }
                        }
                    }
                }
                PipelineState::Passthrough | PipelineState::Detecting { .. } => {
                    return Poll::Ready(Ok(()));
                }
            }
        }
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncRead for DirectLabTcpStream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        // Drive pending Draining segments even when callers read without calling flush().
        if matches!(self.state, PipelineState::Draining { .. }) {
            let _ = self.poll_drain(cx)?;
        }
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for DirectLabTcpStream<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }

        if matches!(this.state, PipelineState::Passthrough) {
            return Pin::new(&mut this.inner).poll_write(cx, buf);
        }

        if matches!(this.state, PipelineState::Draining { .. }) {
            ready!(this.poll_drain(cx))?;
            return Pin::new(&mut this.inner).poll_write(cx, buf);
        }

        // Handle DetectMode::Initial classification without unnecessary buffering on Other TCP.
        if let PipelineState::Detecting { mode, in_buf } = &mut this.state
            && *mode == DetectMode::Initial
            && in_buf.is_empty()
        {
            if buf[0] == TLS_HANDSHAKE_CONTENT_TYPE && this.config.inspects_tls() {
                *mode = DetectMode::Tls;
            } else if is_http_request_prefix(&buf[..buf.len().min(8)])
                && this.config.inspects_http()
            {
                *mode = DetectMode::Http;
            } else if this.config.tcp_split.enable || this.config.tcp_oob.enable {
                let items = plan_other_tcp(buf, &this.config);
                if items.len() <= 1 && matches!(items.first(), Some(DrainItem::Data(_)) | None) {
                    this.state = PipelineState::Passthrough;
                    return Pin::new(&mut this.inner).poll_write(cx, buf);
                }
                let delay = Self::tcp_split_delay_ms(&this.config);
                this.enter_draining(items, delay);
                return match this.poll_drain(cx) {
                    Poll::Ready(Err(err)) => Poll::Ready(Err(err)),
                    Poll::Ready(Ok(())) | Poll::Pending => Poll::Ready(Ok(buf.len())),
                };
            } else {
                this.state = PipelineState::Passthrough;
                return Pin::new(&mut this.inner).poll_write(cx, buf);
            }
        }

        let mut consumed = 0usize;
        let transition: Option<(Vec<DrainItem>, u64)> = match &mut this.state {
            PipelineState::Detecting {
                mode: DetectMode::Tls,
                in_buf,
            } => {
                let mut result = None;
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

                    if !TlsRecordSplitStream::<()>::prefix_is_valid_client_hello_so_far(in_buf) {
                        let raw = std::mem::take(in_buf);
                        let items = plan_other_tcp(&raw, &this.config);
                        result = Some((items, Self::tcp_split_delay_ms(&this.config)));
                        break;
                    }
                    if in_buf.len() >= 6 {
                        let rec_len = u16::from_be_bytes([in_buf[3], in_buf[4]]) as usize;
                        if in_buf.len() == 5 + rec_len {
                            let raw = std::mem::take(in_buf);
                            let items = plan_tls_client_hello(&raw, &this.config);
                            result = Some((items, Self::tls_delay_ms(&this.config)));
                            break;
                        }
                    }
                }
                result
            }
            PipelineState::Detecting {
                mode: DetectMode::Http,
                in_buf,
            } => {
                let mut result = None;
                // First finish verifying the HTTP method prefix (at most 8 bytes).
                while consumed < buf.len() && !has_http_method_prefix(in_buf) {
                    in_buf.push(buf[consumed]);
                    consumed += 1;
                    if !is_http_request_prefix(in_buf) {
                        let raw = std::mem::take(in_buf);
                        let items = plan_other_tcp(&raw, &this.config);
                        result = Some((items, Self::tcp_split_delay_ms(&this.config)));
                        break;
                    }
                }
                if result.is_none() && consumed < buf.len() && has_http_method_prefix(in_buf) {
                    let prev_len = in_buf.len();
                    let remaining_cap = MAX_HTTP_HEADER_LEN.saturating_sub(prev_len);
                    let avail = &buf[consumed..];
                    let max_take = avail.len().min(remaining_cap);
                    in_buf.extend_from_slice(&avail[..max_take]);

                    let search_start = prev_len.saturating_sub(3);
                    if let Some(rel) = find_crlf_crlf(&in_buf[search_start..]) {
                        let header_end = search_start + rel + 4;
                        let actually_taken = header_end - prev_len;
                        in_buf.truncate(header_end);
                        consumed += actually_taken;
                        let raw = std::mem::take(in_buf);
                        let items = plan_http_request(&raw, &this.config);
                        result = Some((items, Self::tcp_split_delay_ms(&this.config)));
                    } else {
                        consumed += max_take;
                        let bad_request_line = find_crlf(in_buf).is_some_and(|line_end| {
                            !is_valid_http1x_request_line(&in_buf[..line_end])
                        });
                        if bad_request_line || in_buf.len() >= MAX_HTTP_HEADER_LEN {
                            let raw = std::mem::take(in_buf);
                            let items = plan_other_tcp(&raw, &this.config);
                            result = Some((items, Self::tcp_split_delay_ms(&this.config)));
                        }
                    }
                }
                result
            }
            _ => unreachable!(),
        };

        let Some((items, delay)) = transition else {
            return Poll::Ready(Ok(consumed));
        };

        this.enter_draining(items, delay);
        match this.poll_drain(cx) {
            Poll::Ready(Err(err)) => Poll::Ready(Err(err)),
            Poll::Ready(Ok(())) | Poll::Pending => Poll::Ready(Ok(consumed)),
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if matches!(self.state, PipelineState::Draining { .. }) {
            ready!(self.poll_drain(cx))?;
        }
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if let PipelineState::Detecting { in_buf, .. } = &mut self.state {
            if !in_buf.is_empty() {
                let raw = std::mem::take(in_buf);
                self.enter_draining(vec![DrainItem::Data(raw)], 0);
            } else {
                self.state = PipelineState::Passthrough;
            }
        }
        if matches!(self.state, PipelineState::Draining { .. }) {
            ready!(self.poll_drain(cx))?;
        }
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}
