//! Clean-room RFC 9114 (HTTP/3) and RFC 9204 (QPACK stateless `MAX_TABLE_CAPACITY = 0`)
//! wire framing over `quinn` bidirectional and unidirectional streams.
//!
//! Specifically designed for NaiveProxy over QUIC (`naive+quic://` / `quic: true`):
//! - Classic `CONNECT` omits `:scheme` and `:path` per RFC 9114 §4.4 (fixing strict interop
//!   with Chromium Cronet `naiveproxy`, `sing-box`, and `caddy-forwardproxy`).
//! - Sensitive headers (`padding`, `proxy-authorization`) are encoded with QPACK Never-Indexed
//!   and Non-Huffman literals (`N = 1, H = 0`), preserving exact random length on the wire.
//! - Incoming headers support the complete 99-entry RFC 9204 Appendix A static table and the
//!   complete 256-symbol + EOS RFC 7541 Appendix B canonical Huffman code.

use std::io;
use std::pin::Pin;
use std::sync::OnceLock;
use std::task::{Context, Poll, ready};

use anyhow::{Context as _, Result, bail, ensure};
use bytes::{Buf, Bytes, BytesMut};
use http::{HeaderMap, HeaderName, HeaderValue, Method, StatusCode, Uri};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

pub const H3_STREAM_CONTROL: u64 = 0x00;
pub const H3_STREAM_QPACK_ENCODER: u64 = 0x02;
pub const H3_STREAM_QPACK_DECODER: u64 = 0x03;

pub const H3_FRAME_DATA: u64 = 0x00;
pub const H3_FRAME_HEADERS: u64 = 0x01;
pub const H3_FRAME_SETTINGS: u64 = 0x04;
pub const H3_FRAME_GOAWAY: u64 = 0x07;

pub const SETTING_QPACK_MAX_TABLE_CAPACITY: u64 = 0x01;
pub const SETTING_MAX_FIELD_SECTION_SIZE: u64 = 0x06;
pub const SETTING_QPACK_BLOCKED_STREAMS: u64 = 0x07;

pub const MAX_HEADER_BLOCK_LEN: usize = 64 * 1024;
pub const MAX_HEADER_FIELDS: usize = 128;
pub const MAX_SKIPPED_FRAME_LEN: u64 = 64 * 1024;
const DATA_WRITE_CHUNK: usize = 32 * 1024;

// ============================================================================
// QUIC Variable-Length Integer Codec (RFC 9000 §16)
// ============================================================================

pub fn put_varint(dst: &mut BytesMut, val: u64) {
    if val < 0x40 {
        dst.extend_from_slice(&[val as u8]);
    } else if val < 0x4000 {
        dst.extend_from_slice(&((val as u16) | 0x4000).to_be_bytes());
    } else if val < 0x4000_0000 {
        dst.extend_from_slice(&((val as u32) | 0x8000_0000).to_be_bytes());
    } else {
        debug_assert!(val < (1u64 << 62));
        dst.extend_from_slice(&(val | 0xc000_0000_0000_0000).to_be_bytes());
    }
}

pub fn decode_varint(buf: &[u8]) -> Option<(u64, usize)> {
    let first = *buf.first()?;
    let len = 1usize << (first >> 6);
    if buf.len() < len {
        return None;
    }
    let mut v = u64::from(first & 0x3f);
    for &b in &buf[1..len] {
        v = (v << 8) | u64::from(b);
    }
    Some((v, len))
}

pub async fn read_varint_stream(recv: &mut quinn::RecvStream) -> Result<Option<u64>> {
    let mut first = [0u8; 1];
    match recv.read(&mut first).await? {
        None | Some(0) => return Ok(None),
        Some(_) => {}
    }
    let len = 1usize << (first[0] >> 6);
    let mut v = u64::from(first[0] & 0x3f);
    if len > 1 {
        let mut tail = [0u8; 7];
        recv.read_exact(&mut tail[..len - 1])
            .await
            .context("truncated QUIC varint on HTTP/3 stream")?;
        for &b in &tail[..len - 1] {
            v = (v << 8) | u64::from(b);
        }
    }
    Ok(Some(v))
}

/// Opens the local HTTP/3 unidirectional Control Stream (`0x00`) and sends `SETTINGS`,
/// while spawning a background task that drains incoming peer unidirectional streams.
pub async fn init_h3_connection(conn: &quinn::Connection) -> Result<()> {
    let mut ctrl = conn
        .open_uni()
        .await
        .context("open HTTP/3 control stream")?;
    let mut payload = BytesMut::with_capacity(32);
    put_varint(&mut payload, SETTING_QPACK_MAX_TABLE_CAPACITY);
    put_varint(&mut payload, 0);
    put_varint(&mut payload, SETTING_MAX_FIELD_SECTION_SIZE);
    put_varint(&mut payload, MAX_HEADER_BLOCK_LEN as u64);
    put_varint(&mut payload, SETTING_QPACK_BLOCKED_STREAMS);
    put_varint(&mut payload, 0);

    let mut wire = BytesMut::with_capacity(8 + payload.len());
    put_varint(&mut wire, H3_STREAM_CONTROL);
    put_varint(&mut wire, H3_FRAME_SETTINGS);
    put_varint(&mut wire, payload.len() as u64);
    wire.extend_from_slice(&payload);
    ctrl.write_all(&wire)
        .await
        .context("write HTTP/3 control SETTINGS")?;
    // Note: RFC 9114 §6.2.1 forbids closing the control stream while the connection is active.
    let conn_bg = conn.clone();
    tokio::spawn(async move {
        let _keep_ctrl_open = ctrl;
        while let Ok(mut uni) = conn_bg.accept_uni().await {
            tokio::spawn(async move {
                let mut sink = [0u8; 1024];
                while let Ok(Some(n)) = uni.read(&mut sink).await {
                    if n == 0 {
                        break;
                    }
                }
            });
        }
    });
    Ok(())
}

// ============================================================================
// QPACK Prefix Integers & Strings (RFC 9204 §4.1 / RFC 7541 §5)
// ============================================================================

fn put_prefix_int(dst: &mut BytesMut, prefix_bits: u8, high_mask: u8, mut value: usize) {
    let max_first = (1usize << prefix_bits) - 1;
    if value < max_first {
        dst.extend_from_slice(&[high_mask | (value as u8)]);
        return;
    }
    dst.extend_from_slice(&[high_mask | (max_first as u8)]);
    value -= max_first;
    while value >= 128 {
        dst.extend_from_slice(&[0x80 | ((value & 0x7f) as u8)]);
        value >>= 7;
    }
    dst.extend_from_slice(&[value as u8]);
}

fn read_prefix_int(buf: &[u8], pos: &mut usize, prefix_bits: u8) -> Result<(u8, usize)> {
    let first = *buf.get(*pos).context("unexpected end of QPACK integer")?;
    *pos += 1;
    let mask = ((1u16 << prefix_bits) - 1) as u8;
    let flags = first & !mask;
    let mut val = usize::from(first & mask);
    if val < usize::from(mask) {
        return Ok((flags, val));
    }
    let mut shift = 0u32;
    loop {
        let b = *buf
            .get(*pos)
            .context("truncated QPACK continuation integer")?;
        *pos += 1;
        ensure!(shift <= 28, "QPACK integer overflow");
        val = val
            .checked_add(usize::from(b & 0x7f) << shift)
            .context("QPACK integer overflow")?;
        if (b & 0x80) == 0 {
            return Ok((flags, val));
        }
        shift += 7;
    }
}

/// Encodes a raw Non-Huffman (`H = 0`) string literal with `len_prefix_bits` (3 or 7).
fn put_raw_string(dst: &mut BytesMut, len_prefix_bits: u8, high_flags: u8, raw: &[u8]) {
    put_prefix_int(dst, len_prefix_bits, high_flags, raw.len());
    dst.extend_from_slice(raw);
}

fn read_qpack_string(buf: &[u8], pos: &mut usize, len_prefix_bits: u8) -> Result<(u8, Vec<u8>)> {
    let huff_bit = 1u8 << len_prefix_bits;
    let (flags, byte_len) = read_prefix_int(buf, pos, len_prefix_bits)?;
    ensure!(
        byte_len <= MAX_HEADER_BLOCK_LEN && *pos + byte_len <= buf.len(),
        "QPACK string literal exceeds header block"
    );
    let raw = &buf[*pos..*pos + byte_len];
    *pos += byte_len;
    let is_huffman = (flags & huff_bit) != 0;
    let clean_flags = flags & !huff_bit;
    if is_huffman {
        Ok((clean_flags, decode_huffman(raw)?))
    } else {
        Ok((clean_flags, raw.to_vec()))
    }
}

// ============================================================================
// QPACK Header Section Encoder & Decoder (Stateless, Required Insert Count = 0)
// ============================================================================

/// Encodes an RFC 9114 §4.4 HTTP/3 `CONNECT` request `HEADERS` frame (`0x01`).
///
/// Crucially omits `:scheme` and `:path`, and encodes sensitive headers (`padding`,
/// `proxy-authorization`) as Never-Indexed, Non-Huffman literals (`N = 1, H = 0`).
pub fn encode_h3_connect_request(authority: &str, headers: &HeaderMap) -> Bytes {
    let mut qpack = BytesMut::with_capacity(256);
    // QPACK Field Section Prefix: Required Insert Count = 0, Delta Base = 0.
    qpack.extend_from_slice(&[0x00, 0x00]);
    // `:method = CONNECT` -> Static Table Index 15 (`11_001111` = `0xcf`).
    qpack.extend_from_slice(&[0xc0 | 15]);
    // `:authority = <authority>` -> Literal with Static Name Ref Index 0 (`01_0_1_0000` = `0x50`), H = 0.
    qpack.extend_from_slice(&[0x50]);
    put_raw_string(&mut qpack, 7, 0x00, authority.as_bytes());

    for (name, val) in headers {
        encode_field_line(
            &mut qpack,
            name.as_str().as_bytes(),
            val.as_bytes(),
            val.is_sensitive(),
        );
    }
    wrap_h3_frame(H3_FRAME_HEADERS, &qpack)
}

/// Encodes an HTTP/3 response `HEADERS` frame (`0x01`) for `:status` + `headers`.
pub fn encode_h3_response_headers(status: StatusCode, headers: &HeaderMap) -> Bytes {
    let mut qpack = BytesMut::with_capacity(256);
    qpack.extend_from_slice(&[0x00, 0x00]);
    match status.as_u16() {
        200 => qpack.extend_from_slice(&[0xc0 | 25]),
        404 => qpack.extend_from_slice(&[0xc0 | 27]),
        400 => put_prefix_int(&mut qpack, 6, 0xc0, 67),
        403 => put_prefix_int(&mut qpack, 6, 0xc0, 68),
        500 => put_prefix_int(&mut qpack, 6, 0xc0, 71),
        503 => qpack.extend_from_slice(&[0xc0 | 28]),
        _ => {
            // Literal with Static Name Ref `:status` (index 24), N = 0, T = 1.
            put_prefix_int(&mut qpack, 4, 0x50, 24);
            put_raw_string(&mut qpack, 7, 0x00, status.as_str().as_bytes());
        }
    }
    for (name, val) in headers {
        encode_field_line(
            &mut qpack,
            name.as_str().as_bytes(),
            val.as_bytes(),
            val.is_sensitive(),
        );
    }
    wrap_h3_frame(H3_FRAME_HEADERS, &qpack)
}

fn encode_field_line(dst: &mut BytesMut, name: &[u8], value: &[u8], sensitive: bool) {
    // Literal Field Line With Literal Name (`001_N_H_xxx`):
    // N = 1 (`0x10`) when sensitive (Never-Indexed), H = 0 (`0x00`) raw non-Huffman name & value.
    let top = if sensitive { 0x30 } else { 0x20 };
    put_raw_string(dst, 3, top, name);
    put_raw_string(dst, 7, 0x00, value);
}

pub fn wrap_h3_frame(frame_type: u64, payload: &[u8]) -> Bytes {
    let mut out = BytesMut::with_capacity(16 + payload.len());
    put_varint(&mut out, frame_type);
    put_varint(&mut out, payload.len() as u64);
    out.extend_from_slice(payload);
    out.freeze()
}

/// Decoded HTTP/3 request header block.
#[derive(Debug)]
pub struct DecodedH3Request {
    pub method: Method,
    pub scheme: Option<String>,
    pub authority: Option<String>,
    pub path: Option<String>,
    pub protocol: Option<String>,
    pub headers: HeaderMap,
}

impl DecodedH3Request {
    pub fn to_uri(&self) -> Result<Uri> {
        if self.method == Method::CONNECT && self.protocol.is_none() {
            let auth = self
                .authority
                .as_deref()
                .context("HTTP/3 CONNECT missing :authority")?;
            return auth
                .parse::<Uri>()
                .context("invalid HTTP/3 CONNECT :authority");
        }
        let scheme = self.scheme.as_deref().unwrap_or("https");
        let auth = self
            .authority
            .as_deref()
            .or_else(|| {
                self.headers
                    .get(http::header::HOST)
                    .and_then(|v| v.to_str().ok())
            })
            .unwrap_or("localhost");
        let path = self.path.as_deref().unwrap_or("/");
        Uri::builder()
            .scheme(scheme)
            .authority(auth)
            .path_and_query(path)
            .build()
            .context("invalid HTTP/3 request URI")
    }
}

/// Decodes a QPACK field section (with `Required Insert Count == 0`) into raw `(name, value)` pairs.
pub fn decode_qpack_block(block: &[u8]) -> Result<Vec<(Vec<u8>, Vec<u8>)>> {
    ensure!(
        block.len() >= 2 && block.len() <= MAX_HEADER_BLOCK_LEN,
        "invalid QPACK header block size"
    );
    let mut pos = 0usize;
    let (_, req_insert_count) = read_prefix_int(block, &mut pos, 8)?;
    ensure!(
        req_insert_count == 0,
        "dynamic QPACK table references disallowed when MAX_TABLE_CAPACITY = 0"
    );
    let (_, _delta_base) = read_prefix_int(block, &mut pos, 7)?;

    let mut fields = Vec::new();
    while pos < block.len() {
        ensure!(
            fields.len() < MAX_HEADER_FIELDS,
            "too many HTTP/3 header fields"
        );
        let b = block[pos];
        if (b & 0x80) != 0 {
            // Indexed Field Line: `1_T_xxxxxx`
            let (flags, idx) = read_prefix_int(block, &mut pos, 6)?;
            ensure!((flags & 0x40) != 0, "dynamic QPACK index rejected");
            let &(name, val) = QPACK_STATIC_TABLE
                .get(idx)
                .context("QPACK static table index out of range")?;
            fields.push((name.to_vec(), val.to_vec()));
        } else if (b & 0x40) != 0 {
            // Literal Field Line With Name Reference: `01_N_T_xxxx`
            let (flags, idx) = read_prefix_int(block, &mut pos, 4)?;
            ensure!((flags & 0x10) != 0, "dynamic QPACK name reference rejected");
            let &(name, _) = QPACK_STATIC_TABLE
                .get(idx)
                .context("QPACK static table name index out of range")?;
            let (_, val) = read_qpack_string(block, &mut pos, 7)?;
            fields.push((name.to_vec(), val));
        } else if (b & 0x20) != 0 {
            // Literal Field Line With Literal Name: `001_N_H_xxx`
            let (_, name) = read_qpack_string(block, &mut pos, 3)?;
            let (_, val) = read_qpack_string(block, &mut pos, 7)?;
            fields.push((name, val));
        } else {
            bail!("unsupported QPACK post-base dynamic field representation 0x{b:02x}");
        }
    }
    Ok(fields)
}

pub fn parse_h3_request_headers(block: &[u8]) -> Result<DecodedH3Request> {
    let raw_fields = decode_qpack_block(block)?;
    let mut method: Option<Method> = None;
    let mut scheme: Option<String> = None;
    let mut authority: Option<String> = None;
    let mut path: Option<String> = None;
    let mut protocol: Option<String> = None;
    let mut headers = HeaderMap::with_capacity(raw_fields.len());
    let mut saw_regular = false;

    for (name, value) in raw_fields {
        ensure!(!name.is_empty(), "empty HTTP/3 header name");
        if name[0] == b':' {
            ensure!(!saw_regular, "pseudo-header after regular HTTP/3 header");
            let val_str = std::str::from_utf8(&value).context("non-UTF8 pseudo-header")?;
            match name.as_slice() {
                b":method" => {
                    ensure!(method.is_none(), "duplicate :method");
                    method = Some(Method::from_bytes(&value).context("invalid :method")?);
                }
                b":scheme" => {
                    ensure!(scheme.is_none() && !val_str.is_empty(), "invalid :scheme");
                    scheme = Some(val_str.to_owned());
                }
                b":authority" => {
                    ensure!(authority.is_none(), "duplicate :authority");
                    authority = Some(val_str.to_owned());
                }
                b":path" => {
                    ensure!(path.is_none() && !val_str.is_empty(), "invalid :path");
                    path = Some(val_str.to_owned());
                }
                b":protocol" => {
                    ensure!(protocol.is_none(), "duplicate :protocol");
                    protocol = Some(val_str.to_owned());
                }
                _ => bail!("unknown HTTP/3 request pseudo-header"),
            }
        } else {
            saw_regular = true;
            ensure!(
                !name.iter().any(u8::is_ascii_uppercase),
                "uppercase character in HTTP/3 header name"
            );
            let hname = HeaderName::from_bytes(&name).context("invalid HTTP/3 header name")?;
            let hval = HeaderValue::from_bytes(&value).context("invalid HTTP/3 header value")?;
            headers.append(hname, hval);
        }
    }

    let method = method.context("HTTP/3 request missing :method")?;
    if method == Method::CONNECT && protocol.is_none() {
        ensure!(
            scheme.is_none() && path.is_none() && authority.is_some(),
            "RFC 9114 §4.4 CONNECT requires :authority and forbids :scheme/:path"
        );
    }
    Ok(DecodedH3Request {
        method,
        scheme,
        authority,
        path,
        protocol,
        headers,
    })
}

pub fn parse_h3_response_headers(block: &[u8]) -> Result<(StatusCode, HeaderMap)> {
    let raw_fields = decode_qpack_block(block)?;
    let mut status: Option<StatusCode> = None;
    let mut headers = HeaderMap::with_capacity(raw_fields.len());
    let mut saw_regular = false;

    for (name, value) in raw_fields {
        ensure!(!name.is_empty(), "empty HTTP/3 response header name");
        if name[0] == b':' {
            ensure!(!saw_regular, "pseudo-header after regular response header");
            ensure!(
                name == b":status" && status.is_none(),
                "invalid response pseudo-header"
            );
            status = Some(StatusCode::from_bytes(&value).context("invalid :status")?);
        } else {
            saw_regular = true;
            ensure!(
                !name.iter().any(u8::is_ascii_uppercase),
                "uppercase character in HTTP/3 response header name"
            );
            let hname = HeaderName::from_bytes(&name).context("invalid HTTP/3 header name")?;
            let hval = HeaderValue::from_bytes(&value).context("invalid HTTP/3 header value")?;
            headers.append(hname, hval);
        }
    }

    Ok((status.context("HTTP/3 response missing :status")?, headers))
}

/// Reads the initial `HEADERS` frame (`0x01`) from an HTTP/3 bidirectional stream, skipping
/// any leading reserved/GREASE frames per RFC 9114 §7.2.8.
pub async fn read_initial_headers_frame(recv: &mut quinn::RecvStream) -> Result<Vec<u8>> {
    for _ in 0..16 {
        let Some(frame_type) = read_varint_stream(recv).await? else {
            bail!("HTTP/3 stream closed before HEADERS frame");
        };
        let Some(frame_len) = read_varint_stream(recv).await? else {
            bail!("HTTP/3 stream truncated in frame length");
        };
        if frame_type == H3_FRAME_HEADERS {
            ensure!(
                frame_len <= MAX_HEADER_BLOCK_LEN as u64,
                "HTTP/3 HEADERS frame exceeds maximum field section size"
            );
            let mut buf = vec![0u8; frame_len as usize];
            recv.read_exact(&mut buf)
                .await
                .context("truncated HTTP/3 HEADERS payload")?;
            return Ok(buf);
        }
        ensure!(
            frame_type != H3_FRAME_DATA,
            "HTTP/3 DATA frame received before initial HEADERS"
        );
        ensure!(
            frame_len <= MAX_SKIPPED_FRAME_LEN,
            "oversized unknown HTTP/3 frame before HEADERS"
        );
        let mut discard = vec![0u8; frame_len as usize];
        recv.read_exact(&mut discard).await?;
    }
    bail!("too many non-HEADERS frames at start of HTTP/3 stream")
}

// ============================================================================
// HTTP/3 `DATA` Frame Bidirectional Stream (`AsyncRead + AsyncWrite`)
// ============================================================================

#[derive(Clone, Copy, Debug)]
enum H3ReadPhase {
    FrameHead,
    DataPayload(u64),
    SkipPayload(u64),
    Eof,
}

/// Streams raw tunnel bytes inside HTTP/3 `DATA` (`0x00`) frames over a QUIC bidi stream.
pub struct H3BidiStream {
    send: quinn::SendStream,
    recv: quinn::RecvStream,
    read_phase: H3ReadPhase,
    read_buf: BytesMut,
    write_buf: BytesMut,
    finished: bool,
}

impl H3BidiStream {
    pub fn new(send: quinn::SendStream, recv: quinn::RecvStream) -> Self {
        Self {
            send,
            recv,
            read_phase: H3ReadPhase::FrameHead,
            read_buf: BytesMut::with_capacity(16 * 1024),
            write_buf: BytesMut::new(),
            finished: false,
        }
    }

    pub(crate) fn into_send_stream(self) -> quinn::SendStream {
        self.send
    }

    fn poll_drain_write(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while !self.write_buf.is_empty() {
            let n = ready!(Pin::new(&mut self.send).poll_write(cx, &self.write_buf))
                .map_err(io::Error::other)?;
            if n == 0 {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::WriteZero,
                    "HTTP/3 QUIC stream wrote 0 bytes",
                )));
            }
            self.write_buf.advance(n);
        }
        Poll::Ready(Ok(()))
    }
}

fn poll_pull_quic(
    recv: &mut quinn::RecvStream,
    cx: &mut Context<'_>,
    dst: &mut BytesMut,
) -> Poll<io::Result<usize>> {
    dst.reserve(8192);
    let mut tmp = [0u8; 8192];
    let mut rb = ReadBuf::new(&mut tmp);
    ready!(Pin::new(recv).poll_read(cx, &mut rb))?;
    let filled = rb.filled();
    dst.extend_from_slice(filled);
    Poll::Ready(Ok(filled.len()))
}

impl AsyncRead for H3BidiStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        out: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if out.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }

        let this = &mut *self;
        loop {
            match this.read_phase {
                H3ReadPhase::Eof => return Poll::Ready(Ok(())),
                H3ReadPhase::FrameHead => {
                    if let Some((ftype, tlen)) = decode_varint(&this.read_buf)
                        && let Some((flen, llen)) = decode_varint(&this.read_buf[tlen..])
                    {
                        this.read_buf.advance(tlen + llen);
                        if ftype == H3_FRAME_DATA {
                            if flen > 0 {
                                this.read_phase = H3ReadPhase::DataPayload(flen);
                            }
                            continue;
                        } else {
                            if flen > MAX_SKIPPED_FRAME_LEN {
                                return Poll::Ready(Err(io::Error::new(
                                    io::ErrorKind::InvalidData,
                                    "oversized non-DATA HTTP/3 frame on tunnel stream",
                                )));
                            }
                            if flen > 0 {
                                this.read_phase = H3ReadPhase::SkipPayload(flen);
                            }
                            continue;
                        }
                    }
                    let got = ready!(poll_pull_quic(&mut this.recv, cx, &mut this.read_buf))?;
                    if got == 0 {
                        if this.read_buf.is_empty() {
                            this.read_phase = H3ReadPhase::Eof;
                            return Poll::Ready(Ok(()));
                        }
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::UnexpectedEof,
                            "truncated HTTP/3 frame header on QUIC stream",
                        )));
                    }
                }
                H3ReadPhase::DataPayload(mut rem) => {
                    if this.read_buf.is_empty() {
                        let got = ready!(poll_pull_quic(&mut this.recv, cx, &mut this.read_buf))?;
                        if got == 0 {
                            return Poll::Ready(Err(io::Error::new(
                                io::ErrorKind::UnexpectedEof,
                                "unexpected EOF inside HTTP/3 DATA frame",
                            )));
                        }
                    }
                    let max_take = (rem.min(usize::MAX as u64) as usize)
                        .min(this.read_buf.len())
                        .min(out.remaining());
                    out.put_slice(&this.read_buf[..max_take]);
                    this.read_buf.advance(max_take);
                    rem -= max_take as u64;
                    this.read_phase = if rem == 0 {
                        H3ReadPhase::FrameHead
                    } else {
                        H3ReadPhase::DataPayload(rem)
                    };
                    return Poll::Ready(Ok(()));
                }
                H3ReadPhase::SkipPayload(mut rem) => {
                    while rem > 0 {
                        if this.read_buf.is_empty() {
                            this.read_phase = H3ReadPhase::SkipPayload(rem);
                            let got =
                                ready!(poll_pull_quic(&mut this.recv, cx, &mut this.read_buf))?;
                            if got == 0 {
                                return Poll::Ready(Err(io::Error::new(
                                    io::ErrorKind::UnexpectedEof,
                                    "unexpected EOF skipping HTTP/3 frame",
                                )));
                            }
                        }
                        let skip = (rem.min(usize::MAX as u64) as usize).min(this.read_buf.len());
                        this.read_buf.advance(skip);
                        rem -= skip as u64;
                    }
                    this.read_phase = H3ReadPhase::FrameHead;
                }
            }
        }
    }
}

impl AsyncWrite for H3BidiStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if self.finished {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "HTTP/3 stream write half already finished",
            )));
        }
        ready!(self.poll_drain_write(cx))?;
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }

        let take = buf.len().min(DATA_WRITE_CHUNK);
        self.write_buf.reserve(8 + take);
        put_varint(&mut self.write_buf, H3_FRAME_DATA);
        put_varint(&mut self.write_buf, take as u64);
        self.write_buf.extend_from_slice(&buf[..take]);

        let _ = self.poll_drain_write(cx)?;
        Poll::Ready(Ok(take))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        ready!(self.poll_drain_write(cx))?;
        Pin::new(&mut self.send).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        ready!(self.poll_drain_write(cx))?;
        if !self.finished {
            let _ = self.send.finish();
            self.finished = true;
        }
        Poll::Ready(Ok(()))
    }
}

// ============================================================================
// RFC 9204 Appendix A QPACK Static Table (99 Entries, Indices 0..=98)
// ============================================================================

pub static QPACK_STATIC_TABLE: [(&[u8], &[u8]); 99] = [
    (b":authority", b""),
    (b":path", b"/"),
    (b"age", b"0"),
    (b"content-disposition", b""),
    (b"content-length", b"0"),
    (b"cookie", b""),
    (b"date", b""),
    (b"etag", b""),
    (b"if-modified-since", b""),
    (b"if-none-match", b""),
    (b"last-modified", b""),
    (b"link", b""),
    (b"location", b""),
    (b"referer", b""),
    (b"set-cookie", b""),
    (b":method", b"CONNECT"),
    (b":method", b"DELETE"),
    (b":method", b"GET"),
    (b":method", b"HEAD"),
    (b":method", b"OPTIONS"),
    (b":method", b"POST"),
    (b":method", b"PUT"),
    (b":scheme", b"http"),
    (b":scheme", b"https"),
    (b":status", b"103"),
    (b":status", b"200"),
    (b":status", b"304"),
    (b":status", b"404"),
    (b":status", b"503"),
    (b"accept", b"*/*"),
    (b"accept", b"application/dns-message"),
    (b"accept-encoding", b"gzip, deflate, br"),
    (b"accept-ranges", b"bytes"),
    (b"access-control-allow-headers", b"cache-control"),
    (b"access-control-allow-headers", b"content-type"),
    (b"access-control-allow-origin", b"*"),
    (b"cache-control", b"max-age=0"),
    (b"cache-control", b"max-age=2592000"),
    (b"cache-control", b"max-age=604800"),
    (b"cache-control", b"no-cache"),
    (b"cache-control", b"no-store"),
    (b"cache-control", b"public, max-age=31536000"),
    (b"content-encoding", b"br"),
    (b"content-encoding", b"gzip"),
    (b"content-type", b"application/dns-message"),
    (b"content-type", b"application/javascript"),
    (b"content-type", b"application/json"),
    (b"content-type", b"application/x-www-form-urlencoded"),
    (b"content-type", b"image/gif"),
    (b"content-type", b"image/jpeg"),
    (b"content-type", b"image/png"),
    (b"content-type", b"text/css"),
    (b"content-type", b"text/html; charset=utf-8"),
    (b"content-type", b"text/plain"),
    (b"content-type", b"text/plain;charset=utf-8"),
    (b"range", b"bytes=0-"),
    (b"strict-transport-security", b"max-age=31536000"),
    (
        b"strict-transport-security",
        b"max-age=31536000; includesubdomains",
    ),
    (
        b"strict-transport-security",
        b"max-age=31536000; includesubdomains; preload",
    ),
    (b"vary", b"accept-encoding"),
    (b"vary", b"origin"),
    (b"x-content-type-options", b"nosniff"),
    (b"x-xss-protection", b"1; mode=block"),
    (b":status", b"100"),
    (b":status", b"204"),
    (b":status", b"206"),
    (b":status", b"302"),
    (b":status", b"400"),
    (b":status", b"403"),
    (b":status", b"421"),
    (b":status", b"425"),
    (b":status", b"500"),
    (b"accept-language", b""),
    (b"access-control-allow-credentials", b"FALSE"),
    (b"access-control-allow-credentials", b"TRUE"),
    (b"access-control-allow-headers", b"*"),
    (b"access-control-allow-methods", b"get"),
    (b"access-control-allow-methods", b"get, post, options"),
    (b"access-control-allow-methods", b"options"),
    (b"access-control-expose-headers", b"content-length"),
    (b"access-control-request-headers", b"content-type"),
    (b"access-control-request-method", b"get"),
    (b"access-control-request-method", b"post"),
    (b"alt-svc", b"clear"),
    (b"authorization", b""),
    (
        b"content-security-policy",
        b"script-src 'none'; object-src 'none'; base-uri 'none'",
    ),
    (b"early-data", b"1"),
    (b"expect-ct", b""),
    (b"forwarded", b""),
    (b"if-range", b""),
    (b"origin", b""),
    (b"purpose", b"prefetch"),
    (b"server", b""),
    (b"timing-allow-origin", b"*"),
    (b"upgrade-insecure-requests", b"1"),
    (b"user-agent", b""),
    (b"x-forwarded-for", b""),
    (b"x-frame-options", b"deny"),
    (b"x-frame-options", b"sameorigin"),
];

// ============================================================================
// RFC 7541 Appendix B Canonical Huffman Table & Prefix-Tree Decoder
// ============================================================================

pub const HUFFMAN_EOS: (u32, u8) = (0x3fff_ffff, 30);

/// `(msb_aligned_right_justified_code, bit_len)` for symbols `0..=255` per RFC 7541 Appendix B.
pub static HUFFMAN_CODES: [(u32, u8); 256] = [
    (0x1ff8, 13),
    (0x7fffd8, 23),
    (0xfffffe2, 28),
    (0xfffffe3, 28),
    (0xfffffe4, 28),
    (0xfffffe5, 28),
    (0xfffffe6, 28),
    (0xfffffe7, 28),
    (0xfffffe8, 28),
    (0xffffea, 24),
    (0x3ffffffc, 30),
    (0xfffffe9, 28),
    (0xfffffea, 28),
    (0x3ffffffd, 30),
    (0xfffffeb, 28),
    (0xfffffec, 28),
    (0xfffffed, 28),
    (0xfffffee, 28),
    (0xfffffef, 28),
    (0xffffff0, 28),
    (0xffffff1, 28),
    (0xffffff2, 28),
    (0x3ffffffe, 30),
    (0xffffff3, 28),
    (0xffffff4, 28),
    (0xffffff5, 28),
    (0xffffff6, 28),
    (0xffffff7, 28),
    (0xffffff8, 28),
    (0xffffff9, 28),
    (0xffffffa, 28),
    (0xffffffb, 28),
    (0x14, 6),
    (0x3f8, 10),
    (0x3f9, 10),
    (0xffa, 12),
    (0x1ff9, 13),
    (0x15, 6),
    (0xf8, 8),
    (0x7fa, 11),
    (0x3fa, 10),
    (0x3fb, 10),
    (0xf9, 8),
    (0x7fb, 11),
    (0xfa, 8),
    (0x16, 6),
    (0x17, 6),
    (0x18, 6),
    (0x0, 5),
    (0x1, 5),
    (0x2, 5),
    (0x19, 6),
    (0x1a, 6),
    (0x1b, 6),
    (0x1c, 6),
    (0x1d, 6),
    (0x1e, 6),
    (0x1f, 6),
    (0x5c, 7),
    (0xfb, 8),
    (0x7ffc, 15),
    (0x20, 6),
    (0xffb, 12),
    (0x3fc, 10),
    (0x1ffa, 13),
    (0x21, 6),
    (0x5d, 7),
    (0x5e, 7),
    (0x5f, 7),
    (0x60, 7),
    (0x61, 7),
    (0x62, 7),
    (0x63, 7),
    (0x64, 7),
    (0x65, 7),
    (0x66, 7),
    (0x67, 7),
    (0x68, 7),
    (0x69, 7),
    (0x6a, 7),
    (0x6b, 7),
    (0x6c, 7),
    (0x6d, 7),
    (0x6e, 7),
    (0x6f, 7),
    (0x70, 7),
    (0x71, 7),
    (0x72, 7),
    (0xfc, 8),
    (0x73, 7),
    (0xfd, 8),
    (0x1ffb, 13),
    (0x7fff0, 19),
    (0x1ffc, 13),
    (0x3ffc, 14),
    (0x22, 6),
    (0x7ffd, 15),
    (0x3, 5),
    (0x23, 6),
    (0x4, 5),
    (0x24, 6),
    (0x5, 5),
    (0x25, 6),
    (0x26, 6),
    (0x27, 6),
    (0x6, 5),
    (0x74, 7),
    (0x75, 7),
    (0x28, 6),
    (0x29, 6),
    (0x2a, 6),
    (0x7, 5),
    (0x2b, 6),
    (0x76, 7),
    (0x2c, 6),
    (0x8, 5),
    (0x9, 5),
    (0x2d, 6),
    (0x77, 7),
    (0x78, 7),
    (0x79, 7),
    (0x7a, 7),
    (0x7b, 7),
    (0x7ffe, 15),
    (0x7fc, 11),
    (0x3ffd, 14),
    (0x1ffd, 13),
    (0xffffffc, 28),
    (0xfffe6, 20),
    (0x3fffd2, 22),
    (0xfffe7, 20),
    (0xfffe8, 20),
    (0x3fffd3, 22),
    (0x3fffd4, 22),
    (0x3fffd5, 22),
    (0x7fffd9, 23),
    (0x3fffd6, 22),
    (0x7fffda, 23),
    (0x7fffdb, 23),
    (0x7fffdc, 23),
    (0x7fffdd, 23),
    (0x7fffde, 23),
    (0xffffeb, 24),
    (0x7fffdf, 23),
    (0xffffec, 24),
    (0xffffed, 24),
    (0x3fffd7, 22),
    (0x7fffe0, 23),
    (0xffffee, 24),
    (0x7fffe1, 23),
    (0x7fffe2, 23),
    (0x7fffe3, 23),
    (0x7fffe4, 23),
    (0x1fffdc, 21),
    (0x3fffd8, 22),
    (0x7fffe5, 23),
    (0x3fffd9, 22),
    (0x7fffe6, 23),
    (0x7fffe7, 23),
    (0xffffef, 24),
    (0x3fffda, 22),
    (0x1fffdd, 21),
    (0xfffe9, 20),
    (0x3fffdb, 22),
    (0x3fffdc, 22),
    (0x7fffe8, 23),
    (0x7fffe9, 23),
    (0x1fffde, 21),
    (0x7fffea, 23),
    (0x3fffdd, 22),
    (0x3fffde, 22),
    (0xfffff0, 24),
    (0x1fffdf, 21),
    (0x3fffdf, 22),
    (0x7fffeb, 23),
    (0x7fffec, 23),
    (0x1fffe0, 21),
    (0x1fffe1, 21),
    (0x3fffe0, 22),
    (0x1fffe2, 21),
    (0x7fffed, 23),
    (0x3fffe1, 22),
    (0x7fffee, 23),
    (0x7fffef, 23),
    (0xfffea, 20),
    (0x3fffe2, 22),
    (0x3fffe3, 22),
    (0x3fffe4, 22),
    (0x7ffff0, 23),
    (0x3fffe5, 22),
    (0x3fffe6, 22),
    (0x7ffff1, 23),
    (0x3ffffe0, 26),
    (0x3ffffe1, 26),
    (0xfffeb, 20),
    (0x7fff1, 19),
    (0x3fffe7, 22),
    (0x7ffff2, 23),
    (0x3fffe8, 22),
    (0x1ffffec, 25),
    (0x3ffffe2, 26),
    (0x3ffffe3, 26),
    (0x3ffffe4, 26),
    (0x7ffffde, 27),
    (0x7ffffdf, 27),
    (0x3ffffe5, 26),
    (0xfffff1, 24),
    (0x1ffffed, 25),
    (0x7fff2, 19),
    (0x1fffe3, 21),
    (0x3ffffe6, 26),
    (0x7ffffe0, 27),
    (0x7ffffe1, 27),
    (0x3ffffe7, 26),
    (0x7ffffe2, 27),
    (0xfffff2, 24),
    (0x1fffe4, 21),
    (0x1fffe5, 21),
    (0x3ffffe8, 26),
    (0x3ffffe9, 26),
    (0xffffffd, 28),
    (0x7ffffe3, 27),
    (0x7ffffe4, 27),
    (0x7ffffe5, 27),
    (0xfffec, 20),
    (0xfffff3, 24),
    (0xfffed, 20),
    (0x1fffe6, 21),
    (0x3fffe9, 22),
    (0x1fffe7, 21),
    (0x1fffe8, 21),
    (0x7ffff3, 23),
    (0x3fffea, 22),
    (0x3fffeb, 22),
    (0x1ffffee, 25),
    (0x1ffffef, 25),
    (0xfffff4, 24),
    (0xfffff5, 24),
    (0x3ffffea, 26),
    (0x7ffff4, 23),
    (0x3ffffeb, 26),
    (0x7ffffe6, 27),
    (0x3ffffec, 26),
    (0x3ffffed, 26),
    (0x7ffffe7, 27),
    (0x7ffffe8, 27),
    (0x7ffffe9, 27),
    (0x7ffffea, 27),
    (0x7ffffeb, 27),
    (0xffffffe, 28),
    (0x7ffffec, 27),
    (0x7ffffed, 27),
    (0x7ffffee, 27),
    (0x7ffffef, 27),
    (0x7fffff0, 27),
    (0x3ffffee, 26),
];

#[derive(Clone, Copy)]
enum TrieEdge {
    Empty,
    Branch(u16),
    Symbol(u8),
    Eos,
}

struct HuffmanTrie {
    nodes: Vec<[TrieEdge; 2]>,
}

fn huffman_trie() -> &'static HuffmanTrie {
    static TRIE: OnceLock<HuffmanTrie> = OnceLock::new();
    TRIE.get_or_init(|| {
        let mut nodes = vec![[TrieEdge::Empty, TrieEdge::Empty]];
        let mut insert = |code: u32, bits: u8, leaf: TrieEdge| {
            let mut cur = 0usize;
            for step in (0..bits).rev() {
                let bit = ((code >> step) & 1) as usize;
                if step == 0 {
                    debug_assert!(matches!(nodes[cur][bit], TrieEdge::Empty));
                    nodes[cur][bit] = leaf;
                } else {
                    match nodes[cur][bit] {
                        TrieEdge::Empty => {
                            let next = nodes.len();
                            nodes.push([TrieEdge::Empty, TrieEdge::Empty]);
                            nodes[cur][bit] = TrieEdge::Branch(next as u16);
                            cur = next;
                        }
                        TrieEdge::Branch(next) => cur = usize::from(next),
                        TrieEdge::Symbol(_) | TrieEdge::Eos => {
                            panic!("RFC 7541 Huffman prefix collision")
                        }
                    }
                }
            }
        };
        for (sym, &(code, bits)) in HUFFMAN_CODES.iter().enumerate() {
            insert(code, bits, TrieEdge::Symbol(sym as u8));
        }
        insert(HUFFMAN_EOS.0, HUFFMAN_EOS.1, TrieEdge::Eos);
        HuffmanTrie { nodes }
    })
}

/// Decodes an RFC 7541 §5.2 Huffman-encoded byte slice, enforcing <= 7-bit all-ones padding.
pub fn decode_huffman(encoded: &[u8]) -> Result<Vec<u8>> {
    let trie = huffman_trie();
    let mut out = Vec::with_capacity(encoded.len() * 2);
    let mut cur = 0usize;
    let mut pending_bits = 0u8;
    let mut all_ones = true;

    for &byte in encoded {
        for shift in (0..8).rev() {
            let bit = ((byte >> shift) & 1) as usize;
            pending_bits += 1;
            if bit == 0 {
                all_ones = false;
            }
            match trie.nodes[cur][bit] {
                TrieEdge::Branch(next) => cur = usize::from(next),
                TrieEdge::Symbol(sym) => {
                    out.push(sym);
                    cur = 0;
                    pending_bits = 0;
                    all_ones = true;
                }
                TrieEdge::Eos => bail!("EOS symbol decoded inside HPACK/QPACK Huffman string"),
                TrieEdge::Empty => bail!("unassigned HPACK/QPACK Huffman code"),
            }
        }
    }
    ensure!(
        pending_bits <= 7 && all_ones,
        "invalid HPACK/QPACK Huffman trailing padding"
    );
    Ok(out)
}
