//! Clean-room NaiveProxy header negotiation and first-8-frames stream padding codec.
//!
//! Wire format per the NaiveProxy specification (`klzgrad/naiveproxy`, BSD-3-Clause):
//! - `CONNECT` header negotiation uses a non-indexed `padding` header composed of printable
//!   ASCII symbols with >=10-bit static Huffman codewords (`!#$()+<>?@[]^`{}~`) plus
//!   `padding-type-request: 1, 0` / `padding-type-reply: 1`.
//! - When Variant 1 padding is negotiated, the first `FIRST_PADDINGS` (`8`) frames in each
//!   direction carry a 3-byte header `[orig_len_hi, orig_len_lo, pad_len]` followed by
//!   `orig_len` payload bytes and `pad_len` padding bytes, then switch permanently to raw
//!   passthrough bytes.

use std::io;
use std::pin::Pin;
use std::task::{Context, Poll, ready};

use bytes::{Buf, BytesMut};
use http::{HeaderMap, HeaderValue};
use rand::Rng;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

/// Number of initial reads and writes padded in each direction (`kFirstPaddings`).
pub const FIRST_PADDINGS: u8 = 8;

/// 3-byte padded frame header size: `u16` big-endian payload length + `u8` padding length.
pub const FRAME_HEADER_LEN: usize = 3;

/// Maximum payload bytes carried in a single padded frame.
pub const MAX_PADDED_PAYLOAD: usize = u16::MAX as usize;

/// Maximum padding bytes appended to a single padded frame.
pub const MAX_PADDING_LEN: usize = u8::MAX as usize;

pub const HEADER_PADDING: &str = "padding";
pub const HEADER_PADDING_TYPE_REQUEST: &str = "padding-type-request";
pub const HEADER_PADDING_TYPE_REPLY: &str = "padding-type-reply";

/// 16 printable ASCII token symbols whose RFC 7541 Huffman codes are all >= 10 bits,
/// followed by `'~'` (13 bits) as the variable-length tail filler.
const NON_HUFFMAN_ALPHABET: [u8; 16] = *b"!#$()+<>?@[]^`{}";
const TAIL_FILLER: u8 = b'~';
const ZERO_PADDING: [u8; MAX_PADDING_LEN] = [0u8; MAX_PADDING_LEN];

/// Negotiated stream padding variant on a Naive `CONNECT` tunnel.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PaddingMode {
    /// Raw unpadded byte stream (`Variant 0` or legacy plain `CONNECT`).
    None,
    /// First 8 frames in each direction carry `[len_hi, len_lo, pad_len]` + payload + padding.
    Variant1,
}

/// Generates a random non-indexed `padding` header value with length uniformly in `min_len..=max_len`.
pub fn generate_padding_value(min_len: usize, max_len: usize) -> HeaderValue {
    debug_assert!(min_len >= 16 && min_len <= max_len);
    let mut rng = rand::thread_rng();
    let total_len = rng.gen_range(min_len..=max_len);
    let mut raw = vec![TAIL_FILLER; total_len];
    let mut bits: u64 = rng.r#gen();
    for slot in raw.iter_mut().take(16) {
        *slot = NON_HUFFMAN_ALPHABET[(bits & 0x0f) as usize];
        bits >>= 4;
    }
    let mut value =
        HeaderValue::from_bytes(&raw).expect("NON_HUFFMAN_ALPHABET is valid visible ASCII");
    // Mark sensitive so HPACK/QPACK encoders emit Never-Indexed literals (`N = 1`).
    value.set_sensitive(true);
    value
}

/// Client `CONNECT` `padding` header: uniform length in `16..=32` bytes.
pub fn client_padding_header() -> HeaderValue {
    generate_padding_value(16, 32)
}

/// Server `200 OK` `padding` header: uniform length in `30..=62` bytes.
pub fn server_padding_header() -> HeaderValue {
    generate_padding_value(30, 62)
}

/// Determines the padding variant requested by a client's `CONNECT` headers, and whether
/// the server should include `padding-type-reply`.
pub fn negotiate_request_padding(headers: &HeaderMap) -> (PaddingMode, bool) {
    if let Some(req) = headers
        .get(HEADER_PADDING_TYPE_REQUEST)
        .and_then(|v| v.to_str().ok())
    {
        for token in req.split(',') {
            match token.trim() {
                "1" => return (PaddingMode::Variant1, true),
                "0" => return (PaddingMode::None, true),
                _ => {}
            }
        }
    }
    if headers.contains_key(HEADER_PADDING) {
        (PaddingMode::Variant1, false)
    } else {
        (PaddingMode::None, false)
    }
}

/// Determines the negotiated padding mode from a server's `200 OK` response headers.
pub fn parse_response_padding(headers: &HeaderMap) -> io::Result<PaddingMode> {
    if let Some(reply) = headers.get(HEADER_PADDING_TYPE_REPLY) {
        let text = reply.to_str().map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid non-ASCII padding-type-reply header",
            )
        })?;
        return match text.trim() {
            "1" => Ok(PaddingMode::Variant1),
            "0" => Ok(PaddingMode::None),
            other => Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("unsupported naive padding-type-reply '{other}'"),
            )),
        };
    }
    if headers.contains_key(HEADER_PADDING) {
        Ok(PaddingMode::Variant1)
    } else {
        Ok(PaddingMode::None)
    }
}

/// Encodes one padded frame (`3 + payload.len() + pad_len` bytes) into `dst`.
pub fn encode_padded_frame(payload: &[u8], pad_len: u8, dst: &mut BytesMut) {
    debug_assert!(payload.len() <= MAX_PADDED_PAYLOAD);
    let orig_len = payload.len() as u16;
    dst.reserve(FRAME_HEADER_LEN + payload.len() + usize::from(pad_len));
    dst.extend_from_slice(&orig_len.to_be_bytes());
    dst.extend_from_slice(&[pad_len]);
    dst.extend_from_slice(payload);
    if pad_len > 0 {
        dst.extend_from_slice(&ZERO_PADDING[..usize::from(pad_len)]);
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ReadState {
    Header {
        idx: u8,
        hdr: [u8; FRAME_HEADER_LEN],
        filled: usize,
    },
    Payload {
        next_idx: u8,
        remaining: usize,
        pad_after: usize,
    },
    Padding {
        next_idx: u8,
        remaining: usize,
    },
    Passthrough,
}

impl ReadState {
    fn next_after_frame(next_idx: u8) -> Self {
        if next_idx >= FIRST_PADDINGS {
            Self::Passthrough
        } else {
            Self::Header {
                idx: next_idx,
                hdr: [0u8; FRAME_HEADER_LEN],
                filled: 0,
            }
        }
    }
}

/// Bidirectional stream wrapper applying Naive Variant-1 framing to the first 8 reads
/// and first 8 writes, then switching permanently to zero-overhead raw passthrough.
pub struct PaddedStream<S> {
    inner: S,
    read_state: ReadState,
    read_buf: BytesMut,
    write_frames_done: u8,
    write_buf: BytesMut,
}

impl<S> PaddedStream<S> {
    pub fn new(inner: S) -> Self {
        Self {
            inner,
            read_state: ReadState::Header {
                idx: 0,
                hdr: [0u8; FRAME_HEADER_LEN],
                filled: 0,
            },
            read_buf: BytesMut::with_capacity(16 * 1024),
            write_frames_done: 0,
            write_buf: BytesMut::new(),
        }
    }

    pub fn into_inner(self) -> S {
        self.inner
    }
}

impl<S: AsyncWrite + Unpin> PaddedStream<S> {
    fn poll_drain_write_buf(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while !self.write_buf.is_empty() {
            let n = ready!(Pin::new(&mut self.inner).poll_write(cx, &self.write_buf))?;
            if n == 0 {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::WriteZero,
                    "failed to write naive padded frame",
                )));
            }
            self.write_buf.advance(n);
        }
        Poll::Ready(Ok(()))
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for PaddedStream<S> {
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
            match this.read_state {
                ReadState::Passthrough => {
                    if !this.read_buf.is_empty() {
                        let take = this.read_buf.len().min(out.remaining());
                        out.put_slice(&this.read_buf.split_to(take));
                        return Poll::Ready(Ok(()));
                    }
                    return Pin::new(&mut this.inner).poll_read(cx, out);
                }
                ReadState::Header {
                    idx,
                    mut hdr,
                    mut filled,
                } => {
                    while filled < FRAME_HEADER_LEN {
                        if this.read_buf.is_empty() {
                            let got =
                                ready!(poll_fill_buf(&mut this.inner, cx, &mut this.read_buf))?;
                            if got == 0 {
                                if filled == 0 {
                                    // Clean EOF on a frame boundary.
                                    return Poll::Ready(Ok(()));
                                }
                                this.read_state = ReadState::Header { idx, hdr, filled };
                                return Poll::Ready(Err(io::Error::new(
                                    io::ErrorKind::UnexpectedEof,
                                    "unexpected EOF inside naive padded frame header",
                                )));
                            }
                        }
                        let take = (FRAME_HEADER_LEN - filled).min(this.read_buf.len());
                        hdr[filled..filled + take].copy_from_slice(&this.read_buf[..take]);
                        this.read_buf.advance(take);
                        filled += take;
                    }
                    let orig_len = usize::from(u16::from_be_bytes([hdr[0], hdr[1]]));
                    let pad_len = usize::from(hdr[2]);
                    let next_idx = idx + 1;
                    this.read_state = if orig_len > 0 {
                        ReadState::Payload {
                            next_idx,
                            remaining: orig_len,
                            pad_after: pad_len,
                        }
                    } else if pad_len > 0 {
                        ReadState::Padding {
                            next_idx,
                            remaining: pad_len,
                        }
                    } else {
                        ReadState::next_after_frame(next_idx)
                    };
                }
                ReadState::Payload {
                    next_idx,
                    mut remaining,
                    pad_after,
                } => {
                    if this.read_buf.is_empty() {
                        let got = ready!(poll_fill_buf(&mut this.inner, cx, &mut this.read_buf))?;
                        if got == 0 {
                            return Poll::Ready(Err(io::Error::new(
                                io::ErrorKind::UnexpectedEof,
                                "unexpected EOF inside naive padded frame payload",
                            )));
                        }
                    }
                    let take = remaining.min(this.read_buf.len()).min(out.remaining());
                    out.put_slice(&this.read_buf[..take]);
                    this.read_buf.advance(take);
                    remaining -= take;
                    this.read_state = if remaining > 0 {
                        ReadState::Payload {
                            next_idx,
                            remaining,
                            pad_after,
                        }
                    } else if pad_after > 0 {
                        ReadState::Padding {
                            next_idx,
                            remaining: pad_after,
                        }
                    } else {
                        ReadState::next_after_frame(next_idx)
                    };
                    return Poll::Ready(Ok(()));
                }
                ReadState::Padding {
                    next_idx,
                    mut remaining,
                } => {
                    while remaining > 0 {
                        if this.read_buf.is_empty() {
                            this.read_state = ReadState::Padding {
                                next_idx,
                                remaining,
                            };
                            let got =
                                ready!(poll_fill_buf(&mut this.inner, cx, &mut this.read_buf))?;
                            if got == 0 {
                                return Poll::Ready(Err(io::Error::new(
                                    io::ErrorKind::UnexpectedEof,
                                    "unexpected EOF inside naive frame padding",
                                )));
                            }
                        }
                        let skip = remaining.min(this.read_buf.len());
                        this.read_buf.advance(skip);
                        remaining -= skip;
                    }
                    this.read_state = ReadState::next_after_frame(next_idx);
                }
            }
        }
    }
}

fn poll_fill_buf<R: AsyncRead + Unpin>(
    reader: &mut R,
    cx: &mut Context<'_>,
    dst: &mut BytesMut,
) -> Poll<io::Result<usize>> {
    dst.reserve(8192);
    let mut tmp = [0u8; 8192];
    let mut rb = ReadBuf::new(&mut tmp);
    ready!(Pin::new(reader).poll_read(cx, &mut rb))?;
    let filled = rb.filled();
    dst.extend_from_slice(filled);
    Poll::Ready(Ok(filled.len()))
}

impl<S: AsyncWrite + Unpin> AsyncWrite for PaddedStream<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        // Always finish flushing any previously framed bytes before accepting new data so
        // cancelled `poll_write` calls cannot desynchronize the 3-byte frame stream.
        ready!(self.poll_drain_write_buf(cx))?;
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        if self.write_frames_done >= FIRST_PADDINGS {
            return Pin::new(&mut self.inner).poll_write(cx, buf);
        }

        let chunk_len = buf.len().min(MAX_PADDED_PAYLOAD);
        let pad_len: u8 = choose_write_padding(chunk_len);
        encode_padded_frame(&buf[..chunk_len], pad_len, &mut self.write_buf);
        self.write_frames_done += 1;

        // Best-effort eager drain; any unwritten tail remains buffered in `write_buf`
        // and will be driven by subsequent writes, `poll_flush`, or `poll_shutdown`.
        let _ = self.poll_drain_write_buf(cx)?;
        Poll::Ready(Ok(chunk_len))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        ready!(self.poll_drain_write_buf(cx))?;
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        ready!(self.poll_drain_write_buf(cx))?;
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

fn choose_write_padding(payload_len: usize) -> u8 {
    let mut rng = rand::thread_rng();
    if payload_len <= 1024 {
        // Bias small handshake records toward larger uniform padding `[0, 255]` to mask
        // inner TLS ClientHello / ServerHello / HTTP length signatures.
        rng.r#gen()
    } else {
        rng.gen_range(0..=63)
    }
}
