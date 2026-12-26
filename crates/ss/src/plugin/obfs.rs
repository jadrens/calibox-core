use std::{
    io,
    pin::Pin,
    task::{Context, Poll, ready},
    time::{SystemTime, UNIX_EPOCH},
};

use anyhow::{Result, bail};
use base64::{Engine, engine::general_purpose::URL_SAFE};
use rand::Rng;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

const MAX_HEADER_BYTES: usize = 8192;
const TLS_CHUNK_SIZE: usize = 1 << 14; // 16384

#[derive(Clone, Debug)]
pub(crate) enum ObfsMode {
    Http,
    Tls,
}

#[derive(Clone, Debug)]
pub(crate) struct ObfsConfig {
    pub(crate) mode: ObfsMode,
    pub(crate) host: String,
    pub(crate) uri: String,
    pub(crate) port: u16,
}

// ============================================================================
// HTTP simple-obfs (client & server)
// ============================================================================

fn format_host_header(host: &str, port: u16) -> String {
    let host = host.trim();
    let authority = if host.parse::<std::net::Ipv6Addr>().is_ok() {
        format!("[{host}]")
    } else {
        host.to_owned()
    };
    if port == 80 {
        authority
    } else {
        format!("{authority}:{port}")
    }
}

struct WriteBuffer {
    first: bool,
    buf: Vec<u8>,
    pos: usize,
}

impl WriteBuffer {
    const fn new() -> Self {
        Self {
            first: true,
            buf: Vec::new(),
            pos: 0,
        }
    }

    fn flush<S: AsyncWrite + Unpin>(
        &mut self,
        inner: &mut S,
        cx: &mut Context<'_>,
    ) -> Poll<io::Result<()>> {
        while self.pos < self.buf.len() {
            let n = ready!(Pin::new(&mut *inner).poll_write(cx, &self.buf[self.pos..]))?;
            if n == 0 {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::WriteZero,
                    "simple-obfs flush write zero",
                )));
            }
            self.pos += n;
        }
        if !self.buf.is_empty() {
            self.buf.clear();
            self.pos = 0;
        }
        Poll::Ready(Ok(()))
    }

    fn try_drain<S: AsyncWrite + Unpin>(
        &mut self,
        inner: &mut S,
        cx: &mut Context<'_>,
        zero_msg: &'static str,
    ) -> io::Result<()> {
        while self.pos < self.buf.len() {
            match Pin::new(&mut *inner).poll_write(cx, &self.buf[self.pos..]) {
                Poll::Ready(Ok(0)) => {
                    return Err(io::Error::new(io::ErrorKind::WriteZero, zero_msg));
                }
                Poll::Ready(Ok(n)) => self.pos += n,
                Poll::Ready(Err(e)) => return Err(e),
                Poll::Pending => break,
            }
        }
        if self.pos == self.buf.len() {
            self.buf.clear();
            self.pos = 0;
        }
        Ok(())
    }

    fn poll_flush<S: AsyncWrite + Unpin>(
        &mut self,
        inner: &mut S,
        cx: &mut Context<'_>,
    ) -> Poll<io::Result<()>> {
        ready!(self.flush(inner, cx))?;
        Pin::new(inner).poll_flush(cx)
    }

    fn poll_shutdown<S: AsyncWrite + Unpin>(
        &mut self,
        inner: &mut S,
        cx: &mut Context<'_>,
    ) -> Poll<io::Result<()>> {
        ready!(self.flush(inner, cx))?;
        Pin::new(inner).poll_shutdown(cx)
    }
}

struct HttpReadBuffer {
    header_done: bool,
    buf: Vec<u8>,
    pos: usize,
}

impl HttpReadBuffer {
    const fn new() -> Self {
        Self {
            header_done: false,
            buf: Vec::new(),
            pos: 0,
        }
    }

    fn poll_read<S: AsyncRead + Unpin>(
        &mut self,
        inner: &mut S,
        cx: &mut Context<'_>,
        out: &mut ReadBuf<'_>,
        too_large_msg: &'static str,
        validate: impl FnOnce(&[u8]) -> io::Result<()>,
    ) -> Poll<io::Result<()>> {
        if self.pos < self.buf.len() {
            let avail = &self.buf[self.pos..];
            let n = avail.len().min(out.remaining());
            out.put_slice(&avail[..n]);
            self.pos += n;
            if self.pos == self.buf.len() {
                self.buf.clear();
                self.pos = 0;
            }
            return Poll::Ready(Ok(()));
        }

        if self.header_done {
            return Pin::new(inner).poll_read(cx, out);
        }

        let mut tmp = [0u8; 2048];
        loop {
            let mut rbuf = ReadBuf::new(&mut tmp);
            ready!(Pin::new(&mut *inner).poll_read(cx, &mut rbuf))?;
            let n = rbuf.filled().len();
            if n == 0 {
                return Poll::Ready(Ok(()));
            }
            self.buf.extend_from_slice(&tmp[..n]);
            if let Some(pos) = find_crlf2(&self.buf) {
                validate(&self.buf[..pos])?;
                self.header_done = true;
                let body_start = pos + 4;
                if body_start < self.buf.len() {
                    let body = &self.buf[body_start..];
                    let take = body.len().min(out.remaining());
                    out.put_slice(&body[..take]);
                    self.pos = body_start + take;
                    if self.pos == self.buf.len() {
                        self.buf.clear();
                        self.pos = 0;
                    }
                    return Poll::Ready(Ok(()));
                }
                self.buf.clear();
                self.pos = 0;
                return Pin::new(inner).poll_read(cx, out);
            }
            if self.buf.len() > MAX_HEADER_BYTES {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    too_large_msg,
                )));
            }
        }
    }
}

fn poll_http_write<S: AsyncWrite + Unpin>(
    inner: &mut S,
    write: &mut WriteBuffer,
    cx: &mut Context<'_>,
    buf: &[u8],
    zero_msg: &'static str,
    make_header: impl FnOnce(usize) -> String,
) -> Poll<io::Result<usize>> {
    if write.first {
        write.first = false;
        let header = make_header(buf.len());
        write.buf.reserve(header.len() + buf.len());
        write.buf.extend_from_slice(header.as_bytes());
        write.buf.extend_from_slice(buf);
        write.pos = 0;
        write.try_drain(inner, cx, zero_msg)?;
        return Poll::Ready(Ok(buf.len()));
    }
    ready!(write.flush(inner, cx))?;
    Pin::new(inner).poll_write(cx, buf)
}

pub(crate) struct HttpObfsClient<S> {
    inner: S,
    host: String,
    uri: String,
    port: u16,
    write: WriteBuffer,
    read: HttpReadBuffer,
}

impl<S> HttpObfsClient<S> {
    pub(crate) fn new(inner: S, host: String, uri: String, port: u16) -> Self {
        Self {
            inner,
            host,
            uri,
            port,
            write: WriteBuffer::new(),
            read: HttpReadBuffer::new(),
        }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for HttpObfsClient<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        this.read.poll_read(
            &mut this.inner,
            cx,
            buf,
            "simple-obfs HTTP response header too large",
            |_| Ok(()),
        )
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for HttpObfsClient<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        let (host, uri, port) = (&this.host, &this.uri, this.port);
        poll_http_write(
            &mut this.inner,
            &mut this.write,
            cx,
            buf,
            "simple-obfs HTTP write zero",
            |len| {
                let mut key = [0u8; 16];
                let mut rng = rand::rng();
                rng.fill(&mut key);
                let major = rng.random_range(0..54u8);
                let minor = rng.random_range(0..2u8);
                let host_header = format_host_header(host, port);
                format!(
                    "GET {uri} HTTP/1.1\r\nHost: {host_header}\r\nUser-Agent: curl/7.{major}.{minor}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: {}\r\nContent-Length: {len}\r\n\r\n",
                    URL_SAFE.encode(key),
                )
            },
        )
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        this.write.poll_flush(&mut this.inner, cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        this.write.poll_shutdown(&mut this.inner, cx)
    }
}

pub(crate) struct HttpObfsServer<S> {
    inner: S,
    read: HttpReadBuffer,
    write: WriteBuffer,
}

impl<S> HttpObfsServer<S> {
    pub(crate) fn new(inner: S) -> Self {
        Self {
            inner,
            read: HttpReadBuffer::new(),
            write: WriteBuffer::new(),
        }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for HttpObfsServer<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        this.read.poll_read(
            &mut this.inner,
            cx,
            buf,
            "simple-obfs HTTP request header too large",
            |raw| {
                let header = String::from_utf8_lossy(raw);
                let valid = header.starts_with("GET ")
                    && header.lines().skip(1).any(|line| {
                        line.split_once(':').is_some_and(|(name, value)| {
                            name.trim().eq_ignore_ascii_case("connection")
                                && value
                                    .split(',')
                                    .any(|tok| tok.trim().eq_ignore_ascii_case("upgrade"))
                        })
                    });
                if !valid {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "invalid simple-obfs HTTP request",
                    ));
                }
                Ok(())
            },
        )
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for HttpObfsServer<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        poll_http_write(
            &mut this.inner,
            &mut this.write,
            cx,
            buf,
            "simple-obfs HTTP server write zero",
            |_| {
                let mut key = [0u8; 16];
                let mut rng = rand::rng();
                rng.fill(&mut key);
                let major = rng.random_range(0..11u8);
                let minor = rng.random_range(0..12u8);
                format!(
                    "HTTP/1.1 101 Switching Protocols\r\nServer: nginx/1.{major}.{minor}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {}\r\n\r\n",
                    URL_SAFE.encode(key),
                )
            },
        )
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        this.write.poll_flush(&mut this.inner, cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        this.write.poll_shutdown(&mut this.inner, cx)
    }
}

// ============================================================================
// TLS simple-obfs (client & server)
// ============================================================================

enum TlsReadState {
    /// Server-only: reading the initial TLS ClientHello record (`5 + len`).
    ClientHelloHeader {
        buf: [u8; 5],
        pos: usize,
    },
    ClientHelloBody {
        buf: Vec<u8>,
        pos: usize,
    },
    /// Delivering buffered bytes extracted from ClientHello.
    Buffered {
        buf: Vec<u8>,
        pos: usize,
    },
    /// Reading a 5-byte TLS record header (`type`, `ver_hi`, `ver_lo`, `len_hi`, `len_lo`).
    /// While `skip_handshake` is true, `0x16` (ServerHello / NewSessionTicket) and `0x14`
    /// (ChangeCipherSpec) records are discarded; seeing `0x14` clears `skip_handshake` so the
    /// following `0x16` or `0x17` record is delivered as payload.
    RecordHeader {
        buf: [u8; 5],
        pos: usize,
        skip_handshake: bool,
    },
    /// Discarding `remaining` bytes of a skipped handshake or CCS record.
    SkipRecord {
        remaining: usize,
        skip_handshake: bool,
    },
    /// Reading `remaining` payload bytes directly from `inner`.
    Payload {
        remaining: usize,
    },
}

fn poll_tls_write<S: AsyncWrite + Unpin>(
    inner: &mut S,
    write: &mut WriteBuffer,
    cx: &mut Context<'_>,
    buf: &[u8],
    host: Option<&str>,
    zero_msg: &'static str,
) -> Poll<io::Result<usize>> {
    ready!(write.flush(inner, cx))?;
    if buf.is_empty() {
        return Poll::Ready(Ok(0));
    }
    let take = if write.first {
        write.first = false;
        match host {
            Some(server) => {
                // Keep the outer ClientHello TLS record length <= TLS_CHUNK_SIZE (16384).
                let max_first = TLS_CHUNK_SIZE.saturating_sub(212 + server.len()).max(1);
                let take = buf.len().min(max_first);
                write.buf = make_client_hello(&buf[..take], server);
                take
            }
            None => {
                let take = buf.len().min(TLS_CHUNK_SIZE);
                write.buf = make_server_hello(&buf[..take]);
                take
            }
        }
    } else {
        let take = buf.len().min(TLS_CHUNK_SIZE);
        write.buf.clear();
        write.buf.reserve(5 + take);
        write.buf.extend_from_slice(&[0x17, 0x03, 0x03]);
        write.buf.extend_from_slice(&(take as u16).to_be_bytes());
        write.buf.extend_from_slice(&buf[..take]);
        take
    };
    write.pos = 0;
    write.try_drain(inner, cx, zero_msg)?;
    Poll::Ready(Ok(take))
}

pub(crate) struct TlsObfsClient<S> {
    inner: S,
    host: String,
    write: WriteBuffer,
    read_state: TlsReadState,
}

impl<S> TlsObfsClient<S> {
    pub(crate) fn new(inner: S, host: String) -> Self {
        Self {
            inner,
            host,
            write: WriteBuffer::new(),
            read_state: TlsReadState::RecordHeader {
                buf: [0; 5],
                pos: 0,
                skip_handshake: true,
            },
        }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for TlsObfsClient<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        poll_tls_read(&mut this.inner, &mut this.read_state, cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for TlsObfsClient<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        poll_tls_write(
            &mut this.inner,
            &mut this.write,
            cx,
            buf,
            Some(&this.host),
            "simple-obfs TLS write zero",
        )
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        this.write.poll_flush(&mut this.inner, cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        this.write.poll_shutdown(&mut this.inner, cx)
    }
}

pub(crate) struct TlsObfsServer<S> {
    inner: S,
    write: WriteBuffer,
    read_state: TlsReadState,
}

impl<S> TlsObfsServer<S> {
    pub(crate) fn new(inner: S) -> Self {
        Self {
            inner,
            write: WriteBuffer::new(),
            read_state: TlsReadState::ClientHelloHeader {
                buf: [0; 5],
                pos: 0,
            },
        }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for TlsObfsServer<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        poll_tls_read(&mut this.inner, &mut this.read_state, cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for TlsObfsServer<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        poll_tls_write(
            &mut this.inner,
            &mut this.write,
            cx,
            buf,
            None,
            "simple-obfs TLS server write zero",
        )
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        this.write.poll_flush(&mut this.inner, cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        this.write.poll_shutdown(&mut this.inner, cx)
    }
}

fn poll_tls_read<S: AsyncRead + Unpin>(
    inner: &mut S,
    state: &mut TlsReadState,
    cx: &mut Context<'_>,
    out: &mut ReadBuf<'_>,
) -> Poll<io::Result<()>> {
    loop {
        match state {
            TlsReadState::ClientHelloHeader { buf, pos } => {
                while *pos < 5 {
                    let mut rbuf = ReadBuf::new(&mut buf[*pos..]);
                    ready!(Pin::new(&mut *inner).poll_read(cx, &mut rbuf))?;
                    let n = rbuf.filled().len();
                    if n == 0 {
                        if *pos == 0 {
                            return Poll::Ready(Ok(()));
                        }
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::UnexpectedEof,
                            "truncated simple-obfs TLS ClientHello header",
                        )));
                    }
                    *pos += n;
                }
                if buf[0] != 0x16 {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "invalid simple-obfs TLS ClientHello record type",
                    )));
                }
                let len = usize::from(u16::from_be_bytes([buf[3], buf[4]]));
                *state = TlsReadState::ClientHelloBody {
                    buf: vec![0u8; len],
                    pos: 0,
                };
            }
            TlsReadState::ClientHelloBody { buf, pos } => {
                while *pos < buf.len() {
                    let mut rbuf = ReadBuf::new(&mut buf[*pos..]);
                    ready!(Pin::new(&mut *inner).poll_read(cx, &mut rbuf))?;
                    let n = rbuf.filled().len();
                    if n == 0 {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::UnexpectedEof,
                            "truncated simple-obfs TLS ClientHello body",
                        )));
                    }
                    *pos += n;
                }
                let ticket = extract_session_ticket(buf)
                    .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?;
                if ticket.is_empty() {
                    *state = TlsReadState::RecordHeader {
                        buf: [0; 5],
                        pos: 0,
                        skip_handshake: false,
                    };
                } else {
                    *state = TlsReadState::Buffered {
                        buf: ticket,
                        pos: 0,
                    };
                }
            }
            TlsReadState::Buffered { buf, pos } => {
                let avail = &buf[*pos..];
                let take = avail.len().min(out.remaining());
                out.put_slice(&avail[..take]);
                *pos += take;
                if *pos == buf.len() {
                    *state = TlsReadState::RecordHeader {
                        buf: [0; 5],
                        pos: 0,
                        skip_handshake: false,
                    };
                }
                return Poll::Ready(Ok(()));
            }
            TlsReadState::RecordHeader {
                buf,
                pos,
                skip_handshake,
            } => {
                while *pos < 5 {
                    let mut rbuf = ReadBuf::new(&mut buf[*pos..]);
                    ready!(Pin::new(&mut *inner).poll_read(cx, &mut rbuf))?;
                    let n = rbuf.filled().len();
                    if n == 0 {
                        if *pos == 0 {
                            return Poll::Ready(Ok(()));
                        }
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::UnexpectedEof,
                            "truncated simple-obfs TLS record header",
                        )));
                    }
                    *pos += n;
                }
                let rec_type = buf[0];
                let len = usize::from(u16::from_be_bytes([buf[3], buf[4]]));
                let skip_hs = *skip_handshake;
                match rec_type {
                    0x14 => {
                        // ChangeCipherSpec: skip its body and stop skipping 0x16 handshake records
                        // because the next record carries the first obfuscated payload.
                        if len == 0 {
                            *pos = 0;
                            *skip_handshake = false;
                        } else {
                            *state = TlsReadState::SkipRecord {
                                remaining: len,
                                skip_handshake: false,
                            };
                        }
                    }
                    0x16 if skip_hs => {
                        // ServerHello / NewSessionTicket before ChangeCipherSpec.
                        if len == 0 {
                            *pos = 0;
                        } else {
                            *state = TlsReadState::SkipRecord {
                                remaining: len,
                                skip_handshake: true,
                            };
                        }
                    }
                    0x16 | 0x17 => {
                        if len == 0 {
                            *pos = 0;
                            continue;
                        }
                        *state = TlsReadState::Payload { remaining: len };
                    }
                    _ => {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "invalid simple-obfs TLS record type",
                        )));
                    }
                }
            }
            TlsReadState::SkipRecord {
                remaining,
                skip_handshake,
            } => {
                let mut tmp = [0u8; 512];
                while *remaining > 0 {
                    let max_read = (*remaining).min(tmp.len());
                    let mut rbuf = ReadBuf::new(&mut tmp[..max_read]);
                    ready!(Pin::new(&mut *inner).poll_read(cx, &mut rbuf))?;
                    let n = rbuf.filled().len();
                    if n == 0 {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::UnexpectedEof,
                            "truncated simple-obfs TLS handshake record",
                        )));
                    }
                    *remaining -= n;
                }
                let next_skip = *skip_handshake;
                *state = TlsReadState::RecordHeader {
                    buf: [0; 5],
                    pos: 0,
                    skip_handshake: next_skip,
                };
            }
            TlsReadState::Payload { remaining } => {
                let to_read = (*remaining).min(out.remaining());
                if to_read == 0 {
                    return Poll::Ready(Ok(()));
                }
                let mut tmp = [0u8; 8192];
                let max_read = to_read.min(tmp.len());
                let mut rbuf = ReadBuf::new(&mut tmp[..max_read]);
                ready!(Pin::new(&mut *inner).poll_read(cx, &mut rbuf))?;
                let n = rbuf.filled().len();
                if n == 0 {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "truncated simple-obfs TLS payload",
                    )));
                }
                out.put_slice(rbuf.filled());
                *remaining -= n;
                if *remaining == 0 {
                    *state = TlsReadState::RecordHeader {
                        buf: [0; 5],
                        pos: 0,
                        skip_handshake: false,
                    };
                }
                return Poll::Ready(Ok(()));
            }
        }
    }
}

fn extract_session_ticket(body: &[u8]) -> Result<Vec<u8>> {
    // Handshake: type(1)=1, len(3), version(2), random(32), sid_len(1)
    if body.len() < 39 || body[0] != 0x01 {
        bail!("invalid TLS ClientHello handshake");
    }
    let mut i = 38;
    let sid_len = usize::from(*body.get(i).ok_or_else(|| anyhow::anyhow!("short sid"))?);
    i += 1 + sid_len;
    if i + 2 > body.len() {
        bail!("short cipher suites");
    }
    let cs_len = usize::from(u16::from_be_bytes([body[i], body[i + 1]]));
    i += 2 + cs_len;
    if i + 1 > body.len() {
        bail!("short compression methods");
    }
    let comp_len = usize::from(body[i]);
    i += 1 + comp_len;
    if i + 2 > body.len() {
        bail!("short extensions length");
    }
    let ext_len = usize::from(u16::from_be_bytes([body[i], body[i + 1]]));
    i += 2;
    let ext_end = i + ext_len;
    if ext_end > body.len() {
        bail!("truncated extensions");
    }
    while i + 4 <= ext_end {
        let ext_type = u16::from_be_bytes([body[i], body[i + 1]]);
        let len = usize::from(u16::from_be_bytes([body[i + 2], body[i + 3]]));
        i += 4;
        if i + len > ext_end {
            bail!("truncated extension payload");
        }
        if ext_type == 0x0023 {
            return Ok(body[i..i + len].to_vec());
        }
        i += len;
    }
    bail!("missing SessionTicket extension in simple-obfs ClientHello")
}

fn make_client_hello(data: &[u8], server: &str) -> Vec<u8> {
    let mut random = [0u8; 28];
    let mut session_id = [0u8; 32];
    let mut rng = rand::rng();
    rng.fill(&mut random);
    rng.fill(&mut session_id);
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as u32;

    let mut buf = Vec::with_capacity(217 + data.len() + server.len());
    // Record header: handshake (22), TLS 1.0 (0x0301), length
    buf.push(0x16);
    buf.extend_from_slice(&[0x03, 0x01]);
    buf.extend_from_slice(&((212 + data.len() + server.len()) as u16).to_be_bytes());
    // Handshake: ClientHello (1), 3-byte length, TLS 1.2 (0x0303)
    buf.push(0x01);
    buf.push(0x00);
    buf.extend_from_slice(&((208 + data.len() + server.len()) as u16).to_be_bytes());
    buf.extend_from_slice(&[0x03, 0x03]);
    // Random (timestamp + 28 bytes), SessionID (32 bytes)
    buf.extend_from_slice(&now.to_be_bytes());
    buf.extend_from_slice(&random);
    buf.push(32);
    buf.extend_from_slice(&session_id);
    // Cipher suites (56 bytes)
    buf.extend_from_slice(&[0x00, 0x38]);
    buf.extend_from_slice(&[
        0xc0, 0x2c, 0xc0, 0x30, 0x00, 0x9f, 0xcc, 0xa9, 0xcc, 0xa8, 0xcc, 0xaa, 0xc0, 0x2b, 0xc0,
        0x2f, 0x00, 0x9e, 0xc0, 0x24, 0xc0, 0x28, 0x00, 0x6b, 0xc0, 0x23, 0xc0, 0x27, 0x00, 0x67,
        0xc0, 0x0a, 0xc0, 0x14, 0x00, 0x39, 0xc0, 0x09, 0xc0, 0x13, 0x00, 0x33, 0x00, 0x9d, 0x00,
        0x9c, 0x00, 0x3d, 0x00, 0x3c, 0x00, 0x35, 0x00, 0x2f, 0x00, 0xff,
    ]);
    // Compression methods
    buf.extend_from_slice(&[0x01, 0x00]);
    // Extensions length
    buf.extend_from_slice(&((79 + data.len() + server.len()) as u16).to_be_bytes());
    // SessionTicket extension (0x0023) carrying the first obfuscated payload
    buf.extend_from_slice(&[0x00, 0x23]);
    buf.extend_from_slice(&(data.len() as u16).to_be_bytes());
    buf.extend_from_slice(data);
    // SNI extension (0x0000)
    buf.extend_from_slice(&[0x00, 0x00]);
    buf.extend_from_slice(&((server.len() + 5) as u16).to_be_bytes());
    buf.extend_from_slice(&((server.len() + 3) as u16).to_be_bytes());
    buf.push(0x00);
    buf.extend_from_slice(&(server.len() as u16).to_be_bytes());
    buf.extend_from_slice(server.as_bytes());
    // ec_point_formats
    buf.extend_from_slice(&[0x00, 0x0b, 0x00, 0x04, 0x03, 0x01, 0x00, 0x02]);
    // supported_groups
    buf.extend_from_slice(&[
        0x00, 0x0a, 0x00, 0x0a, 0x00, 0x08, 0x00, 0x1d, 0x00, 0x17, 0x00, 0x19, 0x00, 0x18,
    ]);
    // signature_algorithms
    buf.extend_from_slice(&[
        0x00, 0x0d, 0x00, 0x20, 0x00, 0x1e, 0x06, 0x01, 0x06, 0x02, 0x06, 0x03, 0x05, 0x01, 0x05,
        0x02, 0x05, 0x03, 0x04, 0x01, 0x04, 0x02, 0x04, 0x03, 0x03, 0x01, 0x03, 0x02, 0x03, 0x03,
        0x02, 0x01, 0x02, 0x02, 0x02, 0x03,
    ]);
    // encrypt_then_mac + extended_master_secret
    buf.extend_from_slice(&[0x00, 0x16, 0x00, 0x00, 0x00, 0x17, 0x00, 0x00]);
    buf
}

fn make_server_hello(data: &[u8]) -> Vec<u8> {
    let mut random = [0u8; 28];
    let mut session_id = [0u8; 32];
    let mut rng = rand::rng();
    rng.fill(&mut random);
    rng.fill(&mut session_id);
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as u32;

    let mut buf = Vec::with_capacity(107 + data.len());
    // ServerHello record (5 + 91 = 96 bytes)
    buf.extend_from_slice(&[0x16, 0x03, 0x01, 0x00, 91]);
    buf.extend_from_slice(&[0x02, 0x00, 0x00, 87, 0x03, 0x03]);
    buf.extend_from_slice(&now.to_be_bytes());
    buf.extend_from_slice(&random);
    buf.push(32);
    buf.extend_from_slice(&session_id);
    buf.extend_from_slice(&[0xcc, 0xa8, 0x00, 0x00, 0x00]);
    buf.extend_from_slice(&[0xff, 0x01, 0x00, 0x01, 0x00]);
    buf.extend_from_slice(&[0x00, 0x17, 0x00, 0x00]);
    buf.extend_from_slice(&[0x00, 0x0b, 0x00, 0x02, 0x01, 0x00]);
    // ChangeCipherSpec record (6 bytes)
    buf.extend_from_slice(&[0x14, 0x03, 0x03, 0x00, 0x01, 0x01]);
    // First payload wrapped as TLS record (3 + 2 + len)
    buf.extend_from_slice(&[0x16, 0x03, 0x03]);
    buf.extend_from_slice(&(data.len() as u16).to_be_bytes());
    buf.extend_from_slice(data);
    buf
}

fn find_crlf2(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn http_obfs_host_header_brackets_bare_ipv6() {
        assert_eq!(format_host_header("::1", 80), "[::1]");
        assert_eq!(format_host_header("::1", 8388), "[::1]:8388");
        assert_eq!(format_host_header("[::1]", 80), "[::1]");
        assert_eq!(format_host_header("[::1]", 8388), "[::1]:8388");
        assert_eq!(format_host_header("example.com", 80), "example.com");
        assert_eq!(format_host_header("example.com", 8388), "example.com:8388");
    }
}
