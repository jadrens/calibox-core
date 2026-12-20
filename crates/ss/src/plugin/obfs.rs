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

pub(crate) struct HttpObfsClient<S> {
    inner: S,
    host: String,
    uri: String,
    port: u16,
    first_write: bool,
    write_buf: Vec<u8>,
    write_pos: usize,
    read_header_done: bool,
    read_buf: Vec<u8>,
    read_pos: usize,
}

impl<S> HttpObfsClient<S> {
    pub(crate) fn new(inner: S, host: String, uri: String, port: u16) -> Self {
        Self {
            inner,
            host,
            uri,
            port,
            first_write: true,
            write_buf: Vec::new(),
            write_pos: 0,
            read_header_done: false,
            read_buf: Vec::new(),
            read_pos: 0,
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
        if this.read_pos < this.read_buf.len() {
            let avail = &this.read_buf[this.read_pos..];
            let n = avail.len().min(buf.remaining());
            buf.put_slice(&avail[..n]);
            this.read_pos += n;
            if this.read_pos == this.read_buf.len() {
                this.read_buf.clear();
                this.read_pos = 0;
            }
            return Poll::Ready(Ok(()));
        }

        if this.read_header_done {
            return Pin::new(&mut this.inner).poll_read(cx, buf);
        }

        let mut tmp = [0u8; 2048];
        loop {
            let mut rbuf = ReadBuf::new(&mut tmp);
            ready!(Pin::new(&mut this.inner).poll_read(cx, &mut rbuf))?;
            let n = rbuf.filled().len();
            if n == 0 {
                return Poll::Ready(Ok(()));
            }
            this.read_buf.extend_from_slice(&tmp[..n]);
            if let Some(pos) = find_crlf2(&this.read_buf) {
                this.read_header_done = true;
                let body_start = pos + 4;
                if body_start < this.read_buf.len() {
                    let body = &this.read_buf[body_start..];
                    let take = body.len().min(buf.remaining());
                    buf.put_slice(&body[..take]);
                    this.read_pos = body_start + take;
                    if this.read_pos == this.read_buf.len() {
                        this.read_buf.clear();
                        this.read_pos = 0;
                    }
                    return Poll::Ready(Ok(()));
                }
                this.read_buf.clear();
                this.read_pos = 0;
                return Pin::new(&mut this.inner).poll_read(cx, buf);
            }
            if this.read_buf.len() > MAX_HEADER_BYTES {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "simple-obfs HTTP response header too large",
                )));
            }
        }
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for HttpObfsClient<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if this.first_write {
            this.first_write = false;
            let mut key = [0u8; 16];
            let mut rng = rand::rng();
            rng.fill(&mut key);
            let major = rng.random_range(0..54u8);
            let minor = rng.random_range(0..2u8);
            let host_header = format_host_header(&this.host, this.port);
            let header = format!(
                "GET {} HTTP/1.1\r\nHost: {host_header}\r\nUser-Agent: curl/7.{major}.{minor}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: {}\r\nContent-Length: {}\r\n\r\n",
                this.uri,
                URL_SAFE.encode(key),
                buf.len(),
            );
            this.write_buf.reserve(header.len() + buf.len());
            this.write_buf.extend_from_slice(header.as_bytes());
            this.write_buf.extend_from_slice(buf);
            this.write_pos = 0;
            // Flush as much as we can now; remaining bytes are flushed before next write or on poll_flush.
            while this.write_pos < this.write_buf.len() {
                match Pin::new(&mut this.inner).poll_write(cx, &this.write_buf[this.write_pos..]) {
                    Poll::Ready(Ok(0)) => {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::WriteZero,
                            "simple-obfs HTTP write zero",
                        )));
                    }
                    Poll::Ready(Ok(n)) => this.write_pos += n,
                    Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                    Poll::Pending => break,
                }
            }
            if this.write_pos == this.write_buf.len() {
                this.write_buf.clear();
                this.write_pos = 0;
            }
            return Poll::Ready(Ok(buf.len()));
        }

        if this.write_pos < this.write_buf.len() {
            ready!(flush_write_buf(
                &mut this.inner,
                cx,
                &mut this.write_buf,
                &mut this.write_pos
            ))?;
        }
        Pin::new(&mut this.inner).poll_write(cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if this.write_pos < this.write_buf.len() {
            ready!(flush_write_buf(
                &mut this.inner,
                cx,
                &mut this.write_buf,
                &mut this.write_pos
            ))?;
        }
        Pin::new(&mut this.inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if this.write_pos < this.write_buf.len() {
            ready!(flush_write_buf(
                &mut this.inner,
                cx,
                &mut this.write_buf,
                &mut this.write_pos
            ))?;
        }
        Pin::new(&mut this.inner).poll_shutdown(cx)
    }
}

pub(crate) struct HttpObfsServer<S> {
    inner: S,
    read_header_done: bool,
    read_buf: Vec<u8>,
    read_pos: usize,
    first_write: bool,
    write_buf: Vec<u8>,
    write_pos: usize,
}

impl<S> HttpObfsServer<S> {
    pub(crate) fn new(inner: S) -> Self {
        Self {
            inner,
            read_header_done: false,
            read_buf: Vec::new(),
            read_pos: 0,
            first_write: true,
            write_buf: Vec::new(),
            write_pos: 0,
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
        if this.read_pos < this.read_buf.len() {
            let avail = &this.read_buf[this.read_pos..];
            let n = avail.len().min(buf.remaining());
            buf.put_slice(&avail[..n]);
            this.read_pos += n;
            if this.read_pos == this.read_buf.len() {
                this.read_buf.clear();
                this.read_pos = 0;
            }
            return Poll::Ready(Ok(()));
        }

        if this.read_header_done {
            return Pin::new(&mut this.inner).poll_read(cx, buf);
        }

        let mut tmp = [0u8; 2048];
        loop {
            let mut rbuf = ReadBuf::new(&mut tmp);
            ready!(Pin::new(&mut this.inner).poll_read(cx, &mut rbuf))?;
            let n = rbuf.filled().len();
            if n == 0 {
                return Poll::Ready(Ok(()));
            }
            this.read_buf.extend_from_slice(&tmp[..n]);
            if let Some(pos) = find_crlf2(&this.read_buf) {
                let header = String::from_utf8_lossy(&this.read_buf[..pos]);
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
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "invalid simple-obfs HTTP request",
                    )));
                }
                this.read_header_done = true;
                let body_start = pos + 4;
                if body_start < this.read_buf.len() {
                    let body = &this.read_buf[body_start..];
                    let take = body.len().min(buf.remaining());
                    buf.put_slice(&body[..take]);
                    this.read_pos = body_start + take;
                    if this.read_pos == this.read_buf.len() {
                        this.read_buf.clear();
                        this.read_pos = 0;
                    }
                    return Poll::Ready(Ok(()));
                }
                this.read_buf.clear();
                this.read_pos = 0;
                return Pin::new(&mut this.inner).poll_read(cx, buf);
            }
            if this.read_buf.len() > MAX_HEADER_BYTES {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "simple-obfs HTTP request header too large",
                )));
            }
        }
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for HttpObfsServer<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if this.first_write {
            this.first_write = false;
            let mut key = [0u8; 16];
            let mut rng = rand::rng();
            rng.fill(&mut key);
            let major = rng.random_range(0..11u8);
            let minor = rng.random_range(0..12u8);
            let header = format!(
                "HTTP/1.1 101 Switching Protocols\r\nServer: nginx/1.{major}.{minor}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {}\r\n\r\n",
                URL_SAFE.encode(key),
            );
            this.write_buf.reserve(header.len() + buf.len());
            this.write_buf.extend_from_slice(header.as_bytes());
            this.write_buf.extend_from_slice(buf);
            this.write_pos = 0;
            while this.write_pos < this.write_buf.len() {
                match Pin::new(&mut this.inner).poll_write(cx, &this.write_buf[this.write_pos..]) {
                    Poll::Ready(Ok(0)) => {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::WriteZero,
                            "simple-obfs HTTP server write zero",
                        )));
                    }
                    Poll::Ready(Ok(n)) => this.write_pos += n,
                    Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                    Poll::Pending => break,
                }
            }
            if this.write_pos == this.write_buf.len() {
                this.write_buf.clear();
                this.write_pos = 0;
            }
            return Poll::Ready(Ok(buf.len()));
        }

        if this.write_pos < this.write_buf.len() {
            ready!(flush_write_buf(
                &mut this.inner,
                cx,
                &mut this.write_buf,
                &mut this.write_pos
            ))?;
        }
        Pin::new(&mut this.inner).poll_write(cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if this.write_pos < this.write_buf.len() {
            ready!(flush_write_buf(
                &mut this.inner,
                cx,
                &mut this.write_buf,
                &mut this.write_pos
            ))?;
        }
        Pin::new(&mut this.inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if this.write_pos < this.write_buf.len() {
            ready!(flush_write_buf(
                &mut this.inner,
                cx,
                &mut this.write_buf,
                &mut this.write_pos
            ))?;
        }
        Pin::new(&mut this.inner).poll_shutdown(cx)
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

pub(crate) struct TlsObfsClient<S> {
    inner: S,
    host: String,
    first_write: bool,
    write_buf: Vec<u8>,
    write_pos: usize,
    read_state: TlsReadState,
}

impl<S> TlsObfsClient<S> {
    pub(crate) fn new(inner: S, host: String) -> Self {
        Self {
            inner,
            host,
            first_write: true,
            write_buf: Vec::new(),
            write_pos: 0,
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
        if this.write_pos < this.write_buf.len() {
            ready!(flush_write_buf(
                &mut this.inner,
                cx,
                &mut this.write_buf,
                &mut this.write_pos
            ))?;
        }
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let take = if this.first_write {
            // Keep the outer ClientHello TLS record length <= TLS_CHUNK_SIZE (16384).
            let max_first = TLS_CHUNK_SIZE.saturating_sub(212 + this.host.len()).max(1);
            buf.len().min(max_first)
        } else {
            buf.len().min(TLS_CHUNK_SIZE)
        };
        if this.first_write {
            this.first_write = false;
            this.write_buf = make_client_hello(&buf[..take], &this.host);
        } else {
            this.write_buf.clear();
            this.write_buf.reserve(5 + take);
            this.write_buf.extend_from_slice(&[0x17, 0x03, 0x03]);
            this.write_buf
                .extend_from_slice(&(take as u16).to_be_bytes());
            this.write_buf.extend_from_slice(&buf[..take]);
        }
        this.write_pos = 0;
        while this.write_pos < this.write_buf.len() {
            match Pin::new(&mut this.inner).poll_write(cx, &this.write_buf[this.write_pos..]) {
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "simple-obfs TLS write zero",
                    )));
                }
                Poll::Ready(Ok(n)) => this.write_pos += n,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => break,
            }
        }
        if this.write_pos == this.write_buf.len() {
            this.write_buf.clear();
            this.write_pos = 0;
        }
        Poll::Ready(Ok(take))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if this.write_pos < this.write_buf.len() {
            ready!(flush_write_buf(
                &mut this.inner,
                cx,
                &mut this.write_buf,
                &mut this.write_pos
            ))?;
        }
        Pin::new(&mut this.inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if this.write_pos < this.write_buf.len() {
            ready!(flush_write_buf(
                &mut this.inner,
                cx,
                &mut this.write_buf,
                &mut this.write_pos
            ))?;
        }
        Pin::new(&mut this.inner).poll_shutdown(cx)
    }
}

pub(crate) struct TlsObfsServer<S> {
    inner: S,
    first_write: bool,
    write_buf: Vec<u8>,
    write_pos: usize,
    read_state: TlsReadState,
}

impl<S> TlsObfsServer<S> {
    pub(crate) fn new(inner: S) -> Self {
        Self {
            inner,
            first_write: true,
            write_buf: Vec::new(),
            write_pos: 0,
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
        if this.write_pos < this.write_buf.len() {
            ready!(flush_write_buf(
                &mut this.inner,
                cx,
                &mut this.write_buf,
                &mut this.write_pos
            ))?;
        }
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let take = buf.len().min(TLS_CHUNK_SIZE);
        if this.first_write {
            this.first_write = false;
            this.write_buf = make_server_hello(&buf[..take]);
        } else {
            this.write_buf.clear();
            this.write_buf.reserve(5 + take);
            this.write_buf.extend_from_slice(&[0x17, 0x03, 0x03]);
            this.write_buf
                .extend_from_slice(&(take as u16).to_be_bytes());
            this.write_buf.extend_from_slice(&buf[..take]);
        }
        this.write_pos = 0;
        while this.write_pos < this.write_buf.len() {
            match Pin::new(&mut this.inner).poll_write(cx, &this.write_buf[this.write_pos..]) {
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "simple-obfs TLS server write zero",
                    )));
                }
                Poll::Ready(Ok(n)) => this.write_pos += n,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => break,
            }
        }
        if this.write_pos == this.write_buf.len() {
            this.write_buf.clear();
            this.write_pos = 0;
        }
        Poll::Ready(Ok(take))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if this.write_pos < this.write_buf.len() {
            ready!(flush_write_buf(
                &mut this.inner,
                cx,
                &mut this.write_buf,
                &mut this.write_pos
            ))?;
        }
        Pin::new(&mut this.inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if this.write_pos < this.write_buf.len() {
            ready!(flush_write_buf(
                &mut this.inner,
                cx,
                &mut this.write_buf,
                &mut this.write_pos
            ))?;
        }
        Pin::new(&mut this.inner).poll_shutdown(cx)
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

fn flush_write_buf<S: AsyncWrite + Unpin>(
    inner: &mut S,
    cx: &mut Context<'_>,
    buf: &mut Vec<u8>,
    pos: &mut usize,
) -> Poll<io::Result<()>> {
    while *pos < buf.len() {
        let n = ready!(Pin::new(&mut *inner).poll_write(cx, &buf[*pos..]))?;
        if n == 0 {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::WriteZero,
                "simple-obfs flush write zero",
            )));
        }
        *pos += n;
    }
    buf.clear();
    *pos = 0;
    Poll::Ready(Ok(()))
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
