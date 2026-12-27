// SPDX-License-Identifier: GPL-3.0-or-later
// Ported from github.com/SUDOKU-ASCII/tsudoku/session/conn.go (GPL-3.0).

use std::future::Future;
use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};

use anyhow::Result;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tracing::warn;

use crate::codec::{Dir, Keys, Layout, PackedDecoder, PackedEncoder};
use crate::handshake::{
    AcceptedSession, CLIENT_HELLO_TIMEOUT, ClientHandshake, ProbeReader, ServerHandshake,
    ServerHelloVerifier,
};

const MAX_WRITE_CHUNK: usize = 32 * 1024;
const MAX_OUT_BUF: usize = 64 * 1024;
const READ_SCRATCH: usize = 32 * 1024;

struct PendingClientState {
    verifier: ServerHelloVerifier,
    deadline: Pin<Box<tokio::time::Sleep>>,
    c2s: [u8; 32],
    layout: Layout,
}

pub struct SessionStream<S> {
    inner: S,
    enc: PackedEncoder,
    dec: PackedDecoder,
    pending_hello: Option<PendingClientState>,
    out_buf: Vec<u8>,
    out_pos: usize,
    raw_in: Vec<u8>,
    raw_pos: usize,
    plain_in: Vec<u8>,
    plain_pos: usize,
    pending_err: Option<io::Error>,
    eof: bool,
}

impl<S: AsyncRead + AsyncWrite + Unpin> SessionStream<S> {
    /// Starts a client session without blocking on the server hello (0-RTT).
    /// The client hello is queued in `out_buf` so it travels with the first write,
    /// and the server hello is verified lazily on the first read.
    pub fn connect_client(inner: S, hs: &ClientHandshake) -> Result<Self> {
        let (wire_hello, c2s, verifier) = hs.start_hello_verifier(255)?;
        let zero = [0u8; 32];
        let keys = Keys {
            up: &c2s,
            down: &zero,
        };
        let layout = hs.layout();
        let enc = PackedEncoder::new(keys, Dir::Up, layout, hs.padding_rate());
        let dec = PackedDecoder::new(keys, Dir::Down, layout);
        let mut s = Self::from_parts(inner, enc, dec, wire_hello, Vec::new());
        s.pending_hello = Some(PendingClientState {
            verifier,
            deadline: Box::pin(tokio::time::sleep(CLIENT_HELLO_TIMEOUT)),
            c2s,
            layout,
        });
        Ok(s)
    }

    pub async fn accept_server(
        inner: S,
        hs: &ServerHandshake,
    ) -> std::result::Result<(Self, AcceptedSession), (anyhow::Error, S, Vec<u8>)> {
        let mut probe = ProbeReader::new(inner);
        match hs.accept_stream(&mut probe).await {
            Ok(accepted) => {
                let keys = Keys {
                    up: &accepted.c2s,
                    down: &accepted.s2c,
                };
                let enc = PackedEncoder::new(keys, Dir::Down, accepted.layout, hs.padding_rate());
                let dec = PackedDecoder::new(keys, Dir::Up, accepted.layout);
                let stream = Self::from_parts(
                    probe.inner,
                    enc,
                    dec,
                    accepted.reply.clone(),
                    accepted.rest.clone(),
                );
                Ok((stream, accepted))
            }
            Err(err) => Err((err, probe.inner, probe.recorded)),
        }
    }

    pub fn from_accepted(inner: S, accepted: &AcceptedSession, padding_rate: f64) -> Self {
        let keys = Keys {
            up: &accepted.c2s,
            down: &accepted.s2c,
        };
        let enc = PackedEncoder::new(keys, Dir::Down, accepted.layout, padding_rate);
        let dec = PackedDecoder::new(keys, Dir::Up, accepted.layout);
        Self::from_parts(
            inner,
            enc,
            dec,
            accepted.reply.clone(),
            accepted.rest.clone(),
        )
    }

    pub fn new_raw(
        inner: S,
        c2s: &[u8; 32],
        s2c: &[u8; 32],
        dir: Dir,
        layout: Layout,
        padding_rate: f64,
    ) -> Self {
        let keys = Keys { up: c2s, down: s2c };
        let rx_dir = match dir {
            Dir::Up => Dir::Down,
            Dir::Down => Dir::Up,
        };
        let enc = PackedEncoder::new(keys, dir, layout, padding_rate);
        let dec = PackedDecoder::new(keys, rx_dir, layout);
        Self::from_parts(inner, enc, dec, Vec::new(), Vec::new())
    }

    fn from_parts(
        inner: S,
        enc: PackedEncoder,
        dec: PackedDecoder,
        initial_out: Vec<u8>,
        initial_raw_in: Vec<u8>,
    ) -> Self {
        Self {
            inner,
            enc,
            dec,
            pending_hello: None,
            out_buf: initial_out,
            out_pos: 0,
            raw_in: initial_raw_in,
            raw_pos: 0,
            plain_in: Vec::new(),
            plain_pos: 0,
            pending_err: None,
            eof: false,
        }
    }

    fn drain_plain(&mut self, buf: &mut ReadBuf<'_>) -> usize {
        if self.plain_pos >= self.plain_in.len() {
            return 0;
        }
        let avail = &self.plain_in[self.plain_pos..];
        let n = avail.len().min(buf.remaining());
        buf.put_slice(&avail[..n]);
        self.plain_pos += n;
        if self.plain_pos >= self.plain_in.len() {
            self.plain_in.clear();
            self.plain_pos = 0;
        }
        n
    }

    fn decode_available_raw(&mut self) -> io::Result<()> {
        let unread = self.raw_in.len().saturating_sub(self.raw_pos);
        let aligned = (unread / 5) * 5;
        if aligned == 0 {
            return Ok(());
        }
        let max_plain = (aligned / 5) * 4;
        if self.plain_pos >= self.plain_in.len() {
            self.plain_in.clear();
            self.plain_pos = 0;
        } else if self.plain_pos > 0 {
            self.plain_in.drain(..self.plain_pos);
            self.plain_pos = 0;
        }
        let base = self.plain_in.len();
        self.plain_in.resize(base + max_plain, 0);
        let src = &self.raw_in[self.raw_pos..self.raw_pos + aligned];
        match self.dec.decode(&mut self.plain_in[base..], src) {
            Ok(decoded) => {
                self.plain_in.truncate(base + decoded);
                self.raw_pos += aligned;
                if self.raw_pos >= self.raw_in.len() {
                    self.raw_in.clear();
                    self.raw_pos = 0;
                } else if self.raw_pos > 4096 {
                    self.raw_in.drain(..self.raw_pos);
                    self.raw_pos = 0;
                }
                Ok(())
            }
            Err(e) => {
                self.plain_in.truncate(base);
                Err(io::Error::new(io::ErrorKind::InvalidData, e.to_string()))
            }
        }
    }

    fn poll_drain_out(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while self.out_pos < self.out_buf.len() {
            let chunk = &self.out_buf[self.out_pos..];
            match Pin::new(&mut self.inner).poll_write(cx, chunk) {
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "sudoku: underlying stream wrote 0 bytes",
                    )));
                }
                Poll::Ready(Ok(n)) => {
                    self.out_pos += n;
                }
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            }
        }
        self.out_buf.clear();
        self.out_pos = 0;
        Poll::Ready(Ok(()))
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncRead for SessionStream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.as_mut().get_mut();
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        if this.drain_plain(buf) > 0 {
            return Poll::Ready(Ok(()));
        }
        if let Some(err) = this.pending_err.take() {
            return Poll::Ready(Err(err));
        }

        loop {
            if this.pending_hello.is_some() {
                if this.raw_pos < this.raw_in.len() {
                    let feed_res = {
                        let pending = this.pending_hello.as_mut().expect("checked");
                        pending.verifier.feed(&this.raw_in[this.raw_pos..])
                    };
                    match feed_res {
                        Ok((used, Some((s2c, _export)))) => {
                            this.raw_pos += used;
                            if this.raw_pos >= this.raw_in.len() {
                                this.raw_in.clear();
                                this.raw_pos = 0;
                            }
                            let pending = this.pending_hello.take().expect("checked");
                            let keys = Keys {
                                up: &pending.c2s,
                                down: &s2c,
                            };
                            this.dec = PackedDecoder::new(keys, Dir::Down, pending.layout);
                        }
                        Ok((used, None)) => {
                            this.raw_pos += used;
                            if this.raw_pos >= this.raw_in.len() {
                                this.raw_in.clear();
                                this.raw_pos = 0;
                            }
                        }
                        Err(err) => {
                            this.pending_hello = None;
                            warn!("sudoku: client handshake verification failed: {err}");
                            return Poll::Ready(Err(io::Error::new(
                                io::ErrorKind::InvalidData,
                                err.to_string(),
                            )));
                        }
                    }
                }
                if this.pending_hello.is_some() {
                    if this.eof {
                        this.pending_hello = None;
                        warn!("sudoku: unexpected EOF awaiting server hello");
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::UnexpectedEof,
                            "sudoku: unexpected EOF awaiting server hello",
                        )));
                    }
                    let pending = this.pending_hello.as_mut().expect("checked");
                    if pending.deadline.as_mut().poll(cx).is_ready() {
                        this.pending_hello = None;
                        warn!("sudoku: client handshake timed out awaiting server hello");
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::TimedOut,
                            "sudoku: client handshake timed out",
                        )));
                    }
                    let mut scratch = [0u8; READ_SCRATCH];
                    let mut rbuf = ReadBuf::new(&mut scratch);
                    match Pin::new(&mut this.inner).poll_read(cx, &mut rbuf) {
                        Poll::Ready(Ok(())) => {
                            let filled = rbuf.filled();
                            if filled.is_empty() {
                                this.eof = true;
                            } else {
                                this.raw_in.extend_from_slice(filled);
                            }
                            continue;
                        }
                        Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
                        Poll::Pending => return Poll::Pending,
                    }
                }
            }

            if let Err(err) = this.decode_available_raw() {
                if this.drain_plain(buf) > 0 {
                    this.pending_err = Some(err);
                    return Poll::Ready(Ok(()));
                }
                return Poll::Ready(Err(err));
            }
            if this.drain_plain(buf) > 0 {
                return Poll::Ready(Ok(()));
            }
            if this.eof {
                let trailing = this.raw_in.len().saturating_sub(this.raw_pos);
                if trailing != 0 {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "sudoku: truncated trailing packed group",
                    )));
                }
                return Poll::Ready(Ok(()));
            }

            let mut scratch = [0u8; READ_SCRATCH];
            let mut rbuf = ReadBuf::new(&mut scratch);
            match Pin::new(&mut this.inner).poll_read(cx, &mut rbuf) {
                Poll::Ready(Ok(())) => {
                    let filled = rbuf.filled();
                    if filled.is_empty() {
                        this.eof = true;
                    } else {
                        if this.raw_pos > 0 && this.raw_pos == this.raw_in.len() {
                            this.raw_in.clear();
                            this.raw_pos = 0;
                        }
                        this.raw_in.extend_from_slice(filled);
                    }
                }
                Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
                Poll::Pending => return Poll::Pending,
            }
        }
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncWrite for SessionStream<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.as_mut().get_mut();
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }

        // Drain existing buffered wire bytes before accepting more once buffer cap is reached.
        while this.out_buf.len().saturating_sub(this.out_pos) >= MAX_OUT_BUF {
            match this.poll_drain_out(cx) {
                Poll::Ready(Ok(())) => break,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            }
        }

        if this.out_pos > 0 {
            if this.out_pos >= this.out_buf.len() {
                this.out_buf.clear();
            } else {
                this.out_buf.drain(..this.out_pos);
            }
            this.out_pos = 0;
        }

        let n = buf.len().min(MAX_WRITE_CHUNK);
        if buf.len() <= MAX_WRITE_CHUNK {
            this.enc.append_blurred(&mut this.out_buf, &buf[..n]);
        } else {
            this.enc.append(&mut this.out_buf, &buf[..n]);
        }

        // Best-effort immediate write to underlying transport; any remainder stays safely in
        // `out_buf` and is drained by subsequent writes, `poll_flush`, or `poll_shutdown`.
        if let Poll::Ready(Err(e)) = this.poll_drain_out(cx) {
            return Poll::Ready(Err(e));
        }
        Poll::Ready(Ok(n))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.as_mut().get_mut();
        match this.poll_drain_out(cx) {
            Poll::Ready(Ok(())) => Pin::new(&mut this.inner).poll_flush(cx),
            Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
            Poll::Pending => Poll::Pending,
        }
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.as_mut().get_mut();
        match this.poll_drain_out(cx) {
            Poll::Ready(Ok(())) => Pin::new(&mut this.inner).poll_shutdown(cx),
            Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
            Poll::Pending => Poll::Pending,
        }
    }
}
