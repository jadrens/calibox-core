use std::{
    cell::RefCell,
    future::Future,
    io,
    pin::Pin,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    task::{Context, Poll, Waker, ready},
    time::Duration,
};

use anyhow::{Result, bail, ensure};
use calibox_link::adtp::Streams;
use calibox_transport::{Handler, Stream};
use rand::Rng;
use shadowsocks::{
    context::SharedContext,
    crypto::{CipherKind, v1::Cipher},
    relay::{
        Address,
        tcprelay::{
            ProxyServerStream,
            crypto_io::{CryptoRead, CryptoStream, CryptoWrite, StreamType},
        },
    },
};
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    net::TcpListener,
    task::JoinSet,
    time::{Instant, Sleep, sleep, timeout_at},
};

use crate::{
    Endpoint, SETUP_TIMEOUT, SaltFilter, from_address, inbound_flow, plugin::ServerPlugin, uot,
};

const MAX_CONNECTIONS: usize = 1024;
const IDLE: Duration = Duration::from_secs(600);
const AEAD_V1_MAX_PACKET: usize = 0x3FFF;
const AEAD_V1_MAX_BATCH_FRAMES: usize = 8;
const WIRE_BUF_CAP: usize = 148 * 1024;
const WIRE_POOL_MAX: usize = 8;
const LAZY_HEADER_DELAY: Duration = Duration::from_millis(2);

thread_local! {
    static WIRE_BUF_POOL: RefCell<Vec<Box<[u8]>>> = const { RefCell::new(Vec::new()) };
}

#[inline]
fn checkout_wire_buf() -> Box<[u8]> {
    WIRE_BUF_POOL
        .with(|pool| pool.borrow_mut().pop())
        .unwrap_or_else(|| vec![0u8; WIRE_BUF_CAP].into_boxed_slice())
}

#[inline]
fn checkin_wire_buf(buf: Box<[u8]>) {
    if buf.len() == WIRE_BUF_CAP {
        let _ = WIRE_BUF_POOL.try_with(|pool| {
            let mut pool = pool.borrow_mut();
            if pool.len() < WIRE_POOL_MAX {
                pool.push(buf);
            }
        });
    }
}

struct AeadV1Stream<S> {
    inner: S,
    context: SharedContext,
    salt_filter: Option<Arc<SaltFilter>>,
    method: CipherKind,
    key: [u8; 32],
    key_len: usize,
    salt_len: usize,
    tag_len: usize,
    check_replay: bool,

    tx_cipher: Cipher,
    tx_salt: [u8; 32],
    tx_salt_sent: bool,
    tx_buf: Option<Box<[u8]>>,
    tx_pos: usize,
    tx_len: usize,
    need_tx_flush: bool,
    standalone_header_unflushed: bool,
    standalone_read_waker: Option<Waker>,
    write_waker: Option<Waker>,
    pending_header: [u8; 260],
    pending_header_len: u16,
    header_timer: Option<Pin<Box<Sleep>>>,

    rx_cipher: Option<Cipher>,
    rx_authenticated: bool,
    pending_replay_salt: Option<[u8; 32]>,
    pending_rx_err: Option<io::Error>,
    rx_buf: Option<Box<[u8]>>,
    rx_head: usize,
    rx_plain_end: usize,
    rx_tail: usize,
    rx_pending_len: Option<usize>,
    rx_eof: bool,
}

impl<S> AeadV1Stream<S> {
    #[cfg(test)]
    fn new_client(
        inner: S,
        context: SharedContext,
        method: CipherKind,
        raw_key: &[u8],
        target: &Address,
    ) -> Self {
        Self::new_client_with_filter(inner, context, None, method, raw_key, target)
    }

    fn new_client_with_filter(
        inner: S,
        context: SharedContext,
        salt_filter: Option<Arc<SaltFilter>>,
        method: CipherKind,
        raw_key: &[u8],
        target: &Address,
    ) -> Self {
        let mut hdr = [0u8; 260];
        let hdr_len = {
            let mut slice = &mut hdr[..];
            target.write_to_buf(&mut slice);
            (260 - slice.len()) as u16
        };
        let mut s = Self::new_common(inner, context, salt_filter, method, raw_key, true, false);
        s.pending_header = hdr;
        s.pending_header_len = hdr_len;
        s
    }

    fn new_server(inner: S, context: SharedContext, method: CipherKind, raw_key: &[u8]) -> Self {
        Self::new_common(inner, context, None, method, raw_key, true, true)
    }

    fn new_common(
        inner: S,
        context: SharedContext,
        salt_filter: Option<Arc<SaltFilter>>,
        method: CipherKind,
        raw_key: &[u8],
        check_replay: bool,
        is_server: bool,
    ) -> Self {
        let salt_len = method.salt_len();
        let tag_len = method.tag_len();
        let mut key = [0u8; 32];
        key[..raw_key.len()].copy_from_slice(raw_key);
        let mut tx_salt = [0u8; 32];
        if check_replay {
            if let Some(filter) = &salt_filter {
                filter.generate_unique(&mut tx_salt[..salt_len]);
            } else {
                context.generate_nonce(method, &mut tx_salt[..salt_len], true);
            }
        } else {
            context.generate_nonce(method, &mut tx_salt[..salt_len], false);
        }
        let tx_cipher = Cipher::new(method, raw_key, &tx_salt[..salt_len]);
        Self {
            inner,
            context,
            salt_filter,
            method,
            key,
            key_len: raw_key.len(),
            salt_len,
            tag_len,
            check_replay,
            tx_cipher,
            tx_salt,
            tx_salt_sent: false,
            tx_buf: None,
            tx_pos: 0,
            tx_len: 0,
            need_tx_flush: false,
            standalone_header_unflushed: false,
            standalone_read_waker: None,
            write_waker: None,
            pending_header: [0u8; 260],
            pending_header_len: 0,
            header_timer: None,
            rx_cipher: None,
            rx_authenticated: !is_server,
            pending_replay_salt: None,
            pending_rx_err: None,
            rx_buf: None,
            rx_head: 0,
            rx_plain_end: 0,
            rx_tail: 0,
            rx_pending_len: None,
            rx_eof: false,
        }
    }

    #[inline]
    fn encode_frame(
        cipher: &mut Cipher,
        tag_len: usize,
        dst: &mut [u8],
        w: &mut usize,
        a: &[u8],
        b: &[u8],
    ) {
        let plain_len = a.len() + b.len();
        debug_assert!(plain_len <= AEAD_V1_MAX_PACKET);
        dst[*w..*w + 2].copy_from_slice(&(plain_len as u16).to_be_bytes());
        cipher.encrypt_packet(&mut dst[*w..*w + 2 + tag_len]);
        *w += 2 + tag_len;
        dst[*w..*w + a.len()].copy_from_slice(a);
        dst[*w + a.len()..*w + plain_len].copy_from_slice(b);
        cipher.encrypt_packet(&mut dst[*w..*w + plain_len + tag_len]);
        *w += plain_len + tag_len;
    }

    fn take_pending_header(&mut self) -> Option<([u8; 260], usize)> {
        if self.pending_header_len == 0 {
            return None;
        }
        let len = usize::from(std::mem::take(&mut self.pending_header_len));
        self.header_timer = None;
        if let Some(w) = self.standalone_read_waker.take() {
            w.wake();
        }
        Some((self.pending_header, len))
    }

    fn queue_standalone_header(&mut self) {
        let Some((hdr, len)) = self.take_pending_header() else {
            return;
        };
        let mut out = checkout_wire_buf();
        let mut w = 0usize;
        if !self.tx_salt_sent {
            out[..self.salt_len].copy_from_slice(&self.tx_salt[..self.salt_len]);
            w += self.salt_len;
            self.tx_salt_sent = true;
        }
        Self::encode_frame(
            &mut self.tx_cipher,
            self.tag_len,
            &mut out,
            &mut w,
            &hdr[..len],
            &[],
        );
        self.tx_buf = Some(out);
        self.tx_pos = 0;
        self.tx_len = w;
        self.standalone_header_unflushed = true;
    }

    #[inline]
    fn release_rx_if_empty(&mut self) {
        if self.rx_head == self.rx_tail {
            self.rx_head = 0;
            self.rx_plain_end = 0;
            self.rx_tail = 0;
            if let Some(buf) = self.rx_buf.take() {
                checkin_wire_buf(buf);
            }
        }
    }

    #[inline]
    fn drain_buffered_plain(&mut self, out: &mut ReadBuf<'_>) {
        let Some(buf) = self.rx_buf.as_deref() else {
            return;
        };
        if self.rx_head < self.rx_plain_end {
            let avail = self.rx_plain_end - self.rx_head;
            let take = avail.min(out.remaining());
            out.put_slice(&buf[self.rx_head..self.rx_head + take]);
            self.rx_head += take;
        }
    }

    fn decode_available(&mut self, out: &mut ReadBuf<'_>) -> io::Result<()> {
        self.drain_buffered_plain(out);
        if out.remaining() == 0 {
            return Ok(());
        }
        let Some(buf) = self.rx_buf.as_deref_mut() else {
            return Ok(());
        };

        if self.rx_cipher.is_none() {
            if self.rx_tail - self.rx_head < self.salt_len {
                return Ok(());
            }
            let salt = &buf[self.rx_head..self.rx_head + self.salt_len];
            self.rx_cipher = Some(Cipher::new(self.method, &self.key[..self.key_len], salt));
            if self.check_replay {
                let mut saved = [0u8; 32];
                saved[..self.salt_len].copy_from_slice(salt);
                self.pending_replay_salt = Some(saved);
            }
            self.rx_head += self.salt_len;
            self.rx_plain_end = self.rx_head;
        }

        let len_hdr = 2 + self.tag_len;
        while out.remaining() > 0 {
            let frame_len = match self.rx_pending_len {
                Some(len) => len,
                None => {
                    if self.rx_tail - self.rx_head < len_hdr {
                        break;
                    }
                    let cipher = self.rx_cipher.as_mut().expect("rx cipher initialized");
                    if !cipher.decrypt_packet(&mut buf[self.rx_head..self.rx_head + len_hdr]) {
                        self.rx_tail = self.rx_head;
                        self.rx_pending_len = None;
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "Shadowsocks AEAD decrypt length failed",
                        ));
                    }
                    let len =
                        u16::from_be_bytes([buf[self.rx_head], buf[self.rx_head + 1]]) as usize;
                    if len > AEAD_V1_MAX_PACKET {
                        self.rx_tail = self.rx_head;
                        self.rx_pending_len = None;
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "Shadowsocks AEAD frame exceeds 0x3FFF",
                        ));
                    }
                    self.rx_head += len_hdr;
                    self.rx_plain_end = self.rx_head;
                    self.rx_pending_len = Some(len);
                    len
                }
            };

            let data_len = frame_len + self.tag_len;
            if self.rx_tail - self.rx_head < data_len {
                break;
            }
            let cipher = self.rx_cipher.as_mut().expect("rx cipher initialized");
            if !cipher.decrypt_packet(&mut buf[self.rx_head..self.rx_head + data_len]) {
                self.rx_tail = self.rx_head;
                self.rx_pending_len = None;
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "Shadowsocks AEAD decrypt data failed",
                ));
            }
            self.rx_pending_len = None;
            if let Some(salt) = self.pending_replay_salt.take() {
                let res = if let Some(filter) = &self.salt_filter {
                    filter.check_and_insert(&salt[..self.salt_len])
                } else {
                    self.context
                        .check_nonce_replay(self.method, &salt[..self.salt_len])
                };
                if let Err(err) = res {
                    self.rx_tail = self.rx_head;
                    return Err(err);
                }
            }
            self.rx_authenticated = true;

            if out.remaining() >= frame_len {
                out.put_slice(&buf[self.rx_head..self.rx_head + frame_len]);
                self.rx_head += data_len;
                self.rx_plain_end = self.rx_head;
            } else {
                let k = out.remaining();
                out.put_slice(&buf[self.rx_head..self.rx_head + k]);
                let old_head = self.rx_head;
                buf.copy_within(
                    old_head + k..old_head + frame_len,
                    old_head + k + self.tag_len,
                );
                self.rx_head = old_head + k + self.tag_len;
                self.rx_plain_end = old_head + data_len;
                break;
            }
        }
        Ok(())
    }
}

impl<S: AsyncWrite + Unpin> AeadV1Stream<S> {
    fn poll_drain_tx(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        while self.tx_pos < self.tx_len {
            let slice = &self.tx_buf.as_ref().expect("tx_buf present")[self.tx_pos..self.tx_len];
            match Pin::new(&mut self.inner).poll_write(cx, slice) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(err)) if err.kind() == io::ErrorKind::Interrupted => continue,
                Poll::Ready(Err(err)) => {
                    self.tx_pos = 0;
                    self.tx_len = 0;
                    self.need_tx_flush = false;
                    self.standalone_header_unflushed = false;
                    if let Some(buf) = self.tx_buf.take() {
                        checkin_wire_buf(buf);
                    }
                    return Poll::Ready(Err(err));
                }
                Poll::Ready(Ok(0)) => {
                    self.tx_pos = 0;
                    self.tx_len = 0;
                    self.need_tx_flush = false;
                    self.standalone_header_unflushed = false;
                    if let Some(buf) = self.tx_buf.take() {
                        checkin_wire_buf(buf);
                    }
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "Shadowsocks AEAD write zero",
                    )));
                }
                Poll::Ready(Ok(n)) => {
                    self.tx_pos += n;
                    self.need_tx_flush = true;
                }
            }
        }
        if self.tx_len > 0 {
            self.tx_pos = 0;
            self.tx_len = 0;
            if let Some(buf) = self.tx_buf.take() {
                checkin_wire_buf(buf);
            }
        }
        Poll::Ready(Ok(()))
    }

    fn poll_flush_tx(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        ready!(self.poll_drain_tx(cx))?;
        while self.need_tx_flush {
            match Pin::new(&mut self.inner).poll_flush(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(err)) if err.kind() == io::ErrorKind::Interrupted => continue,
                Poll::Ready(Err(err)) => {
                    self.need_tx_flush = false;
                    self.standalone_header_unflushed = false;
                    if let Some(w) = self.standalone_read_waker.take() {
                        w.wake();
                    }
                    return Poll::Ready(Err(err));
                }
                Poll::Ready(Ok(())) => {
                    self.need_tx_flush = false;
                }
            }
        }
        self.standalone_header_unflushed = false;
        if let Some(w) = self.standalone_read_waker.take() {
            w.wake();
        }
        Poll::Ready(Ok(()))
    }
}

impl<S> Drop for AeadV1Stream<S> {
    fn drop(&mut self) {
        if let Some(buf) = self.tx_buf.take() {
            checkin_wire_buf(buf);
        }
        if let Some(buf) = self.rx_buf.take() {
            checkin_wire_buf(buf);
        }
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncRead for AeadV1Stream<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        out: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if out.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }

        let before = out.filled().len();
        this.drain_buffered_plain(out);
        if out.remaining() == 0 {
            this.release_rx_if_empty();
            return Poll::Ready(Ok(()));
        }
        if this.pending_rx_err.is_some() {
            if out.filled().len() > before {
                this.release_rx_if_empty();
                return Poll::Ready(Ok(()));
            }
            let err = this.pending_rx_err.take().unwrap();
            this.release_rx_if_empty();
            return Poll::Ready(Err(err));
        }

        if this.pending_header_len > 0 {
            let timer = this
                .header_timer
                .get_or_insert_with(|| Box::pin(sleep(LAZY_HEADER_DELAY)));
            match timer.as_mut().poll(cx) {
                Poll::Pending => {
                    this.standalone_read_waker = Some(cx.waker().clone());
                    return if out.filled().len() > before {
                        Poll::Ready(Ok(()))
                    } else {
                        Poll::Pending
                    };
                }
                Poll::Ready(()) => {
                    this.header_timer = None;
                    if this.tx_pos < this.tx_len {
                        let sent = this.poll_drain_tx(cx);
                        this.wake_writer();
                        match sent {
                            Poll::Pending => {
                                this.standalone_read_waker = Some(cx.waker().clone());
                                return if out.filled().len() > before {
                                    Poll::Ready(Ok(()))
                                } else {
                                    Poll::Pending
                                };
                            }
                            Poll::Ready(Err(err)) => {
                                if out.filled().len() > before {
                                    this.pending_rx_err = Some(err);
                                    return Poll::Ready(Ok(()));
                                }
                                return Poll::Ready(Err(err));
                            }
                            Poll::Ready(Ok(())) => {}
                        }
                    }
                    this.queue_standalone_header();
                }
            }
        }

        if this.standalone_header_unflushed {
            let sent = this.poll_flush_tx(cx);
            this.wake_writer();
            match sent {
                Poll::Pending => {
                    this.standalone_read_waker = Some(cx.waker().clone());
                    return if out.filled().len() > before {
                        Poll::Ready(Ok(()))
                    } else {
                        Poll::Pending
                    };
                }
                Poll::Ready(Err(err)) => {
                    if out.filled().len() > before {
                        this.pending_rx_err = Some(err);
                        return Poll::Ready(Ok(()));
                    }
                    return Poll::Ready(Err(err));
                }
                Poll::Ready(Ok(())) => {}
            }
        }

        if let Err(err) = this.decode_available(out) {
            this.release_rx_if_empty();
            if out.filled().len() > before {
                this.pending_rx_err = Some(err);
                return Poll::Ready(Ok(()));
            }
            return Poll::Ready(Err(err));
        }
        if out.remaining() == 0 {
            this.release_rx_if_empty();
            return Poll::Ready(Ok(()));
        }

        while !this.rx_eof {
            if out.filled().len() > before && out.remaining() < AEAD_V1_MAX_PACKET {
                break;
            }

            let unread = this.rx_tail - this.rx_head;
            let buf_cap = {
                let buf = this.rx_buf.get_or_insert_with(checkout_wire_buf);
                if unread == 0 {
                    this.rx_head = 0;
                    this.rx_plain_end = 0;
                    this.rx_tail = 0;
                } else if this.rx_head > 0 && buf.len() - this.rx_tail < AEAD_V1_MAX_PACKET + 64 {
                    buf.copy_within(this.rx_head..this.rx_tail, 0);
                    this.rx_head = 0;
                    this.rx_plain_end = 0;
                    this.rx_tail = unread;
                }
                buf.len()
            };

            let max_read = if this.rx_authenticated {
                buf_cap - this.rx_tail
            } else {
                let target_unread = match (this.rx_cipher.is_some(), this.rx_pending_len) {
                    (false, _) => this.salt_len + 2 + this.tag_len,
                    (true, None) => 2 + this.tag_len,
                    (true, Some(frame_len)) => frame_len + this.tag_len,
                };
                target_unread
                    .saturating_sub(this.rx_tail - this.rx_head)
                    .min(buf_cap - this.rx_tail)
            };
            if max_read == 0 {
                break;
            }

            let poll_res = {
                let buf = this.rx_buf.as_deref_mut().expect("rx_buf present");
                let mut rbuf = ReadBuf::new(&mut buf[this.rx_tail..this.rx_tail + max_read]);
                Pin::new(&mut this.inner)
                    .poll_read(cx, &mut rbuf)
                    .map(|r| r.map(|()| rbuf.filled().len()))
            };

            match poll_res {
                Poll::Pending => {
                    this.release_rx_if_empty();
                    return if out.filled().len() > before {
                        Poll::Ready(Ok(()))
                    } else {
                        Poll::Pending
                    };
                }
                Poll::Ready(Err(err)) if err.kind() == io::ErrorKind::Interrupted => continue,
                Poll::Ready(Err(err)) => {
                    if out.filled().len() > before {
                        this.pending_rx_err = Some(err);
                        break;
                    }
                    this.release_rx_if_empty();
                    return Poll::Ready(Err(err));
                }
                Poll::Ready(Ok(n)) => {
                    if n == 0 {
                        this.rx_eof = true;
                        break;
                    }
                    let filled_all = n == max_read;
                    this.rx_tail += n;
                    if let Err(err) = this.decode_available(out) {
                        if out.filled().len() > before {
                            this.pending_rx_err = Some(err);
                            break;
                        }
                        this.release_rx_if_empty();
                        return Poll::Ready(Err(err));
                    }
                    // Part of a frame is not the end: the next read registers the waker.
                    if out.remaining() == 0 || (!filled_all && out.filled().len() > before) {
                        break;
                    }
                }
            }
        }

        this.release_rx_if_empty();
        if out.filled().len() > before {
            return Poll::Ready(Ok(()));
        }
        if let Some(err) = this.pending_rx_err.take() {
            return Poll::Ready(Err(err));
        }
        if this.rx_pending_len.is_some() || this.rx_tail > this.rx_head {
            this.rx_head = 0;
            this.rx_plain_end = 0;
            this.rx_tail = 0;
            this.rx_pending_len = None;
            this.release_rx_if_empty();
            return Poll::Ready(Err(io::Error::from(io::ErrorKind::UnexpectedEof)));
        }
        Poll::Ready(Ok(()))
    }
}

impl<S: AsyncWrite + Unpin> AeadV1Stream<S> {
    fn write_part(&mut self, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let this = self;

        if this.tx_pos < this.tx_len {
            ready!(this.poll_drain_tx(cx))?;
        }

        let to_consume = buf.len().min(AEAD_V1_MAX_PACKET * AEAD_V1_MAX_BATCH_FRAMES);
        let mut out = checkout_wire_buf();
        let mut w = 0usize;
        if !this.tx_salt_sent {
            out[..this.salt_len].copy_from_slice(&this.tx_salt[..this.salt_len]);
            w += this.salt_len;
            this.tx_salt_sent = true;
        }
        let mut consumed = 0usize;
        if let Some((hdr, hdr_len)) = this.take_pending_header() {
            let first_take = to_consume.min(AEAD_V1_MAX_PACKET - hdr_len);
            Self::encode_frame(
                &mut this.tx_cipher,
                this.tag_len,
                &mut out,
                &mut w,
                &hdr[..hdr_len],
                &buf[..first_take],
            );
            consumed += first_take;
        }
        while consumed < to_consume {
            let chunk_len = (to_consume - consumed).min(AEAD_V1_MAX_PACKET);
            Self::encode_frame(
                &mut this.tx_cipher,
                this.tag_len,
                &mut out,
                &mut w,
                &buf[consumed..consumed + chunk_len],
                &[],
            );
            consumed += chunk_len;
        }
        this.tx_buf = Some(out);
        this.tx_pos = 0;
        this.tx_len = w;

        match this.poll_drain_tx(cx) {
            Poll::Ready(Err(err)) => Poll::Ready(Err(err)),
            Poll::Ready(Ok(())) | Poll::Pending => Poll::Ready(Ok(consumed)),
        }
    }

    fn flush_part(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self;
        if this.tx_pos < this.tx_len {
            ready!(this.poll_drain_tx(cx))?;
        }
        if this.pending_header_len > 0 {
            this.queue_standalone_header();
        }
        this.poll_flush_tx(cx)
    }

    fn shutdown_part(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self;
        ready!(this.flush_part(cx))?;
        Pin::new(&mut this.inner).poll_shutdown(cx)
    }
    // The transport keeps one write waker, and both halves drive the same write.
    fn wake_writer(&mut self) {
        if let Some(w) = self.write_waker.take() {
            w.wake();
        }
    }

    fn after_write<T>(&mut self, cx: &Context<'_>, res: Poll<T>) -> Poll<T> {
        if res.is_pending() {
            self.write_waker = Some(cx.waker().clone());
        } else {
            self.write_waker = None;
            if let Some(w) = self.standalone_read_waker.take() {
                w.wake();
            }
        }
        res
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for AeadV1Stream<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        let res = this.write_part(cx, buf);
        this.after_write(cx, res)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let res = this.flush_part(cx);
        this.after_write(cx, res)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let res = this.shutdown_part(cx);
        this.after_write(cx, res)
    }
}

fn aead_2022_header_len(method: CipherKind, stream_ty: StreamType) -> Option<usize> {
    if !method.is_aead_2022() {
        return None;
    }
    let salt_len = method.salt_len();
    let request_salt_len = match stream_ty {
        StreamType::Client => salt_len,
        StreamType::Server => 0,
    };
    Some(salt_len + 1 + 8 + request_salt_len + 2 + method.tag_len())
}

fn wrap_header_buffer(stream: Stream, method: CipherKind, stream_ty: StreamType) -> Stream {
    match aead_2022_header_len(method, stream_ty) {
        Some(required) => Box::new(HeaderBufferingStream::new(stream, required)),
        None => stream,
    }
}

enum HeaderBufferState {
    Accumulating { required: usize, buf: Vec<u8> },
    Draining { buf: Vec<u8>, pos: usize },
    Passthrough,
}

// shadowsocks 1.24's AEAD-2022 DecryptedReader::poll_read_header reads the fixed
// header in a single poll_read and returns HeaderTooShort on TCP fragmentation.
// Accumulate the first `required` bytes once, then pass through directly.
struct HeaderBufferingStream<S> {
    inner: S,
    state: HeaderBufferState,
}

impl<S> HeaderBufferingStream<S> {
    fn new(inner: S, required: usize) -> Self {
        let state = if required == 0 {
            HeaderBufferState::Passthrough
        } else {
            HeaderBufferState::Accumulating {
                required,
                buf: Vec::with_capacity(required),
            }
        };
        Self { inner, state }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for HeaderBufferingStream<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        out: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if out.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        match &mut this.state {
            HeaderBufferState::Passthrough => Pin::new(&mut this.inner).poll_read(cx, out),
            HeaderBufferState::Draining { buf, pos } => {
                let avail = &buf[*pos..];
                let n = avail.len().min(out.remaining());
                out.put_slice(&avail[..n]);
                *pos += n;
                if *pos == buf.len() {
                    this.state = HeaderBufferState::Passthrough;
                }
                Poll::Ready(Ok(()))
            }
            HeaderBufferState::Accumulating { required, buf } => {
                let required = *required;
                while buf.len() < required {
                    let start = buf.len();
                    buf.resize(required, 0);
                    let mut tmp = ReadBuf::new(&mut buf[start..required]);
                    match Pin::new(&mut this.inner).poll_read(cx, &mut tmp) {
                        Poll::Pending => {
                            buf.truncate(start);
                            return Poll::Pending;
                        }
                        Poll::Ready(Err(err)) => {
                            buf.truncate(start);
                            return Poll::Ready(Err(err));
                        }
                        Poll::Ready(Ok(())) => {
                            let n = tmp.filled().len();
                            buf.truncate(start + n);
                            if n == 0 {
                                break;
                            }
                        }
                    }
                }
                if buf.is_empty() {
                    this.state = HeaderBufferState::Passthrough;
                    return Poll::Ready(Ok(()));
                }
                let n = buf.len().min(out.remaining());
                out.put_slice(&buf[..n]);
                if n == buf.len() {
                    this.state = HeaderBufferState::Passthrough;
                } else {
                    let buf = std::mem::take(buf);
                    this.state = HeaderBufferState::Draining { buf, pos: n };
                }
                Poll::Ready(Ok(()))
            }
        }
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for HeaderBufferingStream<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().inner).poll_write(cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
}

#[allow(clippy::large_enum_variant)]
pub(super) enum SsListener {
    Tcp(TcpListener),
    Adtp(calibox_adtp::Listener),
}

async fn handle_server_stream(
    transport: Stream,
    source: std::net::SocketAddr,
    name: String,
    endpoint: Arc<Endpoint>,
    udp_enabled: bool,
    handler: Arc<dyn Handler>,
    deadline: Instant,
) -> Result<()> {
    if let Some((custom_kind, master_key)) = endpoint.custom_cipher {
        let (client, target) = timeout_at(
            deadline,
            crate::custom_cipher::CustomTcpStream::accept_server(
                transport,
                endpoint.context.clone(),
                custom_kind,
                master_key,
            ),
        )
        .await??;
        let target = from_address(&target);
        if let Some(uot_version) = uot::magic_version(&target) {
            ensure!(udp_enabled, "Shadowsocks UDP disabled");
            return uot::serve_stream(client, uot_version, &name, source, handler).await;
        }
        let flow = inbound_flow(&name, source, target)?;
        let (upstream, close) = timeout_at(deadline, handler.open_tcp(flow)).await??;
        let max_chunk = client.max_chunk();
        return close
            .run_until_cancelled(relay(client, max_chunk, upstream))
            .await
            .unwrap_or(Ok(()));
    }
    let method = endpoint.config.method();
    if method.is_aead() && !method.is_aead_2022() {
        let mut client = AeadV1Stream::new_server(
            transport,
            endpoint.context.clone(),
            method,
            endpoint.config.key(),
        );
        let target = from_address(&timeout_at(deadline, Address::read_from(&mut client)).await??);
        if let Some(uot_version) = uot::magic_version(&target) {
            ensure!(udp_enabled, "Shadowsocks UDP disabled");
            return uot::serve_stream(client, uot_version, &name, source, handler).await;
        }
        let flow = inbound_flow(&name, source, target)?;
        let (upstream, close) = timeout_at(deadline, handler.open_tcp(flow)).await??;
        return close
            .run_until_cancelled(relay(client, AEAD_V1_MAX_PACKET, upstream))
            .await
            .unwrap_or(Ok(()));
    }
    let transport = wrap_header_buffer(transport, method, StreamType::Server);
    let mut client = ProxyServerStream::from_stream(
        endpoint.context.clone(),
        transport,
        method,
        endpoint.config.key(),
    );
    let target = from_address(&timeout_at(deadline, client.handshake()).await??);
    if let Some(uot_version) = uot::magic_version(&target) {
        ensure!(udp_enabled, "Shadowsocks UDP disabled");
        return uot::serve_stream(client, uot_version, &name, source, handler).await;
    }
    let flow = inbound_flow(&name, source, target)?;
    let (upstream, close) = timeout_at(deadline, handler.open_tcp(flow)).await??;
    let server_stream = ServerStream::new(client, method);
    let max_chunk = server_stream.max_chunk;
    close
        .run_until_cancelled(relay(server_stream, max_chunk, upstream))
        .await
        .unwrap_or(Ok(()))
}

pub(super) async fn serve(
    listener: SsListener,
    name: &str,
    endpoint: Arc<Endpoint>,
    plugin: ServerPlugin,
    udp_enabled: bool,
    handler: Arc<dyn Handler>,
) -> Result<()> {
    match listener {
        SsListener::Tcp(listener) => {
            let mut tasks = JoinSet::new();
            loop {
                tokio::select! {
                    Some(_) = tasks.join_next(), if !tasks.is_empty() => {}
                    accepted = calibox_transport::net::accept(&listener), if tasks.len() < MAX_CONNECTIONS => {
                        let (socket, source) = accepted?;
                        if let Some(congestion) = &endpoint.options.congestion {
                            congestion.apply(&socket);
                        }
                        let endpoint = endpoint.clone();
                        let plugin = plugin.clone();
                        let handler = calibox_transport::Tagged::accepted(&handler, &socket);
                        let name = name.to_owned();
                        tasks.spawn(async move {
                            let deadline = Instant::now() + SETUP_TIMEOUT;
                            let transport = timeout_at(deadline, plugin.accept(socket)).await??;
                            handle_server_stream(
                                transport,
                                source,
                                name,
                                endpoint,
                                udp_enabled,
                                handler,
                                deadline,
                            )
                            .await
                        });
                    }
                }
            }
        }
        SsListener::Adtp(listener) => {
            let mut tasks = JoinSet::new();
            let mut streams = Streams::new(listener);
            if udp_enabled {
                let (endpoint, handler) = (endpoint.clone(), handler.clone());
                let name = name.to_owned();
                streams = streams.with_datagrams(move |connection, peer| {
                    let (endpoint, handler) = (endpoint.clone(), handler.clone());
                    crate::udp::serve_adtp(connection, peer, name.clone(), endpoint, handler)
                });
            }
            loop {
                tokio::select! {
                    Some(_) = tasks.join_next(), if !tasks.is_empty() => {}
                    accepted = streams.next(), if tasks.len() < MAX_CONNECTIONS => {
                        let (stream, source) = accepted?;
                        let endpoint = endpoint.clone();
                        let handler = handler.clone();
                        let name = name.to_owned();
                        tasks.spawn(async move {
                            let deadline = Instant::now() + SETUP_TIMEOUT;
                            handle_server_stream(
                                Box::new(stream),
                                source,
                                name,
                                endpoint,
                                udp_enabled,
                                handler,
                                deadline,
                            )
                            .await
                        });
                    }
                }
            }
        }
    }
}

fn max_write_chunk(method: CipherKind) -> usize {
    if method.is_aead_2022() {
        65535
    } else if method.is_aead() {
        16383
    } else {
        usize::MAX
    }
}

// shadowsocks's EncryptedWriter caches the plaintext length implicitly via ciphertext length
// while in `Writing` state and returns `Ok(buf.len())` on completion. If `AsyncWrite` caller
// tops up `buf` after `Poll::Pending` (as `tokio::io::copy_bidirectional`'s CopyBuffer does),
// returning `buf.len()` drops `new_len - old_len` bytes. Pinning the in-flight slice length
// guarantees the second poll presents the exact same byte count.
fn poll_write_pinned<F>(
    in_flight: &mut Option<usize>,
    max_chunk: usize,
    buf: &[u8],
    write_fn: F,
) -> Poll<io::Result<usize>>
where
    F: FnOnce(&[u8]) -> Poll<io::Result<usize>>,
{
    if buf.is_empty() {
        return Poll::Ready(Ok(0));
    }
    let n = match *in_flight {
        Some(prev) => {
            if buf.len() < prev {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "Shadowsocks AsyncWrite retry buffer shrank",
                )));
            }
            prev
        }
        None => buf.len().min(max_chunk),
    };
    match write_fn(&buf[..n]) {
        Poll::Pending => {
            *in_flight = Some(n);
            Poll::Pending
        }
        Poll::Ready(Err(err)) if err.kind() == io::ErrorKind::Interrupted => {
            // EncryptedWriter remains in `Writing` state on EINTR; keep the in-flight
            // slice length pinned so retries (e.g. CopyBuffer's EINTR loop) do not
            // report a larger topped-up length and drop trailing bytes.
            *in_flight = Some(n);
            Poll::Ready(Err(err))
        }
        Poll::Ready(res) => {
            *in_flight = None;
            Poll::Ready(res)
        }
    }
}

struct ServerStream {
    stream: ProxyServerStream<Stream>,
    in_flight_writing: bool,
    max_chunk: usize,
}

impl ServerStream {
    fn new(stream: ProxyServerStream<Stream>, method: CipherKind) -> Self {
        Self {
            stream,
            in_flight_writing: false,
            max_chunk: max_write_chunk(method),
        }
    }

    fn poll_drain_writing(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if !self.in_flight_writing {
            return Poll::Ready(Ok(()));
        }
        loop {
            match Pin::new(&mut self.stream).poll_write(cx, &[]) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(err)) if err.kind() == io::ErrorKind::Interrupted => continue,
                Poll::Ready(Err(err)) => {
                    self.in_flight_writing = false;
                    return Poll::Ready(Err(err));
                }
                Poll::Ready(Ok(_)) => {
                    self.in_flight_writing = false;
                    return Poll::Ready(Ok(()));
                }
            }
        }
    }
}

impl AsyncRead for ServerStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_read(cx, buf)
    }
}

impl AsyncWrite for ServerStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let this = &mut *self;
        ready!(this.poll_drain_writing(cx))?;
        let chunk_len = buf.len().min(this.max_chunk);
        match Pin::new(&mut this.stream).poll_write(cx, &buf[..chunk_len]) {
            Poll::Ready(Ok(_)) => Poll::Ready(Ok(chunk_len)),
            Poll::Pending => {
                this.in_flight_writing = true;
                Poll::Ready(Ok(chunk_len))
            }
            Poll::Ready(Err(err)) if err.kind() == io::ErrorKind::Interrupted => {
                this.in_flight_writing = true;
                Poll::Ready(Ok(chunk_len))
            }
            Poll::Ready(Err(err)) => Poll::Ready(Err(err)),
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = &mut *self;
        ready!(this.poll_drain_writing(cx))?;
        Pin::new(&mut this.stream).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = &mut *self;
        ready!(Pin::new(&mut *this).poll_flush(cx))?;
        Pin::new(&mut this.stream).poll_shutdown(cx)
    }
}

struct ActivityStream<S> {
    inner: S,
    seq: Arc<AtomicU64>,
}

impl<S: AsyncRead + Unpin> AsyncRead for ActivityStream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let before = buf.filled().len();
        let res = ready!(Pin::new(&mut self.inner).poll_read(cx, buf));
        if res.is_ok() && buf.filled().len() > before {
            self.seq.fetch_add(1, Ordering::Relaxed);
        }
        Poll::Ready(res)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for ActivityStream<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let res = ready!(Pin::new(&mut self.inner).poll_write(cx, buf));
        if let Ok(n) = res
            && n > 0
        {
            self.seq.fetch_add(1, Ordering::Relaxed);
        }
        Poll::Ready(res)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

// One idle timer for both directions without per-chunk timer mutations or BiLock splits.
async fn relay<C: AsyncRead + AsyncWrite + Unpin>(
    client: C,
    max_chunk: usize,
    upstream: Stream,
) -> Result<()> {
    let buf_size = match max_chunk {
        65535 | 16383 => calibox_transport::relay::DEFAULT_RELAY_BUF,
        _ => 65536,
    };
    let activity = Arc::new(AtomicU64::new(0));
    let mut tracked_client = ActivityStream {
        inner: client,
        seq: activity.clone(),
    };
    let mut tracked_upstream = ActivityStream {
        inner: upstream,
        seq: activity.clone(),
    };
    let check_period = Duration::from_secs(30);
    let max_idle_ticks = (IDLE.as_secs() / check_period.as_secs()).max(1);
    let idle = async {
        let mut tick = tokio::time::interval(check_period);
        tick.tick().await;
        let mut last = activity.load(Ordering::Relaxed);
        let mut idle_ticks = 0u64;
        loop {
            tick.tick().await;
            let current = activity.load(Ordering::Relaxed);
            if current != last {
                last = current;
                idle_ticks = 0;
            } else {
                idle_ticks += 1;
                if idle_ticks >= max_idle_ticks {
                    bail!("Shadowsocks TCP idle timeout");
                }
            }
        }
    };
    tokio::select! {
        result = calibox_transport::relay::copy_bidirectional_with_sizes(&mut tracked_client, &mut tracked_upstream, buf_size, buf_size) => {
            result?;
            Ok(())
        }
        result = idle => result,
    }
}

pub(super) async fn connect(endpoint: &Endpoint, target: Address) -> Result<Stream> {
    let config = &endpoint.config;
    let addr = config.addr();
    let mut early = None;
    let socket: Stream = if let Some(adtp) = &endpoint.adtp {
        let stream = adtp.stream().await?;
        early = Some(stream.early_gate());
        Box::new(stream)
    } else {
        endpoint
            .client_plugin
            .dial(
                addr.host().as_str(),
                addr.port(),
                &endpoint.upstream,
                &endpoint.options,
            )
            .await?
    };
    if let Some((custom_kind, master_key)) = endpoint.custom_cipher {
        let client = crate::custom_cipher::CustomTcpStream::connect_client(
            socket,
            endpoint.context.clone(),
            endpoint.client_replay.clone(),
            custom_kind,
            master_key,
            target,
        )
        .await?;
        return Ok(watch_early(client, early));
    }
    let method = config.method();
    if method.is_aead() && !method.is_aead_2022() {
        let client = AeadV1Stream::new_client_with_filter(
            socket,
            endpoint.context.clone(),
            endpoint.client_replay.clone(),
            method,
            config.key(),
            &target,
        );
        return Ok(watch_early(client, early));
    }
    let socket = wrap_header_buffer(socket, method, StreamType::Client);
    let stream = CryptoStream::from_stream_with_identity(
        &endpoint.context,
        socket,
        StreamType::Client,
        method,
        config.key(),
        config.identity_keys(),
        None,
    );
    let client = ClientStream {
        stream,
        context: endpoint.context.clone(),
        in_flight: None,
        max_chunk: max_write_chunk(method),
        salt_verified: !method.is_aead_2022(),
        pending_rx_err: None,
    };
    Ok(watch_early(
        LazySs2022Stream::new(client, target, method.is_aead_2022()),
        early,
    ))
}

struct LazySs2022Stream {
    inner: ClientStream,
    in_flight_writing: bool,
    standalone_header_unflushed: bool,
    standalone_read_waker: Option<Waker>,
    write_waker: Option<Waker>,
    pending_target: Option<Address>,
    is_2022: bool,
    header_timer: Option<Pin<Box<Sleep>>>,
}

impl LazySs2022Stream {
    fn new(inner: ClientStream, target: Address, is_2022: bool) -> Self {
        Self {
            inner,
            in_flight_writing: false,
            standalone_header_unflushed: false,
            standalone_read_waker: None,
            write_waker: None,
            pending_target: Some(target),
            is_2022,
            header_timer: None,
        }
    }

    fn build_standalone_header(&mut self) -> Option<Vec<u8>> {
        let target = self.pending_target.take()?;
        self.header_timer = None;
        let mut header = Vec::with_capacity(target.serialized_len() + 2 + 900);
        target.write_to_buf(&mut header);
        if self.is_2022 {
            let mut rng = rand::rng();
            let len: u16 = rng.random_range(1..=900);
            header.extend_from_slice(&len.to_be_bytes());
            let start = header.len();
            header.resize(start + usize::from(len), 0);
            rng.fill(&mut header[start..]);
        }
        Some(header)
    }

    fn poll_drain_writing(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        if !self.in_flight_writing {
            return Poll::Ready(Ok(()));
        }
        loop {
            match Pin::new(&mut self.inner.stream)
                .poll_write_encrypted(cx, &[])
                .map_err(io::Error::from)
            {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(err)) if err.kind() == io::ErrorKind::Interrupted => continue,
                Poll::Ready(Err(err)) => {
                    self.in_flight_writing = false;
                    self.standalone_header_unflushed = false;
                    return Poll::Ready(Err(err));
                }
                Poll::Ready(Ok(_)) => {
                    self.in_flight_writing = false;
                    return Poll::Ready(Ok(()));
                }
            }
        }
    }

    fn start_encrypted_frame(
        &mut self,
        cx: &mut Context<'_>,
        frame: &[u8],
    ) -> Poll<io::Result<()>> {
        match Pin::new(&mut self.inner.stream)
            .poll_write_encrypted(cx, frame)
            .map_err(io::Error::from)
        {
            Poll::Ready(Ok(_)) => {
                self.in_flight_writing = false;
                Poll::Ready(Ok(()))
            }
            Poll::Pending => {
                self.in_flight_writing = true;
                Poll::Pending
            }
            Poll::Ready(Err(err)) if err.kind() == io::ErrorKind::Interrupted => {
                self.in_flight_writing = true;
                cx.waker().wake_by_ref();
                Poll::Pending
            }
            Poll::Ready(Err(err)) => {
                self.in_flight_writing = false;
                self.standalone_header_unflushed = false;
                Poll::Ready(Err(err))
            }
        }
    }

    fn poll_flush_standalone(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        ready!(self.poll_drain_writing(cx))?;
        loop {
            match self.inner.stream.poll_flush(cx).map_err(io::Error::from) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(err)) if err.kind() == io::ErrorKind::Interrupted => continue,
                Poll::Ready(Err(err)) => {
                    self.standalone_header_unflushed = false;
                    if let Some(w) = self.standalone_read_waker.take() {
                        w.wake();
                    }
                    return Poll::Ready(Err(err));
                }
                Poll::Ready(Ok(())) => {
                    self.standalone_header_unflushed = false;
                    if let Some(w) = self.standalone_read_waker.take() {
                        w.wake();
                    }
                    return Poll::Ready(Ok(()));
                }
            }
        }
    }
}

impl AsyncRead for LazySs2022Stream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if this.pending_target.is_some() {
            let timer = this
                .header_timer
                .get_or_insert_with(|| Box::pin(sleep(LAZY_HEADER_DELAY)));
            match timer.as_mut().poll(cx) {
                Poll::Pending => {
                    this.standalone_read_waker = Some(cx.waker().clone());
                    return Poll::Pending;
                }
                Poll::Ready(()) => {
                    this.header_timer = None;
                    let sent = this.poll_drain_writing(cx);
                    this.wake_writer();
                    if sent?.is_pending() {
                        this.standalone_read_waker = Some(cx.waker().clone());
                        return Poll::Pending;
                    }
                    if let Some(header) = this.build_standalone_header() {
                        this.standalone_header_unflushed = true;
                        let sent = this.start_encrypted_frame(cx, &header);
                        this.wake_writer();
                        if sent?.is_pending() {
                            this.standalone_read_waker = Some(cx.waker().clone());
                            return Poll::Pending;
                        }
                    }
                }
            }
        }

        if this.standalone_header_unflushed {
            let sent = this.poll_flush_standalone(cx);
            this.wake_writer();
            if sent?.is_pending() {
                this.standalone_read_waker = Some(cx.waker().clone());
                return Poll::Pending;
            }
        }

        Pin::new(&mut this.inner).poll_read(cx, buf)
    }
}

impl LazySs2022Stream {
    fn write_part(&mut self, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let this = self;
        ready!(this.poll_drain_writing(cx))?;

        let (consumed, start_res) = if let Some(target) = this.pending_target.take() {
            this.header_timer = None;
            if let Some(w) = this.standalone_read_waker.take() {
                w.wake();
            }
            let pad_field = if this.is_2022 { 2 } else { 0 };
            let hdr_len = target.serialized_len() + pad_field;
            let take = buf.len().min(this.inner.max_chunk.saturating_sub(hdr_len));
            let mut frame = Vec::with_capacity(hdr_len + take);
            target.write_to_buf(&mut frame);
            if this.is_2022 {
                frame.extend_from_slice(&0u16.to_be_bytes());
            }
            frame.extend_from_slice(&buf[..take]);
            (take, this.start_encrypted_frame(cx, &frame))
        } else {
            let take = buf.len().min(this.inner.max_chunk);
            (take, this.start_encrypted_frame(cx, &buf[..take]))
        };

        match start_res {
            Poll::Ready(Ok(())) | Poll::Pending => Poll::Ready(Ok(consumed)),
            Poll::Ready(Err(err)) => Poll::Ready(Err(err)),
        }
    }

    fn flush_part(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self;
        ready!(this.poll_drain_writing(cx))?;
        if let Some(header) = this.build_standalone_header() {
            this.standalone_header_unflushed = true;
            ready!(this.start_encrypted_frame(cx, &header))?;
        }
        this.poll_flush_standalone(cx)
    }

    fn shutdown_part(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self;
        ready!(this.flush_part(cx))?;
        this.inner.stream.poll_shutdown(cx).map_err(io::Error::from)
    }
    // The transport keeps one write waker, and both halves drive the same write.
    fn wake_writer(&mut self) {
        if let Some(w) = self.write_waker.take() {
            w.wake();
        }
    }

    fn after_write<T>(&mut self, cx: &Context<'_>, res: Poll<T>) -> Poll<T> {
        if res.is_pending() {
            self.write_waker = Some(cx.waker().clone());
        } else {
            self.write_waker = None;
            if let Some(w) = self.standalone_read_waker.take() {
                w.wake();
            }
        }
        res
    }
}

impl AsyncWrite for LazySs2022Stream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        let res = this.write_part(cx, buf);
        this.after_write(cx, res)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let res = this.flush_part(cx);
        this.after_write(cx, res)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let res = this.shutdown_part(cx);
        this.after_write(cx, res)
    }
}

fn watch_early<S>(stream: S, gate: Option<calibox_adtp::EarlyGate>) -> Stream
where
    S: AsyncRead + AsyncWrite + Send + Unpin + 'static,
{
    match gate {
        Some(gate) => Box::new(gate.watch(stream)),
        None => Box::new(stream),
    }
}

struct ClientStream {
    stream: CryptoStream<Stream>,
    context: SharedContext,
    in_flight: Option<usize>,
    max_chunk: usize,
    salt_verified: bool,
    pending_rx_err: Option<io::Error>,
}

impl AsyncRead for ClientStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        if let Some(err) = this.pending_rx_err.take() {
            return Poll::Ready(Err(err));
        }
        let start = buf.filled().len();
        while buf.remaining() > 0 {
            let before = buf.filled().len();
            match Pin::new(&mut this.stream).poll_read_decrypted(cx, &this.context, buf) {
                Poll::Pending => {
                    return if buf.filled().len() > start {
                        Poll::Ready(Ok(()))
                    } else {
                        Poll::Pending
                    };
                }
                Poll::Ready(Err(err)) => {
                    let io_err: io::Error = err.into();
                    if buf.filled().len() > start {
                        this.pending_rx_err = Some(io_err);
                        return Poll::Ready(Ok(()));
                    }
                    return Poll::Ready(Err(io_err));
                }
                Poll::Ready(Ok(())) => {
                    if !this.salt_verified
                        && let Some(received) = this.stream.received_request_nonce()
                    {
                        if received != this.stream.sent_nonce() {
                            buf.set_filled(start);
                            return Poll::Ready(Err(io::Error::new(
                                io::ErrorKind::InvalidData,
                                "SS2022 response salt mismatch",
                            )));
                        }
                        this.salt_verified = true;
                    }
                    if buf.filled().len() == before {
                        break;
                    }
                }
            }
        }
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for ClientStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = &mut *self;
        let max_chunk = this.max_chunk;
        let stream = &mut this.stream;
        poll_write_pinned(&mut this.in_flight, max_chunk, buf, |slice| {
            Pin::new(&mut *stream)
                .poll_write_encrypted(cx, slice)
                .map_err(Into::into)
        })
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.stream.poll_flush(cx).map_err(Into::into)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.stream.poll_shutdown(cx).map_err(Into::into)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use shadowsocks::context::Context as SsContext;
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        time::timeout,
    };

    struct FragmentedStream<S> {
        inner: S,
        max_chunk: usize,
        yield_next: bool,
    }

    impl<S> FragmentedStream<S> {
        fn new(inner: S, max_chunk: usize) -> Self {
            Self {
                inner,
                max_chunk,
                yield_next: false,
            }
        }
    }

    impl<S: AsyncRead + Unpin> AsyncRead for FragmentedStream<S> {
        fn poll_read(
            self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            let this = self.get_mut();
            if this.yield_next {
                this.yield_next = false;
                cx.waker().wake_by_ref();
                return Poll::Pending;
            }
            let limit = buf.remaining().min(this.max_chunk);
            if limit == 0 {
                return Poll::Ready(Ok(()));
            }
            let mut slice = vec![0u8; limit];
            let mut tmp = ReadBuf::new(&mut slice);
            ready!(Pin::new(&mut this.inner).poll_read(cx, &mut tmp))?;
            let filled = tmp.filled();
            if !filled.is_empty() {
                buf.put_slice(filled);
                this.yield_next = true;
            }
            Poll::Ready(Ok(()))
        }
    }

    impl<S: AsyncWrite + Unpin> AsyncWrite for FragmentedStream<S> {
        fn poll_write(
            self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            Pin::new(&mut self.get_mut().inner).poll_write(cx, buf)
        }

        fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Pin::new(&mut self.get_mut().inner).poll_flush(cx)
        }

        fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
        }
    }

    #[tokio::test]
    async fn ss2022_header_buffering_handles_1byte_fragmented_handshake_and_data() {
        assert_eq!(
            aead_2022_header_len(CipherKind::AEAD2022_BLAKE3_AES_128_GCM, StreamType::Server),
            Some(43)
        );
        assert_eq!(
            aead_2022_header_len(CipherKind::AEAD2022_BLAKE3_AES_128_GCM, StreamType::Client),
            Some(59)
        );
        assert_eq!(
            aead_2022_header_len(CipherKind::AEAD2022_BLAKE3_AES_256_GCM, StreamType::Server),
            Some(59)
        );
        assert_eq!(
            aead_2022_header_len(CipherKind::AEAD2022_BLAKE3_AES_256_GCM, StreamType::Client),
            Some(91)
        );
        assert_eq!(
            aead_2022_header_len(
                CipherKind::AEAD2022_BLAKE3_CHACHA20_POLY1305,
                StreamType::Server
            ),
            Some(59)
        );
        assert_eq!(
            aead_2022_header_len(
                CipherKind::AEAD2022_BLAKE3_CHACHA20_POLY1305,
                StreamType::Client
            ),
            Some(91)
        );
        assert_eq!(
            aead_2022_header_len(CipherKind::AES_128_GCM, StreamType::Server),
            None
        );

        let cases = [
            (CipherKind::AEAD2022_BLAKE3_AES_128_GCM, vec![0x11u8; 16]),
            (CipherKind::AEAD2022_BLAKE3_AES_256_GCM, vec![0x22u8; 32]),
            (
                CipherKind::AEAD2022_BLAKE3_CHACHA20_POLY1305,
                vec![0x33u8; 32],
            ),
        ];

        for (method, key) in cases {
            let client_ctx =
                SharedContext::new(SsContext::new(shadowsocks::config::ServerType::Local));
            let server_ctx =
                SharedContext::new(SsContext::new(shadowsocks::config::ServerType::Server));
            let (c_duplex, s_duplex) = tokio::io::duplex(64 * 1024);
            let c_stream = wrap_header_buffer(
                Box::new(FragmentedStream::new(c_duplex, 1)),
                method,
                StreamType::Client,
            );
            let s_stream = wrap_header_buffer(
                Box::new(FragmentedStream::new(s_duplex, 1)),
                method,
                StreamType::Server,
            );

            let expected_target = Address::DomainNameAddress("example.com".into(), 443);
            let server_target = expected_target.clone();
            let server_key = key.clone();
            let server_task = tokio::spawn(async move {
                let mut server =
                    ProxyServerStream::from_stream(server_ctx, s_stream, method, &server_key);
                let got_target = server.handshake().await.unwrap();
                assert_eq!(got_target, server_target);
                let mut req = [0u8; 16];
                server.read_exact(&mut req).await.unwrap();
                assert_eq!(&req, b"ping-from-client");
                server.write_all(b"pong-from-server").await.unwrap();
                server.flush().await.unwrap();
                server.shutdown().await.unwrap();
            });

            let mut client = ClientStream {
                stream: CryptoStream::from_stream(
                    &client_ctx,
                    c_stream,
                    StreamType::Client,
                    method,
                    &key,
                ),
                context: client_ctx.clone(),
                in_flight: None,
                max_chunk: max_write_chunk(method),
                salt_verified: false,
                pending_rx_err: None,
            };
            let mut header = Vec::new();
            expected_target.write_to_buf(&mut header);
            let pad_len: u16 = 32;
            header.extend_from_slice(&pad_len.to_be_bytes());
            header.extend_from_slice(&[0x55u8; 32]);
            client.write_all(&header).await.unwrap();
            client.write_all(b"ping-from-client").await.unwrap();
            client.flush().await.unwrap();

            let mut resp = [0u8; 16];
            client.read_exact(&mut resp).await.unwrap();
            assert_eq!(&resp, b"pong-from-server");
            assert!(client.salt_verified);
            server_task.await.unwrap();
        }
    }

    struct BackpressureDuplex {
        reader: tokio::io::DuplexStream,
        writer: tokio::io::DuplexStream,
        stalled_once: bool,
    }

    impl AsyncRead for BackpressureDuplex {
        fn poll_read(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            Pin::new(&mut self.reader).poll_read(cx, buf)
        }
    }

    impl AsyncWrite for BackpressureDuplex {
        fn poll_write(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            if !self.stalled_once {
                self.stalled_once = true;
                cx.waker().wake_by_ref();
                return Poll::Pending;
            }
            Pin::new(&mut self.writer).poll_write(cx, buf)
        }

        fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Pin::new(&mut self.writer).poll_flush(cx)
        }

        fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Pin::new(&mut self.writer).poll_shutdown(cx)
        }
    }

    #[tokio::test]
    async fn ss2022_pinned_write_preserves_bytes_across_backpressure_topup() {
        let method = CipherKind::AEAD2022_BLAKE3_AES_128_GCM;
        let key = [0x42u8; 16];
        let ctx = SharedContext::new(SsContext::new(shadowsocks::config::ServerType::Local));
        let (c_read, _c_unused) = tokio::io::duplex(128 * 1024);
        let (s_tx, s_rx) = tokio::io::duplex(256 * 1024);

        let wrapped: Stream = Box::new(BackpressureDuplex {
            reader: c_read,
            writer: s_tx,
            stalled_once: false,
        });
        let mut client = ClientStream {
            stream: CryptoStream::from_stream(&ctx, wrapped, StreamType::Client, method, &key),
            context: ctx.clone(),
            in_flight: None,
            max_chunk: max_write_chunk(method),
            salt_verified: false,
            pending_rx_err: None,
        };

        let mut payload = vec![0u8; 65535];
        for (i, b) in payload.iter_mut().enumerate() {
            *b = (i.wrapping_mul(31) & 0xff) as u8;
        }

        let server_task = tokio::spawn(async move {
            let mut server = CryptoStream::from_stream(
                &ctx,
                Box::new(s_rx) as Stream,
                StreamType::Server,
                method,
                &key,
            );
            let mut received = Vec::new();
            let mut buf = [0u8; 16384];
            loop {
                let mut rbuf = ReadBuf::new(&mut buf);
                std::future::poll_fn(|cx| {
                    Pin::new(&mut server)
                        .poll_read_decrypted(cx, &ctx, &mut rbuf)
                        .map_err(io::Error::from)
                })
                .await
                .unwrap();
                if rbuf.filled().is_empty() {
                    break;
                }
                received.extend_from_slice(rbuf.filled());
            }
            received
        });

        // Simulate CopyBuffer: first poll presents L1 = 24575 (hits Pending),
        // retry poll presents topped-up L2 = 65535.
        let mut pos = 0usize;
        let l1 = 24575usize;
        let first = std::future::poll_fn(|cx| {
            match Pin::new(&mut client).poll_write(cx, &payload[pos..pos + l1]) {
                Poll::Pending => Poll::Ready(None),
                Poll::Ready(res) => Poll::Ready(Some(res)),
            }
        })
        .await;
        assert!(first.is_none());

        while pos < payload.len() {
            let written =
                std::future::poll_fn(|cx| Pin::new(&mut client).poll_write(cx, &payload[pos..]))
                    .await
                    .unwrap();
            assert!(written > 0);
            pos += written;
        }
        client.flush().await.unwrap();
        client.shutdown().await.unwrap();

        let received = server_task.await.unwrap();
        assert_eq!(received.len(), payload.len());
        assert_eq!(received, payload);
    }

    struct InterruptedDuplex {
        reader: tokio::io::DuplexStream,
        writer: tokio::io::DuplexStream,
        interrupted_once: bool,
    }

    impl AsyncRead for InterruptedDuplex {
        fn poll_read(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            Pin::new(&mut self.reader).poll_read(cx, buf)
        }
    }

    impl AsyncWrite for InterruptedDuplex {
        fn poll_write(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            if !self.interrupted_once {
                self.interrupted_once = true;
                return Poll::Ready(Err(io::Error::from(io::ErrorKind::Interrupted)));
            }
            Pin::new(&mut self.writer).poll_write(cx, buf)
        }

        fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Pin::new(&mut self.writer).poll_flush(cx)
        }

        fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Pin::new(&mut self.writer).poll_shutdown(cx)
        }
    }

    #[tokio::test]
    async fn ss2022_pinned_write_preserves_bytes_across_eintr_topup() {
        let method = CipherKind::AEAD2022_BLAKE3_AES_128_GCM;
        let key = [0x42u8; 16];
        let ctx = SharedContext::new(SsContext::new(shadowsocks::config::ServerType::Local));
        let (c_read, _c_unused) = tokio::io::duplex(128 * 1024);
        let (s_tx, s_rx) = tokio::io::duplex(256 * 1024);

        let wrapped: Stream = Box::new(InterruptedDuplex {
            reader: c_read,
            writer: s_tx,
            interrupted_once: false,
        });
        let mut client = ClientStream {
            stream: CryptoStream::from_stream(&ctx, wrapped, StreamType::Client, method, &key),
            context: ctx.clone(),
            in_flight: None,
            max_chunk: max_write_chunk(method),
            salt_verified: false,
            pending_rx_err: None,
        };

        let mut payload = vec![0u8; 65535];
        for (i, b) in payload.iter_mut().enumerate() {
            *b = (i.wrapping_mul(17) & 0xff) as u8;
        }

        let server_task = tokio::spawn(async move {
            let mut server = CryptoStream::from_stream(
                &ctx,
                Box::new(s_rx) as Stream,
                StreamType::Server,
                method,
                &key,
            );
            let mut received = Vec::new();
            let mut buf = [0u8; 16384];
            loop {
                let mut rbuf = ReadBuf::new(&mut buf);
                std::future::poll_fn(|cx| {
                    Pin::new(&mut server)
                        .poll_read_decrypted(cx, &ctx, &mut rbuf)
                        .map_err(io::Error::from)
                })
                .await
                .unwrap();
                if rbuf.filled().is_empty() {
                    break;
                }
                received.extend_from_slice(rbuf.filled());
            }
            received
        });

        let mut pos = 0usize;
        let l1 = 24575usize;
        let first = std::future::poll_fn(|cx| {
            Pin::new(&mut client).poll_write(cx, &payload[pos..pos + l1])
        })
        .await
        .unwrap_err();
        assert_eq!(first.kind(), io::ErrorKind::Interrupted);

        while pos < payload.len() {
            let written =
                std::future::poll_fn(|cx| Pin::new(&mut client).poll_write(cx, &payload[pos..]))
                    .await
                    .unwrap();
            assert!(written > 0);
            pos += written;
        }
        client.flush().await.unwrap();
        client.shutdown().await.unwrap();

        let received = server_task.await.unwrap();
        assert_eq!(received.len(), payload.len());
        assert_eq!(received, payload);
    }

    #[tokio::test]
    async fn ss2022_half_close_slow_read_512k_completes() {
        use tokio::net::TcpStream;

        let method = CipherKind::AEAD2022_BLAKE3_AES_128_GCM;
        let key = [0x5au8; 16];
        let client_ctx = SharedContext::new(SsContext::new(shadowsocks::config::ServerType::Local));
        let server_ctx =
            SharedContext::new(SsContext::new(shadowsocks::config::ServerType::Server));
        let request = b"GET /512k HTTP/1.1\r\nHost: example.test\r\nRange: bytes=0-524287\r\n\r\n";
        let expected: Vec<u8> = (0..524_288usize)
            .map(|i| (i.wrapping_mul(37) & 0xff) as u8)
            .collect();

        let target_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target_addr = target_listener.local_addr().unwrap();
        let expected_for_target = expected.clone();
        let target_task = tokio::spawn(async move {
            let (mut sock, _) = target_listener.accept().await.unwrap();
            let mut req_buf = Vec::new();
            sock.read_to_end(&mut req_buf).await.unwrap();
            assert_eq!(req_buf, request);
            sock.write_all(&expected_for_target).await.unwrap();
            sock.shutdown().await.unwrap();
        });

        let ss_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let ss_addr = ss_listener.local_addr().unwrap();
        let server_task = tokio::spawn(async move {
            let (socket, _) = ss_listener.accept().await.unwrap();
            let mut client = ProxyServerStream::from_stream(
                server_ctx,
                Box::new(socket) as Stream,
                method,
                &key,
            );
            let target = client.handshake().await.unwrap();
            assert_eq!(target, Address::SocketAddress(target_addr));
            let upstream = TcpStream::connect(target_addr).await.unwrap();
            let server_stream = ServerStream::new(client, method);
            let max_chunk = server_stream.max_chunk;
            relay(server_stream, max_chunk, Box::new(upstream))
                .await
                .unwrap();
        });

        let proxy_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy_addr = proxy_listener.local_addr().unwrap();
        let proxy_task = tokio::spawn(async move {
            let (mut app_peer, _) = proxy_listener.accept().await.unwrap();
            let socket = TcpStream::connect(ss_addr).await.unwrap();
            let mut ss_client = ClientStream {
                stream: CryptoStream::from_stream(
                    &client_ctx,
                    Box::new(socket) as Stream,
                    StreamType::Client,
                    method,
                    &key,
                ),
                context: client_ctx.clone(),
                in_flight: None,
                max_chunk: max_write_chunk(method),
                salt_verified: false,
                pending_rx_err: None,
            };
            let mut header = Vec::new();
            Address::SocketAddress(target_addr).write_to_buf(&mut header);
            let pad_len: u16 = 64;
            header.extend_from_slice(&pad_len.to_be_bytes());
            header.extend_from_slice(&[0xabu8; 64]);
            ss_client.write_all(&header).await.unwrap();
            ss_client.flush().await.unwrap();
            tokio::io::copy_bidirectional_with_sizes(&mut app_peer, &mut ss_client, 65536, 65536)
                .await
                .unwrap();
        });

        let mut app = TcpStream::connect(proxy_addr).await.unwrap();
        app.write_all(request).await.unwrap();
        app.shutdown().await.unwrap();

        let mut received = Vec::with_capacity(expected.len());
        let mut chunk = [0u8; 4096];
        timeout(Duration::from_secs(15), async {
            loop {
                let n = app.read(&mut chunk).await.unwrap();
                if n == 0 {
                    break;
                }
                received.extend_from_slice(&chunk[..n]);
                tokio::time::sleep(Duration::from_millis(4)).await;
            }
        })
        .await
        .expect("SS2022 half-close slow-read stalled");

        assert_eq!(received.len(), expected.len());
        assert_eq!(received, expected);

        timeout(Duration::from_secs(5), async {
            target_task.await.unwrap();
            server_task.await.unwrap();
            proxy_task.await.unwrap();
        })
        .await
        .expect("relay tasks did not finish cleanly");
    }

    struct CountingDuplex {
        inner: tokio::io::DuplexStream,
        reads: Arc<AtomicU64>,
        writes: Arc<AtomicU64>,
        max_write: usize,
    }

    impl AsyncRead for CountingDuplex {
        fn poll_read(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            let before = buf.filled().len();
            let res = ready!(Pin::new(&mut self.inner).poll_read(cx, buf));
            if res.is_ok() && buf.filled().len() > before {
                self.reads.fetch_add(1, Ordering::Relaxed);
            }
            Poll::Ready(res)
        }
    }

    impl AsyncWrite for CountingDuplex {
        fn poll_write(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            let cap = buf.len().min(self.max_write);
            let n = ready!(Pin::new(&mut self.inner).poll_write(cx, &buf[..cap]))?;
            self.writes.fetch_add(1, Ordering::Relaxed);
            Poll::Ready(Ok(n))
        }

        fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Pin::new(&mut self.inner).poll_flush(cx)
        }

        fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Pin::new(&mut self.inner).poll_shutdown(cx)
        }
    }

    #[tokio::test]
    async fn aead_v1_waits_for_the_rest_of_a_frame() {
        let method = CipherKind::AES_128_GCM;
        let key = [0x24u8; 16];
        let context = |role| SharedContext::new(SsContext::new(role));
        let (c_raw, mut wire) = tokio::io::duplex(64 * 1024);
        let target = Address::SocketAddress("127.0.0.1:8080".parse().unwrap());
        let mut client = AeadV1Stream::new_client(
            c_raw,
            context(shadowsocks::config::ServerType::Local),
            method,
            &key,
            &target,
        );
        client.write_all(b"hello").await.unwrap();
        client.shutdown().await.unwrap();
        let mut bytes = Vec::new();
        wire.read_to_end(&mut bytes).await.unwrap();

        let (mut slow, s_raw) = tokio::io::duplex(1);
        let sent = bytes.clone();
        tokio::spawn(async move {
            slow.write_all(&sent).await.unwrap();
        });
        let mut server = AeadV1Stream::new_server(
            s_raw,
            context(shadowsocks::config::ServerType::Server),
            method,
            &key,
        );
        assert_eq!(Address::read_from(&mut server).await.unwrap(), target);
        let mut data = Vec::new();
        server.read_to_end(&mut data).await.unwrap();
        assert_eq!(data, b"hello");

        // Cut off inside a frame.
        let (mut cut, s_raw) = tokio::io::duplex(64 * 1024);
        cut.write_all(&bytes[..bytes.len() - 1]).await.unwrap();
        drop(cut);
        let mut server = AeadV1Stream::new_server(
            s_raw,
            context(shadowsocks::config::ServerType::Server),
            method,
            &key,
        );
        let error = server.read_to_end(&mut Vec::new()).await.unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::UnexpectedEof);
    }

    #[tokio::test]
    async fn aead_v1_coalesces_header_and_multi_frame_batches_in_place() {
        let method = CipherKind::AES_128_GCM;
        let key = [0x24u8; 16];
        let client_ctx = SharedContext::new(SsContext::new(shadowsocks::config::ServerType::Local));
        let server_ctx =
            SharedContext::new(SsContext::new(shadowsocks::config::ServerType::Server));

        let (c_raw, s_raw) = tokio::io::duplex(512 * 1024);
        let c_reads = Arc::new(AtomicU64::new(0));
        let c_writes = Arc::new(AtomicU64::new(0));
        let counted_c = CountingDuplex {
            inner: c_raw,
            reads: c_reads.clone(),
            writes: c_writes.clone(),
            max_write: usize::MAX,
        };

        let target = Address::SocketAddress("127.0.0.1:8080".parse().unwrap());
        let mut client = AeadV1Stream::new_client(counted_c, client_ctx, method, &key, &target);
        let mut server = AeadV1Stream::new_server(s_raw, server_ctx, method, &key);

        // Lazy header: zero writes before payload arrives.
        assert_eq!(c_writes.load(Ordering::Relaxed), 0);

        // 1-byte crr write coalesces salt + target address + 1B payload into ONE transport write.
        client.write_all(b"Q").await.unwrap();
        assert_eq!(c_writes.load(Ordering::Relaxed), 1);

        // 8 full AEAD frames (8 * 16383 = 131064 bytes) coalesce into ONE transport write (0 tail frames).
        let bulk: Vec<u8> = (0..AEAD_V1_MAX_PACKET * 8)
            .map(|i| (i.wrapping_mul(13) & 0xff) as u8)
            .collect();
        let written = std::future::poll_fn(|cx| Pin::new(&mut client).poll_write(cx, &bulk))
            .await
            .unwrap();
        assert_eq!(written, bulk.len());
        assert_eq!(c_writes.load(Ordering::Relaxed), 2);

        let got_target = Address::read_from(&mut server).await.unwrap();
        assert_eq!(got_target, target);
        let mut first_byte = [0u8; 1];
        server.read_exact(&mut first_byte).await.unwrap();
        assert_eq!(&first_byte, b"Q");
        let mut got_bulk = vec![0u8; bulk.len()];
        server.read_exact(&mut got_bulk).await.unwrap();
        assert_eq!(got_bulk, bulk);

        // Server writes 8 full frames in ONE write; client reads & decrypts all 8 frames in ONE read.
        let reply: Vec<u8> = (0..AEAD_V1_MAX_PACKET * 8)
            .map(|i| (i.wrapping_mul(29) & 0xff) as u8)
            .collect();
        let srv_written = std::future::poll_fn(|cx| Pin::new(&mut server).poll_write(cx, &reply))
            .await
            .unwrap();
        assert_eq!(srv_written, reply.len());

        let mut client_out = vec![0u8; reply.len()];
        let mut rbuf = ReadBuf::new(&mut client_out);
        std::future::poll_fn(|cx| Pin::new(&mut client).poll_read(cx, &mut rbuf))
            .await
            .unwrap();
        assert_eq!(rbuf.filled(), &reply[..]);
        assert_eq!(c_reads.load(Ordering::Relaxed), 1);
    }

    #[tokio::test]
    async fn aead_v1_short_writes_immediate_flush_half_close_and_server_first() {
        let method = CipherKind::AES_128_GCM;
        let key = [0x77u8; 16];
        let client_ctx = SharedContext::new(SsContext::new(shadowsocks::config::ServerType::Local));
        let mut server_raw_ctx = SsContext::new(shadowsocks::config::ServerType::Server);
        server_raw_ctx.set_replay_attack_policy(shadowsocks::config::ReplayAttackPolicy::Reject);
        let server_ctx = SharedContext::new(server_raw_ctx);

        let (c_raw, s_raw) = tokio::io::duplex(256 * 1024);
        let counted_c = CountingDuplex {
            inner: c_raw,
            reads: Arc::new(AtomicU64::new(0)),
            writes: Arc::new(AtomicU64::new(0)),
            max_write: 73,
        };

        let target = Address::DomainNameAddress("ssh.example.test".into(), 22);
        let expected_target = target.clone();
        let mut client = AeadV1Stream::new_client(counted_c, client_ctx, method, &key, &target);
        let mut server = AeadV1Stream::new_server(s_raw, server_ctx, method, &key);

        let srv_task = tokio::spawn(async move {
            // Server-speaks-first: server reads destination header and sends banner BEFORE client writes.
            let got = Address::read_from(&mut server).await.unwrap();
            assert_eq!(got, expected_target);
            server.write_all(b"SSH-2.0-Calibox\r\n").await.unwrap();

            // Receive 40 KiB under 73-byte short writes followed by client half-close.
            let mut req = Vec::new();
            server.read_to_end(&mut req).await.unwrap();
            assert_eq!(req.len(), 40_000);
            server.write_all(&req[..1024]).await.unwrap();
            server.shutdown().await.unwrap();
        });

        // Client reads banner without writing anything first; lazy header timer flushes automatically.
        let mut banner = [0u8; 17];
        timeout(Duration::from_millis(500), client.read_exact(&mut banner))
            .await
            .expect("server-speaks-first lazy header stalled")
            .unwrap();
        assert_eq!(&banner, b"SSH-2.0-Calibox\r\n");

        let payload: Vec<u8> = (0..40_000).map(|i| (i % 251) as u8).collect();
        client.write_all(&payload).await.unwrap();
        client.shutdown().await.unwrap();

        let mut tail = Vec::new();
        client.read_to_end(&mut tail).await.unwrap();
        assert_eq!(tail, &payload[..1024]);
        srv_task.await.unwrap();
    }

    #[tokio::test]
    async fn aead_v1_server_rejects_replayed_salt() {
        let method = CipherKind::AES_128_GCM;
        let key = [0x99u8; 16];
        let mut server_raw_ctx = SsContext::new(shadowsocks::config::ServerType::Server);
        server_raw_ctx.set_replay_attack_policy(shadowsocks::config::ReplayAttackPolicy::Reject);
        let server_ctx = SharedContext::new(server_raw_ctx);

        let salt = [0x33u8; 16];
        let mut cipher = Cipher::new(method, &key, &salt);
        let mut wire = Vec::new();
        wire.extend_from_slice(&salt);
        let mut hdr = Vec::new();
        Address::SocketAddress("127.0.0.1:80".parse().unwrap()).write_to_buf(&mut hdr);
        let mut w = wire.len();
        wire.resize(w + 2 + 16 + hdr.len() + 16, 0);
        AeadV1Stream::<tokio::io::DuplexStream>::encode_frame(
            &mut cipher,
            16,
            &mut wire,
            &mut w,
            &hdr,
            &[],
        );

        let (mut tx1, rx1) = tokio::io::duplex(4096);
        tx1.write_all(&wire).await.unwrap();
        drop(tx1);
        let mut srv1 = AeadV1Stream::new_server(rx1, server_ctx.clone(), method, &key);
        assert!(Address::read_from(&mut srv1).await.is_ok());

        let (mut tx2, rx2) = tokio::io::duplex(4096);
        tx2.write_all(&wire).await.unwrap();
        drop(tx2);
        let mut srv2 = AeadV1Stream::new_server(rx2, server_ctx, method, &key);
        assert!(Address::read_from(&mut srv2).await.is_err());
    }

    #[tokio::test]
    async fn aead_v1_client_rejects_self_reflection_and_replayed_server_salt_without_garbage_pollution()
     {
        let method = CipherKind::AES_128_GCM;
        let key = [0x61u8; 16];
        let mut raw_ctx = SsContext::new(shadowsocks::config::ServerType::Local);
        raw_ctx.set_replay_attack_policy(shadowsocks::config::ReplayAttackPolicy::Reject);
        let client_ctx = SharedContext::new(raw_ctx);
        let filter = Arc::new(SaltFilter::new());
        let target = Address::SocketAddress("127.0.0.1:443".parse().unwrap());

        // 1. Self-reflection: reflect client's own outbound stream back into its reader.
        let (c_side, mut wire_side) = tokio::io::duplex(16 * 1024);
        let mut client = AeadV1Stream::new_client_with_filter(
            c_side,
            client_ctx.clone(),
            Some(filter.clone()),
            method,
            &key,
            &target,
        );
        client.write_all(b"GET / HTTP/1.1\r\n\r\n").await.unwrap();
        let mut captured = vec![0u8; 16 + 2 + 16 + 7 + 18 + 16];
        wire_side.read_exact(&mut captured).await.unwrap();
        wire_side.write_all(&captured).await.unwrap();
        let mut out = [0u8; 32];
        assert!(
            client.read(&mut out).await.is_err(),
            "client must reject its own reflected salt+ciphertext"
        );

        // 2. Unauthenticated garbage bearing candidate salt must NOT pollute SaltFilter.
        let srv_salt = [0xa5u8; 16];
        let (c_bad, mut w_bad) = tokio::io::duplex(4096);
        let mut client_bad = AeadV1Stream::new_client_with_filter(
            c_bad,
            client_ctx.clone(),
            Some(filter.clone()),
            method,
            &key,
            &target,
        );
        client_bad.write_all(b"hi").await.unwrap();
        let mut garbage = Vec::from(srv_salt);
        garbage.extend_from_slice(&[0xffu8; 64]);
        w_bad.write_all(&garbage).await.unwrap();
        assert!(client_bad.read(&mut out).await.is_err());

        // Build a genuinely authenticated server reply using srv_salt.
        let mut srv_cipher = Cipher::new(method, &key, &srv_salt);
        let mut valid_reply = Vec::from(srv_salt);
        let mut w = valid_reply.len();
        valid_reply.resize(w + 2 + 16 + 5 + 16, 0);
        AeadV1Stream::<tokio::io::DuplexStream>::encode_frame(
            &mut srv_cipher,
            16,
            &mut valid_reply,
            &mut w,
            b"world",
            &[],
        );

        // First legitimate response with srv_salt succeeds (not polluted by prior garbage).
        let (c_ok, mut w_ok) = tokio::io::duplex(4096);
        let mut client_ok = AeadV1Stream::new_client_with_filter(
            c_ok,
            client_ctx.clone(),
            Some(filter.clone()),
            method,
            &key,
            &target,
        );
        client_ok.write_all(b"hi").await.unwrap();
        w_ok.write_all(&valid_reply).await.unwrap();
        let mut got = [0u8; 5];
        client_ok.read_exact(&mut got).await.unwrap();
        assert_eq!(&got, b"world");

        // Replaying the same authenticated server reply on another connection is rejected.
        let (c_rep, mut w_rep) = tokio::io::duplex(4096);
        let mut client_rep = AeadV1Stream::new_client_with_filter(
            c_rep,
            client_ctx,
            Some(filter),
            method,
            &key,
            &target,
        );
        client_rep.write_all(b"hi").await.unwrap();
        w_rep.write_all(&valid_reply).await.unwrap();
        assert!(
            client_rep.read(&mut out).await.is_err(),
            "client must reject replayed server response salt across connections"
        );
    }

    #[tokio::test]
    async fn custom_v1_client_tcp_rejects_self_reflection_and_replayed_server_salt() {
        use crate::custom_cipher::{CustomCipherKind, CustomTcpStream};

        let kind = CustomCipherKind::parse("ss", "chacha8-ietf-poly1305").unwrap();
        let master_key = kind.derive_master_key("unit-test-secret", false).unwrap();
        let mut raw_ctx = SsContext::new(shadowsocks::config::ServerType::Local);
        raw_ctx.set_replay_attack_policy(shadowsocks::config::ReplayAttackPolicy::Reject);
        let ctx = SharedContext::new(raw_ctx);
        let filter = Arc::new(SaltFilter::new());
        let target = Address::SocketAddress("127.0.0.1:8080".parse().unwrap());

        // Self-reflection check.
        let (c_raw, mut wire) = tokio::io::duplex(16 * 1024);
        let mut client = CustomTcpStream::connect_client(
            Box::new(c_raw),
            ctx.clone(),
            Some(filter.clone()),
            kind,
            master_key,
            target.clone(),
        )
        .await
        .unwrap();
        let mut init_bytes = vec![0u8; 32 + 2 + 16 + 7 + 16];
        wire.read_exact(&mut init_bytes).await.unwrap();
        wire.write_all(&init_bytes).await.unwrap();
        let mut buf = [0u8; 16];
        assert!(client.read(&mut buf).await.is_err());

        // Cross-connection server reply replay check.
        let mut srv_raw_ctx = SsContext::new(shadowsocks::config::ServerType::Server);
        srv_raw_ctx.set_replay_attack_policy(shadowsocks::config::ReplayAttackPolicy::Reject);
        let srv_ctx = SharedContext::new(srv_raw_ctx);

        let (c1, s1_wire) = tokio::io::duplex(16 * 1024);
        let (tap_client, mut tap_wire) = tokio::io::duplex(16 * 1024);
        let srv_task = tokio::spawn(async move {
            let (mut srv, _) =
                CustomTcpStream::accept_server(Box::new(s1_wire), srv_ctx, kind, master_key)
                    .await
                    .unwrap();
            srv.write_all(b"reply-once").await.unwrap();
            srv.shutdown().await.unwrap();
        });
        let mut client1 = CustomTcpStream::connect_client(
            Box::new(c1),
            ctx.clone(),
            Some(filter.clone()),
            kind,
            master_key,
            target.clone(),
        )
        .await
        .unwrap();
        srv_task.await.unwrap();

        // Capture server response bytes via a second live server -> tap.
        let mut srv_raw_ctx2 = SsContext::new(shadowsocks::config::ServerType::Server);
        srv_raw_ctx2.set_replay_attack_policy(shadowsocks::config::ReplayAttackPolicy::Reject);
        let srv_ctx2 = SharedContext::new(srv_raw_ctx2);
        let (c2_in, s2_in) = tokio::io::duplex(16 * 1024);
        let srv2_task = tokio::spawn(async move {
            let (mut srv, _) =
                CustomTcpStream::accept_server(Box::new(s2_in), srv_ctx2, kind, master_key)
                    .await
                    .unwrap();
            srv.write_all(b"captured!").await.unwrap();
            srv.shutdown().await.unwrap();
            srv
        });
        let mut got1 = [0u8; 10];
        client1.read_exact(&mut got1).await.unwrap();
        assert_eq!(&got1, b"reply-once");

        let (mut c2_wire_rx, mut c2_wire_tx) = tokio::io::split(c2_in);
        // Perform handshake into s2_in while intercepting s2_in's response bytes.
        let (probe_c, mut probe_w) = tokio::io::duplex(16 * 1024);
        let mut client2 = CustomTcpStream::connect_client(
            Box::new(probe_c),
            ctx.clone(),
            Some(filter.clone()),
            kind,
            master_key,
            target.clone(),
        )
        .await
        .unwrap();
        let mut hs = vec![0u8; 32 + 2 + 16 + 7 + 16];
        probe_w.read_exact(&mut hs).await.unwrap();
        c2_wire_tx.write_all(&hs).await.unwrap();
        let _ = srv2_task.await.unwrap();
        let mut resp_wire = Vec::new();
        c2_wire_rx.read_to_end(&mut resp_wire).await.unwrap();

        probe_w.write_all(&resp_wire).await.unwrap();
        let mut got2 = [0u8; 9];
        client2.read_exact(&mut got2).await.unwrap();
        assert_eq!(&got2, b"captured!");

        // Replay exact same resp_wire onto client3 sharing `filter`.
        let mut client3 = CustomTcpStream::connect_client(
            Box::new(tap_client),
            ctx,
            Some(filter),
            kind,
            master_key,
            target,
        )
        .await
        .unwrap();
        let mut drain_hs = vec![0u8; 32 + 2 + 16 + 7 + 16];
        tap_wire.read_exact(&mut drain_hs).await.unwrap();
        tap_wire.write_all(&resp_wire).await.unwrap();
        assert!(
            client3.read(&mut buf).await.is_err(),
            "custom v1 client must reject replayed server response salt"
        );
    }

    #[tokio::test]
    async fn cancelled_write_does_not_duplicate_or_drop_aead_v1() {
        let method = CipherKind::AES_128_GCM;
        let key = [0x51u8; 16];
        let client_ctx = SharedContext::new(SsContext::new(shadowsocks::config::ServerType::Local));
        let server_ctx =
            SharedContext::new(SsContext::new(shadowsocks::config::ServerType::Server));
        let target = Address::SocketAddress("127.0.0.1:9000".parse().unwrap());

        // Tiny 32-byte duplex pipe forces backpressure on multi-KB frames.
        let (c_raw, s_raw) = tokio::io::duplex(32);
        let mut client = AeadV1Stream::new_client(c_raw, client_ctx, method, &key, &target);
        let mut server = AeadV1Stream::new_server(s_raw, server_ctx, method, &key);

        let msg1 = vec![0x11u8; 2048];
        let msg2 = vec![0x22u8; 2048];
        let msg3 = b"ping".to_vec();

        let n1 = std::future::poll_fn(|cx| Pin::new(&mut client).poll_write(cx, &msg1))
            .await
            .unwrap();
        assert_eq!(n1, msg1.len());

        let cancelled =
            std::future::poll_fn(|cx| match Pin::new(&mut client).poll_write(cx, &msg2) {
                Poll::Pending => Poll::Ready(true),
                Poll::Ready(_) => Poll::Ready(false),
            })
            .await;
        assert!(
            cancelled,
            "second write while TX buffer is full must return Pending without consuming caller buffer"
        );

        let expected_target = target.clone();
        let m1_len = msg1.len();
        let m2_len = msg2.len();
        let srv_task = tokio::spawn(async move {
            let got_target = Address::read_from(&mut server).await.unwrap();
            assert_eq!(got_target, expected_target);
            let mut got1 = vec![0u8; m1_len];
            server.read_exact(&mut got1).await.unwrap();
            let mut rest = Vec::new();
            server.read_to_end(&mut rest).await.unwrap();
            (got1, rest)
        });

        client.write_all(&msg3).await.unwrap();

        let filler = vec![0x33u8; 2048];
        let nf = std::future::poll_fn(|cx| Pin::new(&mut client).poll_write(cx, &filler))
            .await
            .unwrap();
        assert_eq!(nf, filler.len());
        let _ = std::future::poll_fn(|cx| match Pin::new(&mut client).poll_write(cx, &msg2) {
            Poll::Pending => Poll::Ready(()),
            Poll::Ready(_) => panic!("expected Pending while filler is in flight"),
        })
        .await;
        client.flush().await.unwrap();
        client.write_all(&msg2).await.unwrap();
        client.shutdown().await.unwrap();

        let (got1, rest) = timeout(Duration::from_secs(5), srv_task)
            .await
            .expect("AeadV1 cancelled write stalled")
            .unwrap();
        assert_eq!(got1, msg1);
        let mut expected_rest = Vec::with_capacity(msg3.len() + filler.len() + m2_len);
        expected_rest.extend_from_slice(&msg3);
        expected_rest.extend_from_slice(&filler);
        expected_rest.extend_from_slice(&msg2);
        assert_eq!(rest, expected_rest);
    }

    #[tokio::test]
    async fn cancelled_write_does_not_duplicate_or_drop_ss2022_client_and_server() {
        let method = CipherKind::AEAD2022_BLAKE3_AES_128_GCM;
        let key = [0x62u8; 16];
        let client_ctx = SharedContext::new(SsContext::new(shadowsocks::config::ServerType::Local));
        let server_ctx =
            SharedContext::new(SsContext::new(shadowsocks::config::ServerType::Server));
        let target = Address::SocketAddress("127.0.0.1:9443".parse().unwrap());

        let (c_raw, s_raw) = tokio::io::duplex(48);
        let c_wrapped = wrap_header_buffer(Box::new(c_raw), method, StreamType::Client);
        let s_wrapped = wrap_header_buffer(Box::new(s_raw), method, StreamType::Server);

        let raw_client = ClientStream {
            stream: CryptoStream::from_stream(
                &client_ctx,
                c_wrapped,
                StreamType::Client,
                method,
                &key,
            ),
            context: client_ctx,
            in_flight: None,
            max_chunk: max_write_chunk(method),
            salt_verified: false,
            pending_rx_err: None,
        };
        let mut client = LazySs2022Stream::new(raw_client, target.clone(), true);

        let c_msg1 = vec![0xa1u8; 2048];
        let c_big_cancelled = vec![0xb2u8; 4096];
        let c_short = b"pong".to_vec();
        let s_msg1 = vec![0xc3u8; 2048];
        let s_retry = vec![0xd4u8; 1500];

        let wn = std::future::poll_fn(|cx| Pin::new(&mut client).poll_write(cx, &c_msg1))
            .await
            .unwrap();
        assert_eq!(wn, c_msg1.len());

        let was_pending = std::future::poll_fn(|cx| {
            match Pin::new(&mut client).poll_write(cx, &c_big_cancelled) {
                Poll::Pending => Poll::Ready(true),
                Poll::Ready(_) => Poll::Ready(false),
            }
        })
        .await;
        assert!(was_pending);

        let s_msg1_expect = s_msg1.clone();
        let s_retry_expect = s_retry.clone();
        let expected_target = target.clone();
        let srv_task = tokio::spawn(async move {
            let mut raw_srv = ProxyServerStream::from_stream(server_ctx, s_wrapped, method, &key);
            let got_t = raw_srv.handshake().await.unwrap();
            assert_eq!(got_t, expected_target);
            let mut server = ServerStream::new(raw_srv, method);

            let mut req = Vec::new();
            let mut first_chunk = vec![0u8; 2048 + 4];
            server.read_exact(&mut first_chunk).await.unwrap();
            req.extend_from_slice(&first_chunk);

            let sn = std::future::poll_fn(|cx| Pin::new(&mut server).poll_write(cx, &s_msg1))
                .await
                .unwrap();
            assert_eq!(sn, s_msg1.len());
            let srv_pending =
                std::future::poll_fn(|cx| match Pin::new(&mut server).poll_write(cx, &s_retry) {
                    Poll::Pending => Poll::Ready(true),
                    Poll::Ready(_) => Poll::Ready(false),
                })
                .await;
            assert!(srv_pending);
            server.flush().await.unwrap();
            server.write_all(&s_retry).await.unwrap();
            server.shutdown().await.unwrap();
            req
        });

        client.write_all(&c_short).await.unwrap();
        client.shutdown().await.unwrap();

        let mut srv_reply = Vec::new();
        timeout(Duration::from_secs(5), client.read_to_end(&mut srv_reply))
            .await
            .expect("SS2022 client reading server retried writes stalled")
            .unwrap();

        let got_req = srv_task.await.unwrap();
        let mut expected_req = c_msg1;
        expected_req.extend_from_slice(&c_short);
        assert_eq!(got_req, expected_req);

        let mut expected_reply = s_msg1_expect;
        expected_reply.extend_from_slice(&s_retry_expect);
        assert_eq!(srv_reply, expected_reply);
    }

    struct BufferedPendingFlushTransport {
        inner: tokio::io::DuplexStream,
        staged: Vec<u8>,
        pending_flushes_left: usize,
    }

    impl AsyncRead for BufferedPendingFlushTransport {
        fn poll_read(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            Pin::new(&mut self.inner).poll_read(cx, buf)
        }
    }

    impl AsyncWrite for BufferedPendingFlushTransport {
        fn poll_write(
            mut self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            // Buffers in user space without touching the wire until poll_flush succeeds,
            // modeling HttpObfsClient / TlsObfsClient / WsStream under send backpressure.
            self.staged.extend_from_slice(buf);
            Poll::Ready(Ok(buf.len()))
        }

        fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            let this = self.get_mut();
            if this.pending_flushes_left > 0 {
                this.pending_flushes_left -= 1;
                let waker = cx.waker().clone();
                tokio::spawn(async move {
                    tokio::time::sleep(Duration::from_millis(2)).await;
                    waker.wake();
                });
                return Poll::Pending;
            }
            while !this.staged.is_empty() {
                let n = ready!(Pin::new(&mut this.inner).poll_write(cx, &this.staged))?;
                this.staged.drain(..n);
            }
            Pin::new(&mut this.inner).poll_flush(cx)
        }

        fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            ready!(self.as_mut().poll_flush(cx))?;
            Pin::new(&mut self.inner).poll_shutdown(cx)
        }
    }

    #[tokio::test]
    async fn server_speaks_first_flushes_buffered_transport_across_pending_poll_flush() {
        // 1. AEAD v1
        {
            let method = CipherKind::AES_128_GCM;
            let key = [0x71u8; 16];
            let c_ctx = SharedContext::new(SsContext::new(shadowsocks::config::ServerType::Local));
            let s_ctx = SharedContext::new(SsContext::new(shadowsocks::config::ServerType::Server));
            let (c_raw, s_raw) = tokio::io::duplex(64 * 1024);
            let transport = BufferedPendingFlushTransport {
                inner: c_raw,
                staged: Vec::new(),
                pending_flushes_left: 2,
            };
            let target = Address::DomainNameAddress("smtp.example.test".into(), 25);
            let expected_target = target.clone();
            let mut client = AeadV1Stream::new_client(transport, c_ctx, method, &key, &target);
            let mut server = AeadV1Stream::new_server(s_raw, s_ctx, method, &key);

            let srv = tokio::spawn(async move {
                let got = Address::read_from(&mut server).await.unwrap();
                assert_eq!(got, expected_target);
                server.write_all(b"220 ESMTP\r\n").await.unwrap();
            });

            let mut banner = [0u8; 11];
            timeout(Duration::from_millis(500), client.read_exact(&mut banner))
                .await
                .expect("AeadV1 server-speaks-first dropped deferred poll_flush")
                .unwrap();
            assert_eq!(&banner, b"220 ESMTP\r\n");
            srv.await.unwrap();
        }

        // 2. SS2022 (LazySs2022Stream)
        {
            let method = CipherKind::AEAD2022_BLAKE3_AES_128_GCM;
            let key = [0x72u8; 16];
            let c_ctx = SharedContext::new(SsContext::new(shadowsocks::config::ServerType::Local));
            let s_ctx = SharedContext::new(SsContext::new(shadowsocks::config::ServerType::Server));
            let (c_raw, s_raw) = tokio::io::duplex(64 * 1024);
            let transport: Stream = Box::new(BufferedPendingFlushTransport {
                inner: c_raw,
                staged: Vec::new(),
                pending_flushes_left: 2,
            });
            let c_stream = wrap_header_buffer(transport, method, StreamType::Client);
            let s_stream = wrap_header_buffer(Box::new(s_raw), method, StreamType::Server);
            let target = Address::DomainNameAddress("imap.example.test".into(), 143);
            let expected_target = target.clone();

            let raw_client = ClientStream {
                stream: CryptoStream::from_stream(
                    &c_ctx,
                    c_stream,
                    StreamType::Client,
                    method,
                    &key,
                ),
                context: c_ctx,
                in_flight: None,
                max_chunk: max_write_chunk(method),
                salt_verified: false,
                pending_rx_err: None,
            };
            let mut client = LazySs2022Stream::new(raw_client, target, true);
            let srv = tokio::spawn(async move {
                let mut server = ProxyServerStream::from_stream(s_ctx, s_stream, method, &key);
                let got = server.handshake().await.unwrap();
                assert_eq!(got, expected_target);
                server.write_all(b"* OK IMAP4\r\n").await.unwrap();
                server.flush().await.unwrap();
            });

            let mut banner = [0u8; 12];
            timeout(Duration::from_millis(500), client.read_exact(&mut banner))
                .await
                .expect("LazySs2022 server-speaks-first dropped deferred poll_flush")
                .unwrap();
            assert_eq!(&banner, b"* OK IMAP4\r\n");
            srv.await.unwrap();
        }
    }

    #[tokio::test]
    async fn split_read_and_write_tasks_never_lose_wakers_under_backpressure() {
        let method = CipherKind::AES_128_GCM;
        let key = [0x81u8; 16];
        let c_ctx = SharedContext::new(SsContext::new(shadowsocks::config::ServerType::Local));
        let s_ctx = SharedContext::new(SsContext::new(shadowsocks::config::ServerType::Server));
        let (c_raw, s_raw) = tokio::io::duplex(24);
        let transport = BufferedPendingFlushTransport {
            inner: c_raw,
            staged: Vec::new(),
            pending_flushes_left: 2,
        };
        let target = Address::SocketAddress("127.0.0.1:2222".parse().unwrap());
        let expected_target = target.clone();

        let client = AeadV1Stream::new_client(transport, c_ctx, method, &key, &target);
        let mut server = AeadV1Stream::new_server(s_raw, s_ctx, method, &key);
        let (mut rd, mut wr) = tokio::io::split(client);

        let payload: Vec<u8> = (0..16384).map(|i| (i * 7 % 253) as u8).collect();
        let expected_payload = payload.clone();

        let srv_task = tokio::spawn(async move {
            let got = Address::read_from(&mut server).await.unwrap();
            assert_eq!(got, expected_target);
            server.write_all(b"BANNER!").await.unwrap();
            let mut received = vec![0u8; expected_payload.len()];
            server.read_exact(&mut received).await.unwrap();
            assert_eq!(received, expected_payload);
            server.write_all(b"DONE!").await.unwrap();
            server.shutdown().await.unwrap();
        });

        let read_task = tokio::spawn(async move {
            let mut banner = [0u8; 7];
            rd.read_exact(&mut banner).await.unwrap();
            assert_eq!(&banner, b"BANNER!");
            let mut tail = Vec::new();
            rd.read_to_end(&mut tail).await.unwrap();
            assert_eq!(tail, b"DONE!");
        });

        let write_task = tokio::spawn(async move {
            // Wait past 2ms lazy header timer so read_task enters standalone header flush Pending first.
            tokio::time::sleep(Duration::from_millis(3)).await;
            wr.write_all(&payload).await.unwrap();
            wr.shutdown().await.unwrap();
        });

        timeout(Duration::from_secs(5), async {
            read_task.await.unwrap();
            write_task.await.unwrap();
            srv_task.await.unwrap();
        })
        .await
        .expect("split read/write tasks lost waker under concurrent TX backpressure");
    }

    struct Woken(std::sync::atomic::AtomicBool);

    impl std::task::Wake for Woken {
        fn wake(self: Arc<Self>) {
            self.0.store(true, std::sync::atomic::Ordering::SeqCst);
        }
    }

    fn read_is_pending(client: &mut (impl AsyncRead + Unpin), cx: &mut Context<'_>) -> bool {
        let mut space = [0u8; 64];
        Pin::new(client)
            .poll_read(cx, &mut ReadBuf::new(&mut space))
            .is_pending()
    }

    async fn writer_finishes_after_the_reader_took_its_waker(
        name: &str,
        mut client: impl AsyncRead + AsyncWrite + Unpin,
        mut peer: tokio::io::DuplexStream,
    ) {
        use std::sync::atomic::Ordering::SeqCst;
        let (r, w) = (Arc::new(Woken(false.into())), Arc::new(Woken(false.into())));
        let (r_waker, w_waker) = (Waker::from(r.clone()), Waker::from(w.clone()));
        let mut r_cx = Context::from_waker(&r_waker);
        let mut w_cx = Context::from_waker(&w_waker);
        assert!(read_is_pending(&mut client, &mut r_cx), "{name}");
        tokio::time::advance(LAZY_HEADER_DELAY * 2).await;
        assert!(read_is_pending(&mut client, &mut r_cx), "{name}");
        assert!(
            Pin::new(&mut client).poll_flush(&mut w_cx).is_pending(),
            "{name}"
        );
        assert!(read_is_pending(&mut client, &mut r_cx), "{name}");

        for _ in 0..4096 {
            let mut chunk = [0u8; 8];
            let _ = Pin::new(&mut peer).poll_read(
                &mut Context::from_waker(Waker::noop()),
                &mut ReadBuf::new(&mut chunk),
            );
            if r.0.swap(false, SeqCst) {
                assert!(read_is_pending(&mut client, &mut r_cx), "{name}");
            }
            if w.0.swap(false, SeqCst) {
                if let Poll::Ready(res) = Pin::new(&mut client).poll_flush(&mut w_cx) {
                    res.unwrap();
                    return;
                }
            }
            tokio::task::yield_now().await;
        }
        panic!("{name}: the writer was never woken");
    }

    #[tokio::test(start_paused = true)]
    async fn a_reader_that_sends_the_header_does_not_strand_the_writer() {
        let target = Address::SocketAddress("127.0.0.1:2222".parse().unwrap());
        let ctx = || SharedContext::new(SsContext::new(shadowsocks::config::ServerType::Local));

        let (raw, peer) = tokio::io::duplex(8);
        let client =
            AeadV1Stream::new_client(raw, ctx(), CipherKind::AES_128_GCM, &[0x91; 16], &target);
        writer_finishes_after_the_reader_took_its_waker("aes-128-gcm", client, peer).await;

        let method = CipherKind::AEAD2022_BLAKE3_AES_128_GCM;
        let (raw, peer) = tokio::io::duplex(8);
        let c = ctx();
        let stream = wrap_header_buffer(Box::new(raw), method, StreamType::Client);
        let inner = ClientStream {
            stream: CryptoStream::from_stream(&c, stream, StreamType::Client, method, &[0x92; 16]),
            context: c,
            in_flight: None,
            max_chunk: max_write_chunk(method),
            salt_verified: false,
            pending_rx_err: None,
        };
        let client = LazySs2022Stream::new(inner, target, true);
        writer_finishes_after_the_reader_took_its_waker("2022-aes-128", client, peer).await;
    }

    struct DataThenErrorStream {
        chunks: std::collections::VecDeque<io::Result<Vec<u8>>>,
    }

    impl AsyncRead for DataThenErrorStream {
        fn poll_read(
            mut self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            match self.chunks.pop_front() {
                Some(Ok(bytes)) => {
                    let take = bytes.len().min(buf.remaining());
                    buf.put_slice(&bytes[..take]);
                    if take < bytes.len() {
                        self.chunks.push_front(Ok(bytes[take..].to_vec()));
                    }
                    Poll::Ready(Ok(()))
                }
                Some(Err(err)) => Poll::Ready(Err(err)),
                None => Poll::Ready(Ok(())),
            }
        }
    }

    impl AsyncWrite for DataThenErrorStream {
        fn poll_write(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            Poll::Ready(Ok(buf.len()))
        }

        fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    #[tokio::test]
    async fn delivers_decrypted_bytes_before_same_turn_reset_or_corrupt_tail_frame() {
        let method = CipherKind::AES_128_GCM;
        let key = [0x91u8; 16];
        let target = Address::SocketAddress("127.0.0.1:80".parse().unwrap());

        // Build valid server frame 1 ("important-reply") + frame 2 ("second").
        let srv_salt = [0x44u8; 16];
        let mut cipher = Cipher::new(method, &key, &srv_salt);
        let mut frame1_wire = Vec::from(srv_salt);
        let mut w = frame1_wire.len();
        frame1_wire.resize(w + 2 + 16 + 15 + 16, 0);
        AeadV1Stream::<tokio::io::DuplexStream>::encode_frame(
            &mut cipher,
            16,
            &mut frame1_wire,
            &mut w,
            b"important-reply",
            &[],
        );
        let mut frame2_corrupt = vec![0u8; 2 + 16 + 6 + 16];
        let mut w2 = 0;
        AeadV1Stream::<tokio::io::DuplexStream>::encode_frame(
            &mut cipher,
            16,
            &mut frame2_corrupt,
            &mut w2,
            b"second",
            &[],
        );
        // Corrupt frame 2 payload tag.
        *frame2_corrupt.last_mut().unwrap() ^= 0xff;

        // Case A: valid frame 1 followed immediately on next inner.poll_read by ConnectionReset.
        {
            let ctx = SharedContext::new(SsContext::new(shadowsocks::config::ServerType::Local));
            let transport = DataThenErrorStream {
                chunks: std::collections::VecDeque::from([
                    Ok(frame1_wire.clone()),
                    Err(io::Error::from(io::ErrorKind::ConnectionReset)),
                ]),
            };
            let mut client = AeadV1Stream::new_client(transport, ctx, method, &key, &target);
            client.write_all(b"req").await.unwrap();

            let mut out = vec![0u8; 64 * 1024];
            let n = client.read(&mut out).await.unwrap();
            assert_eq!(&out[..n], b"important-reply");

            let err = client.read(&mut out).await.unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::ConnectionReset);
        }

        // Case B: single wire read delivers [valid frame 1 || tampered frame 2].
        {
            let ctx = SharedContext::new(SsContext::new(shadowsocks::config::ServerType::Local));
            let mut combined = frame1_wire.clone();
            combined.extend_from_slice(&frame2_corrupt);
            let transport = DataThenErrorStream {
                chunks: std::collections::VecDeque::from([Ok(combined)]),
            };
            let mut client = AeadV1Stream::new_client(transport, ctx, method, &key, &target);
            client.write_all(b"req").await.unwrap();

            let mut out = vec![0u8; 64 * 1024];
            let n = client.read(&mut out).await.unwrap();
            assert_eq!(&out[..n], b"important-reply");

            let err = client.read(&mut out).await.unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::InvalidData);
        }

        // Case C: ClientStream delivers decrypted frame 1 before same-turn ConnectionReset.
        {
            let c_ctx = SharedContext::new(SsContext::new(shadowsocks::config::ServerType::Local));
            let transport: Stream = Box::new(DataThenErrorStream {
                chunks: std::collections::VecDeque::from([
                    Ok(frame1_wire),
                    Err(io::Error::from(io::ErrorKind::ConnectionReset)),
                ]),
            });
            let mut cs = ClientStream {
                stream: CryptoStream::from_stream(
                    &c_ctx,
                    transport,
                    StreamType::Client,
                    method,
                    &key,
                ),
                context: c_ctx,
                in_flight: None,
                max_chunk: max_write_chunk(method),
                salt_verified: true,
                pending_rx_err: None,
            };
            let mut out = vec![0u8; 64 * 1024];
            let n = cs.read(&mut out).await.unwrap();
            assert_eq!(&out[..n], b"important-reply");
            let err = cs.read(&mut out).await.unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::ConnectionReset);
        }
    }

    #[tokio::test]
    async fn aead_v1_server_caps_pre_auth_read_and_emits_tcp_rst_on_probe() {
        use tokio::net::TcpStream;

        let method = CipherKind::AES_128_GCM;
        let key = [0xa8u8; 16];
        let mut raw_ctx = SsContext::new(shadowsocks::config::ServerType::Server);
        raw_ctx.set_replay_attack_policy(shadowsocks::config::ReplayAttackPolicy::Reject);
        let server_ctx = SharedContext::new(raw_ctx);

        // 1. Exact pre-auth read cap: 34 bytes (16B salt + 2B len + 16B len tag) out of 4096B probe.
        let (mut probe_tx, probe_rx) = tokio::io::duplex(16 * 1024);
        probe_tx.write_all(&[0x5cu8; 4096]).await.unwrap();
        let mut srv = AeadV1Stream::new_server(probe_rx, server_ctx.clone(), method, &key);
        assert!(Address::read_from(&mut srv).await.is_err());
        drop(probe_tx);
        let mut leftover = Vec::new();
        loop {
            let mut chunk = [0u8; 1024];
            let n = srv.inner.read(&mut chunk).await.unwrap();
            if n == 0 {
                break;
            }
            leftover.extend_from_slice(&chunk[..n]);
        }
        assert_eq!(
            leftover.len(),
            4096 - (16 + 2 + 16),
            "server must not drain probe bytes past initial salt + length header before auth"
        );

        // 2. Real loopback TCP wire behavior: 128B invalid probe (< 148 KiB, > 34 B) leaves unread
        // bytes in SO_RCVBUF so kernel tcp_close() emits TCP RST (ConnectionReset) instead of FIN.
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv_task = tokio::spawn(async move {
            let (sock, _) = listener.accept().await.unwrap();
            let mut srv = AeadV1Stream::new_server(sock, server_ctx, method, &key);
            let res = Address::read_from(&mut srv).await;
            assert!(res.is_err());
            drop(srv);
        });

        let mut attacker = TcpStream::connect(addr).await.unwrap();
        attacker.write_all(&[0xeeu8; 128]).await.unwrap();
        srv_task.await.unwrap();

        let mut resp = [0u8; 32];
        let err = attacker
            .read(&mut resp)
            .await
            .expect_err("auth failure with unread probe tail must trigger TCP RST, not clean FIN");
        assert_eq!(err.kind(), io::ErrorKind::ConnectionReset);
    }
}
