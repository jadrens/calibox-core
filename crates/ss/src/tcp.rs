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

use crate::{Endpoint, SETUP_TIMEOUT, from_address, inbound_flow, plugin::ServerPlugin, uot};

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
        WIRE_BUF_POOL.with(|pool| {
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
    method: CipherKind,
    key: [u8; 32],
    key_len: usize,
    salt_len: usize,
    tag_len: usize,
    check_replay: bool,

    tx_cipher: Cipher,
    tx_salt: [u8; 32],
    tx_salt_sent: bool,
    pending_header: [u8; 260],
    pending_header_len: u16,
    header_timer: Option<Pin<Box<Sleep>>>,
    read_waker: Option<Waker>,
    tx_buf: Option<Box<[u8]>>,
    tx_pos: usize,
    tx_len: usize,
    tx_in_flight_plain: usize,

    rx_cipher: Option<Cipher>,
    pending_replay_salt: Option<[u8; 32]>,
    rx_buf: Option<Box<[u8]>>,
    rx_head: usize,
    rx_plain_end: usize,
    rx_tail: usize,
    rx_pending_len: Option<usize>,
    rx_eof: bool,
}

impl<S> AeadV1Stream<S> {
    fn new_client(
        inner: S,
        context: SharedContext,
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
        let mut s = Self::new_common(inner, context, method, raw_key, false);
        s.pending_header = hdr;
        s.pending_header_len = hdr_len;
        s
    }

    fn new_server(inner: S, context: SharedContext, method: CipherKind, raw_key: &[u8]) -> Self {
        Self::new_common(inner, context, method, raw_key, true)
    }

    fn new_common(
        inner: S,
        context: SharedContext,
        method: CipherKind,
        raw_key: &[u8],
        check_replay: bool,
    ) -> Self {
        let salt_len = method.salt_len();
        let tag_len = method.tag_len();
        let mut key = [0u8; 32];
        key[..raw_key.len()].copy_from_slice(raw_key);
        let mut tx_salt = [0u8; 32];
        context.generate_nonce(method, &mut tx_salt[..salt_len], check_replay);
        let tx_cipher = Cipher::new(method, raw_key, &tx_salt[..salt_len]);
        Self {
            inner,
            context,
            method,
            key,
            key_len: raw_key.len(),
            salt_len,
            tag_len,
            check_replay,
            tx_cipher,
            tx_salt,
            tx_salt_sent: false,
            pending_header: [0u8; 260],
            pending_header_len: 0,
            header_timer: None,
            read_waker: None,
            tx_buf: None,
            tx_pos: 0,
            tx_len: 0,
            tx_in_flight_plain: 0,
            rx_cipher: None,
            pending_replay_salt: None,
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
        if let Some(waker) = self.read_waker.take() {
            waker.wake();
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
        self.tx_in_flight_plain = 0;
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

    fn decode_available(&mut self, out: &mut ReadBuf<'_>) -> io::Result<()> {
        let Some(buf) = self.rx_buf.as_deref_mut() else {
            return Ok(());
        };
        if self.rx_head < self.rx_plain_end {
            let avail = self.rx_plain_end - self.rx_head;
            let take = avail.min(out.remaining());
            out.put_slice(&buf[self.rx_head..self.rx_head + take]);
            self.rx_head += take;
            if out.remaining() == 0 {
                return Ok(());
            }
        }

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
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "Shadowsocks AEAD decrypt length failed",
                        ));
                    }
                    let len =
                        u16::from_be_bytes([buf[self.rx_head], buf[self.rx_head + 1]]) as usize;
                    if len > AEAD_V1_MAX_PACKET {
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
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "Shadowsocks AEAD decrypt data failed",
                ));
            }
            self.rx_pending_len = None;
            if let Some(salt) = self.pending_replay_salt.take() {
                self.context
                    .check_nonce_replay(self.method, &salt[..self.salt_len])?;
            }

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
            let n = ready!(Pin::new(&mut self.inner).poll_write(cx, slice))?;
            if n == 0 {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::WriteZero,
                    "Shadowsocks AEAD write zero",
                )));
            }
            self.tx_pos += n;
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

        if this.pending_header_len > 0 {
            let timer = this
                .header_timer
                .get_or_insert_with(|| Box::pin(sleep(LAZY_HEADER_DELAY)));
            match timer.as_mut().poll(cx) {
                Poll::Pending => {
                    if !this
                        .read_waker
                        .as_ref()
                        .is_some_and(|w| w.will_wake(cx.waker()))
                    {
                        this.read_waker = Some(cx.waker().clone());
                    }
                    return Poll::Pending;
                }
                Poll::Ready(()) => {
                    this.header_timer = None;
                    if this.tx_len == 0 {
                        this.queue_standalone_header();
                    }
                }
            }
        }

        if this.pending_header_len == 0 && this.tx_in_flight_plain == 0 && this.tx_pos < this.tx_len
        {
            ready!(this.poll_drain_tx(cx))?;
            ready!(Pin::new(&mut this.inner).poll_flush(cx))?;
        }

        let before = out.filled().len();
        this.decode_available(out)?;
        if out.remaining() == 0 {
            this.release_rx_if_empty();
            return Poll::Ready(Ok(()));
        }

        while !this.rx_eof {
            if out.filled().len() > before && out.remaining() < AEAD_V1_MAX_PACKET {
                break;
            }

            let buf = this.rx_buf.get_or_insert_with(checkout_wire_buf);
            let unread = this.rx_tail - this.rx_head;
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

            let space = buf.len() - this.rx_tail;
            let mut rbuf = ReadBuf::new(&mut buf[this.rx_tail..]);
            match Pin::new(&mut this.inner).poll_read(cx, &mut rbuf) {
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
                    this.release_rx_if_empty();
                    return Poll::Ready(Err(err));
                }
                Poll::Ready(Ok(())) => {
                    let n = rbuf.filled().len();
                    if n == 0 {
                        this.rx_eof = true;
                        break;
                    }
                    let filled_all = n == space;
                    this.rx_tail += n;
                    this.decode_available(out)?;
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
        if this.rx_pending_len.is_some() || this.rx_tail > this.rx_head {
            return Poll::Ready(Err(io::Error::from(io::ErrorKind::UnexpectedEof)));
        }
        Poll::Ready(Ok(()))
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for AeadV1Stream<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let this = &mut *self;

        if this.tx_pos < this.tx_len {
            if this.tx_in_flight_plain > 0 && buf.len() < this.tx_in_flight_plain {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "Shadowsocks AsyncWrite retry buffer shrank",
                )));
            }
            ready!(this.poll_drain_tx(cx))?;
            if this.tx_in_flight_plain > 0 {
                return Poll::Ready(Ok(std::mem::take(&mut this.tx_in_flight_plain)));
            }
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
        this.tx_in_flight_plain = consumed;

        ready!(this.poll_drain_tx(cx))?;
        Poll::Ready(Ok(std::mem::take(&mut this.tx_in_flight_plain)))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = &mut *self;
        if this.tx_pos < this.tx_len {
            ready!(this.poll_drain_tx(cx))?;
        }
        if this.pending_header_len > 0 {
            this.queue_standalone_header();
            ready!(this.poll_drain_tx(cx))?;
        }
        Pin::new(&mut this.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = &mut *self;
        if this.tx_pos < this.tx_len {
            ready!(this.poll_drain_tx(cx))?;
        }
        if this.pending_header_len > 0 {
            this.queue_standalone_header();
            ready!(this.poll_drain_tx(cx))?;
        }
        ready!(Pin::new(&mut this.inner).poll_flush(cx))?;
        Pin::new(&mut this.inner).poll_shutdown(cx)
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
    in_flight: Option<usize>,
    max_chunk: usize,
}

impl ServerStream {
    fn new(stream: ProxyServerStream<Stream>, method: CipherKind) -> Self {
        Self {
            stream,
            in_flight: None,
            max_chunk: max_write_chunk(method),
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
        let this = &mut *self;
        let max_chunk = this.max_chunk;
        let stream = &mut this.stream;
        poll_write_pinned(&mut this.in_flight, max_chunk, buf, |slice| {
            Pin::new(&mut *stream).poll_write(cx, slice)
        })
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_shutdown(cx)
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
            custom_kind,
            master_key,
            target,
        )
        .await?;
        return Ok(watch_early(client, early));
    }
    let method = config.method();
    if method.is_aead() && !method.is_aead_2022() {
        let client = AeadV1Stream::new_client(
            socket,
            endpoint.context.clone(),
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
    };
    Ok(watch_early(
        LazySs2022Stream::new(client, target, method.is_aead_2022()),
        early,
    ))
}

struct LazySs2022Stream {
    inner: ClientStream,
    pending_target: Option<Address>,
    is_2022: bool,
    first_frame: Vec<u8>,
    first_plain_len: Option<usize>,
    header_timer: Option<Pin<Box<Sleep>>>,
    read_waker: Option<Waker>,
}

impl LazySs2022Stream {
    fn new(inner: ClientStream, target: Address, is_2022: bool) -> Self {
        Self {
            inner,
            pending_target: Some(target),
            is_2022,
            first_frame: Vec::new(),
            first_plain_len: None,
            header_timer: None,
            read_waker: None,
        }
    }

    fn prepare_standalone_header(&mut self) {
        let Some(target) = self.pending_target.take() else {
            return;
        };
        self.header_timer = None;
        if let Some(waker) = self.read_waker.take() {
            waker.wake();
        }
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
        self.first_frame = header;
        self.first_plain_len = Some(0);
    }

    fn poll_drain_first(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<Option<usize>>> {
        let Some(plain_len) = self.first_plain_len else {
            return Poll::Ready(Ok(None));
        };
        match Pin::new(&mut self.inner.stream)
            .poll_write_encrypted(cx, &self.first_frame)
            .map_err(io::Error::from)
        {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Err(err)) => {
                if err.kind() != io::ErrorKind::Interrupted {
                    self.first_frame.clear();
                    self.first_plain_len = None;
                }
                Poll::Ready(Err(err))
            }
            Poll::Ready(Ok(_)) => {
                self.first_frame.clear();
                self.first_plain_len = None;
                Poll::Ready(Ok(Some(plain_len)))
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
                    if !this
                        .read_waker
                        .as_ref()
                        .is_some_and(|w| w.will_wake(cx.waker()))
                    {
                        this.read_waker = Some(cx.waker().clone());
                    }
                    return Poll::Pending;
                }
                Poll::Ready(()) => {
                    this.header_timer = None;
                    if this.first_plain_len.is_none() {
                        this.prepare_standalone_header();
                    }
                }
            }
        }
        if this.first_plain_len == Some(0) {
            ready!(this.poll_drain_first(cx))?;
            ready!(Pin::new(&mut this.inner).poll_flush(cx))?;
        }
        Pin::new(&mut this.inner).poll_read(cx, buf)
    }
}

impl AsyncWrite for LazySs2022Stream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let this = self.get_mut();
        if let Some(prev_plain) = this.first_plain_len {
            if prev_plain > 0 && buf.len() < prev_plain {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "Shadowsocks AsyncWrite retry buffer shrank",
                )));
            }
            if let Some(reported) = ready!(this.poll_drain_first(cx))?
                && reported > 0
            {
                return Poll::Ready(Ok(reported));
            }
        }
        if let Some(target) = this.pending_target.take() {
            this.header_timer = None;
            if let Some(waker) = this.read_waker.take() {
                waker.wake();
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
            this.first_frame = frame;
            this.first_plain_len = Some(take);
            let reported = ready!(this.poll_drain_first(cx))?.expect("first_frame armed");
            return Poll::Ready(Ok(reported));
        }
        Pin::new(&mut this.inner).poll_write(cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if this.first_plain_len.is_some() {
            ready!(this.poll_drain_first(cx))?;
        }
        if this.pending_target.is_some() {
            this.prepare_standalone_header();
            ready!(this.poll_drain_first(cx))?;
        }
        Pin::new(&mut this.inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if this.first_plain_len.is_some() {
            ready!(this.poll_drain_first(cx))?;
        }
        if this.pending_target.is_some() {
            this.prepare_standalone_header();
            ready!(this.poll_drain_first(cx))?;
        }
        ready!(Pin::new(&mut this.inner).poll_flush(cx))?;
        Pin::new(&mut this.inner).poll_shutdown(cx)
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
}

impl AsyncRead for ClientStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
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
                Poll::Ready(Err(err)) => return Poll::Ready(Err(err.into())),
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
}
