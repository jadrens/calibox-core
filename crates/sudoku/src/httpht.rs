// SPDX-License-Identifier: GPL-3.0-or-later
// Ported from github.com/SUDOKU-ASCII/tsudoku/httpht/{token,client,server}.go (GPL-3.0).

use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::convert::Infallible;
use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::task::{Context, Poll, Waker};
use std::time::{Duration, Instant};

use anyhow::{Context as _, Result, bail, ensure};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use bytes::{Buf, Bytes};
use calibox_transport::{ConnectOptions, Flow, Handler, Origin, Stream, Target, Upstream};
use hmac::{Hmac, Mac};
use http::{HeaderValue, Method, Request, Response, StatusCode, Uri};
use http_body::Frame;
use http_body_util::{BodyExt, Full, Limited, StreamBody};
use hyper::body::Incoming;
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use parking_lot::Mutex;
use rand::Rng;
use rand::rngs::OsRng;
use rustls::pki_types::ServerName;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::{Notify, Semaphore, mpsc};
use tokio_rustls::TlsConnector;

use crate::config::{
    ClientTls, FallbackTarget, build_client_tls_config, build_h3_client_config, strip_host_port,
};
use crate::crypto::{random_bytes, shake256_xor};
use crate::quic::TunnelUdpSocket;

type HmacSha256 = Hmac<Sha256>;

pub const KIND_PUSH: u8 = 0;
pub const KIND_PULL: u8 = 1;
const NONCE_SIZE: usize = 12;
const FIELD_SIZE: usize = 16 + 1 + 4;
const TAG_SIZE: usize = 8;
const MAX_PAD: usize = 15;

const MAX_PUSH: usize = 256 * 1024;
const MAX_BUFFER: usize = 1024 * 1024;
const PULL_MIN: Duration = Duration::from_secs(20);
const SESSION_IDLE: Duration = Duration::from_secs(60);
const PUSH_BODY_TIMEOUT: Duration = Duration::from_secs(30);
const PUSH_WAIT_TIMEOUT: Duration = Duration::from_secs(30);
const HTTP_HEADER_TIMEOUT: Duration = Duration::from_secs(15);
const HTTP_CONN_IDLE: Duration = Duration::from_secs(75);
const FALLBACK_DIAL_TIMEOUT: Duration = Duration::from_secs(10);
const FALLBACK_BODY_IDLE: Duration = Duration::from_secs(120);
const MAX_SESSIONS: usize = 1024;
const PUSH_WINDOW: u32 = 16;
const PUSHERS: usize = 4;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Token {
    pub sid: [u8; 16],
    pub kind: u8,
    pub seq: u32,
}

pub fn derive_token_key(server_key_text: &str) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"tsudoku httpht");
    h.update(server_key_text.as_bytes());
    h.finalize().into()
}

fn mask_fields(k: &[u8; 32], nonce: &[u8], fields: &mut [u8]) {
    shake256_xor(&[k, nonce], fields);
}

fn token_tag(k: &[u8; 32], msg: &[u8]) -> [u8; TAG_SIZE] {
    let mut mac = HmacSha256::new_from_slice(k).expect("32-byte HMAC key");
    mac.update(msg);
    let full = mac.finalize().into_bytes();
    let mut out = [0u8; TAG_SIZE];
    out.copy_from_slice(&full[..TAG_SIZE]);
    out
}

impl Token {
    pub fn encode(&self, k: &[u8; 32]) -> String {
        let pad_len = (random_bytes::<1>()[0] as usize) & MAX_PAD;
        let nonce = random_bytes::<NONCE_SIZE>();
        let mut buf = Vec::with_capacity(NONCE_SIZE + FIELD_SIZE + TAG_SIZE + pad_len);
        buf.extend_from_slice(&nonce);
        buf.extend_from_slice(&self.sid);
        buf.push(self.kind);
        buf.extend_from_slice(&self.seq.to_be_bytes());
        mask_fields(k, &nonce, &mut buf[NONCE_SIZE..NONCE_SIZE + FIELD_SIZE]);
        let tag = token_tag(k, &buf);
        buf.extend_from_slice(&tag);
        if pad_len > 0 {
            let pad = random_bytes::<MAX_PAD>();
            buf.extend_from_slice(&pad[..pad_len]);
        }
        URL_SAFE_NO_PAD.encode(&buf)
    }

    pub fn parse(k: &[u8; 32], encoded: &str) -> Option<Self> {
        let mut raw = URL_SAFE_NO_PAD.decode(encoded).ok()?;
        let n = NONCE_SIZE + FIELD_SIZE;
        if raw.len() < n + TAG_SIZE || raw.len() > n + TAG_SIZE + MAX_PAD {
            return None;
        }
        let expected = token_tag(k, &raw[..n]);
        if !bool::from(expected.ct_eq(&raw[n..n + TAG_SIZE])) {
            return None;
        }
        let (nonce, rest) = raw[..n].split_at_mut(NONCE_SIZE);
        mask_fields(k, nonce, rest);
        let mut sid = [0u8; 16];
        sid.copy_from_slice(&rest[..16]);
        let kind = rest[16];
        let seq = u32::from_be_bytes([rest[17], rest[18], rest[19], rest[20]]);
        if kind > KIND_PULL {
            return None;
        }
        Some(Self { sid, kind, seq })
    }
}

pub fn is_http_prefix(prefix: &[u8]) -> bool {
    const METHODS: &[&[u8]] = &[
        b"GET ",
        b"POST ",
        b"HEAD ",
        b"PUT ",
        b"DELETE ",
        b"OPTIONS ",
        b"PATCH ",
    ];
    METHODS.iter().any(|m| prefix.starts_with(m))
}

struct IdleTimeoutIo<I> {
    inner: I,
    timeout: Duration,
    sleep: Pin<Box<tokio::time::Sleep>>,
}

impl<I> IdleTimeoutIo<I> {
    fn new(inner: I, timeout: Duration) -> Self {
        Self {
            inner,
            timeout,
            sleep: Box::pin(tokio::time::sleep(timeout)),
        }
    }

    fn reset(&mut self) {
        self.sleep
            .as_mut()
            .reset(tokio::time::Instant::now() + self.timeout);
    }
}

impl<I: AsyncRead + Unpin> AsyncRead for IdleTimeoutIo<I> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.as_mut().get_mut();
        let before = buf.filled().len();
        match Pin::new(&mut this.inner).poll_read(cx, buf) {
            Poll::Ready(Ok(())) => {
                if buf.filled().len() > before {
                    this.reset();
                }
                Poll::Ready(Ok(()))
            }
            Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
            Poll::Pending => {
                if this.sleep.as_mut().poll(cx).is_ready() {
                    Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "sudoku httpht connection idle timeout",
                    )))
                } else {
                    Poll::Pending
                }
            }
        }
    }
}

impl<I: AsyncWrite + Unpin> AsyncWrite for IdleTimeoutIo<I> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.as_mut().get_mut();
        match Pin::new(&mut this.inner).poll_write(cx, buf) {
            Poll::Ready(Ok(n)) => {
                if n > 0 {
                    this.reset();
                }
                Poll::Ready(Ok(n))
            }
            Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
            Poll::Pending => {
                if this.sleep.as_mut().poll(cx).is_ready() {
                    Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "sudoku httpht connection idle timeout",
                    )))
                } else {
                    Poll::Pending
                }
            }
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

// ============================================================================
// Server side (`HttphtServer` + `HttphtServerStream`)
// ============================================================================

type BoxBody = http_body_util::combinators::BoxBody<Bytes, Infallible>;

struct ServerSessionState {
    up: VecDeque<u8>,
    early: HashMap<u32, Vec<u8>>,
    early_bytes: usize,
    inflight_pushes: HashSet<u32>,
    next_push_seq: u32,
    down: VecDeque<u8>,
    next_pull_seq: u64,
    closed: bool,
    last_active: Instant,
    read_waker: Option<Waker>,
    write_waker: Option<Waker>,
}

struct ServerSession {
    sid: [u8; 16],
    peer: SocketAddr,
    state: Mutex<ServerSessionState>,
    up_drained: Notify,
    down_notify: Notify,
}

impl ServerSession {
    fn close(&self) {
        let (rw, ww) = {
            let mut st = self.state.lock();
            if st.closed {
                return;
            }
            st.closed = true;
            st.early.clear();
            st.early_bytes = 0;
            st.inflight_pushes.clear();
            (st.read_waker.take(), st.write_waker.take())
        };
        if let Some(w) = rw {
            w.wake();
        }
        if let Some(w) = ww {
            w.wake();
        }
        self.up_drained.notify_waiters();
        self.down_notify.notify_waiters();
    }
}

pub struct HttphtServerStream {
    server: Arc<HttphtServer>,
    sess: Arc<ServerSession>,
}

impl HttphtServerStream {
    pub fn peer_addr(&self) -> SocketAddr {
        self.sess.peer
    }
}

impl AsyncRead for HttphtServerStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        let mut drained = false;
        let poll = {
            let mut st = self.sess.state.lock();
            if !st.up.is_empty() {
                let n = st.up.len().min(buf.remaining());
                let (a, b) = st.up.as_slices();
                if a.len() >= n {
                    buf.put_slice(&a[..n]);
                } else {
                    buf.put_slice(a);
                    buf.put_slice(&b[..n - a.len()]);
                }
                st.up.drain(..n);
                drained = true;
                Poll::Ready(Ok(()))
            } else if st.closed {
                Poll::Ready(Ok(()))
            } else {
                register_waker(&mut st.read_waker, cx.waker());
                Poll::Pending
            }
        };
        if drained {
            self.sess.up_drained.notify_waiters();
        }
        poll
    }
}

impl AsyncWrite for HttphtServerStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let poll = {
            let mut st = self.sess.state.lock();
            if st.closed {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "sudoku httpht: session closed",
                )));
            }
            if st.down.len() >= MAX_BUFFER {
                register_waker(&mut st.write_waker, cx.waker());
                Poll::Pending
            } else {
                let room = (MAX_BUFFER - st.down.len()).max(1);
                let n = buf.len().min(room);
                st.down.extend(&buf[..n]);
                Poll::Ready(Ok(n))
            }
        };
        if matches!(poll, Poll::Ready(Ok(_))) {
            self.sess.down_notify.notify_waiters();
        }
        poll
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.sess.close();
        self.server.remove_session(&self.sess.sid);
        Poll::Ready(Ok(()))
    }
}

impl Drop for HttphtServerStream {
    fn drop(&mut self) {
        self.sess.close();
        self.server.remove_session(&self.sess.sid);
    }
}

struct InflightPushGuard<'a> {
    sess: &'a ServerSession,
    seq: u32,
    armed: bool,
}

impl Drop for InflightPushGuard<'_> {
    fn drop(&mut self) {
        if self.armed {
            self.sess.state.lock().inflight_pushes.remove(&self.seq);
        }
    }
}

pub struct HttphtServer {
    token_key: [u8; 32],
    inbound_name: String,
    fallback: Option<FallbackTarget>,
    fallback_tls: Option<TlsConnector>,
    fb_sem: Arc<Semaphore>,
    handler: Arc<dyn Handler>,
    sessions: Mutex<HashMap<[u8; 16], Arc<ServerSession>>>,
    accept_tx: mpsc::Sender<HttphtServerStream>,
}

impl HttphtServer {
    pub fn new(
        server_public_key_text: &str,
        inbound_name: String,
        fallback: Option<FallbackTarget>,
        fb_sem: Arc<Semaphore>,
        handler: Arc<dyn Handler>,
    ) -> Result<(Arc<Self>, mpsc::Receiver<HttphtServerStream>)> {
        let fallback_tls = if let Some(fb) = &fallback
            && fb.tls
        {
            let cfg = build_client_tls_config(&ClientTls::default(), &fb.server)?;
            Some(TlsConnector::from(cfg))
        } else {
            None
        };
        let (accept_tx, accept_rx) = mpsc::channel(64);
        let srv = Arc::new(Self {
            token_key: derive_token_key(server_public_key_text),
            inbound_name,
            fallback,
            fallback_tls,
            fb_sem,
            handler,
            sessions: Mutex::new(HashMap::new()),
            accept_tx,
        });
        let reaper = Arc::downgrade(&srv);
        tokio::spawn(async move {
            loop {
                tokio::time::sleep(Duration::from_secs(15)).await;
                let Some(srv) = reaper.upgrade() else {
                    break;
                };
                srv.reap_idle();
            }
        });
        Ok((srv, accept_rx))
    }

    fn reap_idle(&self) {
        let now = Instant::now();
        let expired: Vec<Arc<ServerSession>> = {
            let mut map = self.sessions.lock();
            let mut dead_keys = Vec::new();
            let mut dead = Vec::new();
            for (sid, sess) in map.iter() {
                let st = sess.state.lock();
                if st.closed || now.duration_since(st.last_active) > SESSION_IDLE {
                    dead_keys.push(*sid);
                    dead.push(Arc::clone(sess));
                }
            }
            for k in dead_keys {
                map.remove(&k);
            }
            dead
        };
        for sess in expired {
            sess.close();
        }
    }

    fn remove_session(&self, sid: &[u8; 16]) {
        self.sessions.lock().remove(sid);
    }

    pub async fn serve_connection<I>(self: Arc<Self>, io: I, peer: SocketAddr)
    where
        I: AsyncRead + AsyncWrite + Send + Unpin + 'static,
    {
        let svc = hyper::service::service_fn(move |req: Request<Incoming>| {
            let srv = Arc::clone(&self);
            async move { Ok::<_, Infallible>(srv.handle_request(req, peer).await) }
        });
        let timed_io = IdleTimeoutIo::new(io, HTTP_CONN_IDLE);
        let _ = hyper::server::conn::http1::Builder::new()
            .timer(TokioTimer::new())
            .header_read_timeout(HTTP_HEADER_TIMEOUT)
            .serve_connection(TokioIo::new(timed_io), svc)
            .await;
    }

    fn get_or_create_session(
        self: &Arc<Self>,
        sid: [u8; 16],
        allow_create: bool,
        peer: SocketAddr,
    ) -> Option<Arc<ServerSession>> {
        let mut map = self.sessions.lock();
        if let Some(existing) = map.get(&sid) {
            return Some(Arc::clone(existing));
        }
        if !allow_create || map.len() >= MAX_SESSIONS {
            return None;
        }
        let sess = Arc::new(ServerSession {
            sid,
            peer,
            state: Mutex::new(ServerSessionState {
                up: VecDeque::new(),
                early: HashMap::new(),
                early_bytes: 0,
                inflight_pushes: HashSet::new(),
                next_push_seq: 0,
                down: VecDeque::new(),
                next_pull_seq: 0,
                closed: false,
                last_active: Instant::now(),
                read_waker: None,
                write_waker: None,
            }),
            up_drained: Notify::new(),
            down_notify: Notify::new(),
        });
        let stream = HttphtServerStream {
            server: Arc::clone(self),
            sess: Arc::clone(&sess),
        };
        if self.accept_tx.try_send(stream).is_err() {
            return None;
        }
        map.insert(sid, Arc::clone(&sess));
        Some(sess)
    }

    async fn handle_request(
        self: Arc<Self>,
        req: Request<Incoming>,
        peer: SocketAddr,
    ) -> Response<BoxBody> {
        let last_segment = req
            .uri()
            .path()
            .rsplit('/')
            .find(|seg| !seg.is_empty())
            .unwrap_or("");
        if req.method() == Method::POST
            && let Some(tok) = Token::parse(&self.token_key, last_segment)
        {
            return self.handle_httpht(tok, req, peer).await;
        }
        self.handle_fallback(req, peer).await
    }

    async fn handle_httpht(
        self: &Arc<Self>,
        tok: Token,
        req: Request<Incoming>,
        peer: SocketAddr,
    ) -> Response<BoxBody> {
        let can_create = tok.seq == 0 || (tok.kind == KIND_PUSH && tok.seq < PUSH_WINDOW);
        let Some(sess) = self.get_or_create_session(tok.sid, can_create, peer) else {
            return httpht_status(StatusCode::NOT_FOUND);
        };
        if tok.kind == KIND_PULL {
            return self.handle_pull(sess, tok.seq);
        }

        {
            let mut st = sess.state.lock();
            if st.closed
                || tok.seq.wrapping_sub(st.next_push_seq) >= PUSH_WINDOW
                || st.early.contains_key(&tok.seq)
                || !st.inflight_pushes.insert(tok.seq)
            {
                return httpht_status(StatusCode::BAD_REQUEST);
            }
        }
        let mut inflight_guard = InflightPushGuard {
            sess: &sess,
            seq: tok.seq,
            armed: true,
        };

        let limited = Limited::new(req.into_body(), MAX_PUSH);
        let Ok(Ok(collected)) = tokio::time::timeout(PUSH_BODY_TIMEOUT, limited.collect()).await
        else {
            return httpht_status(StatusCode::BAD_REQUEST);
        };
        let bytes = collected.to_bytes();
        let wait_deadline = tokio::time::Instant::now() + PUSH_WAIT_TIMEOUT;
        loop {
            let notified = sess.up_drained.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            let outcome = {
                let mut st = sess.state.lock();
                if st.closed
                    || tok.seq.wrapping_sub(st.next_push_seq) >= PUSH_WINDOW
                    || st.early.contains_key(&tok.seq)
                {
                    Some(Err(StatusCode::BAD_REQUEST))
                } else {
                    let blocked = if tok.seq == st.next_push_seq {
                        st.up.len() >= MAX_BUFFER
                    } else {
                        st.up.len().saturating_add(st.early_bytes) >= MAX_BUFFER
                    };
                    if blocked {
                        None
                    } else {
                        st.last_active = Instant::now();
                        st.inflight_pushes.remove(&tok.seq);
                        inflight_guard.armed = false;
                        st.early_bytes += bytes.len();
                        st.early.insert(tok.seq, bytes.to_vec());
                        while let Some(chunk) = {
                            let seq = st.next_push_seq;
                            st.early.remove(&seq)
                        } {
                            st.early_bytes = st.early_bytes.saturating_sub(chunk.len());
                            st.up.extend(&chunk);
                            st.next_push_seq = st.next_push_seq.wrapping_add(1);
                        }
                        let rw = st.read_waker.take();
                        drop(st);
                        if let Some(w) = rw {
                            w.wake();
                        }
                        Some(Ok(()))
                    }
                }
            };
            match outcome {
                Some(Ok(())) => return ok_headers(Full::new(Bytes::new()).boxed()),
                Some(Err(code)) => return httpht_status(code),
                None => {
                    if tokio::time::timeout_at(wait_deadline, notified)
                        .await
                        .is_err()
                    {
                        drop(inflight_guard);
                        sess.close();
                        self.remove_session(&sess.sid);
                        return httpht_status(StatusCode::BAD_REQUEST);
                    }
                }
            }
        }
    }

    fn handle_pull(&self, sess: Arc<ServerSession>, seq: u32) -> Response<BoxBody> {
        let seq64 = seq as u64;
        {
            let mut st = sess.state.lock();
            if st.closed || seq64 < st.next_pull_seq {
                return httpht_status(StatusCode::NOT_FOUND);
            }
            st.next_pull_seq = seq64 + 1;
            st.last_active = Instant::now();
        }
        sess.down_notify.notify_waiters();

        let (tx, rx) = mpsc::channel::<std::result::Result<Frame<Bytes>, Infallible>>(16);
        tokio::spawn(async move {
            let jitter_ms = OsRng.gen_range(0..PULL_MIN.as_millis() as u64);
            let deadline =
                tokio::time::Instant::now() + PULL_MIN + Duration::from_millis(jitter_ms);
            loop {
                let notified = sess.down_notify.notified();
                tokio::pin!(notified);
                notified.as_mut().enable();
                let chunk_and_waker = {
                    let mut st = sess.state.lock();
                    if st.closed || st.next_pull_seq != seq64 + 1 {
                        None
                    } else if !st.down.is_empty() {
                        let take = st.down.len().min(64 * 1024);
                        let mut data = Vec::with_capacity(take);
                        let (a, b) = st.down.as_slices();
                        if a.len() >= take {
                            data.extend_from_slice(&a[..take]);
                        } else {
                            data.extend_from_slice(a);
                            data.extend_from_slice(&b[..take - a.len()]);
                        }
                        st.down.drain(..take);
                        st.last_active = Instant::now();
                        Some(Some((Bytes::from(data), st.write_waker.take())))
                    } else {
                        Some(None)
                    }
                };
                match chunk_and_waker {
                    None => {
                        sess.down_notify.notify_waiters();
                        return;
                    }
                    Some(Some((bytes, ww))) => {
                        if let Some(w) = ww {
                            w.wake();
                        }
                        if tx.send(Ok(Frame::data(bytes))).await.is_err() {
                            sess.close();
                            return;
                        }
                    }
                    Some(None) => {
                        if tokio::time::Instant::now() >= deadline {
                            return;
                        }
                        tokio::select! {
                            _ = notified => {}
                            _ = tokio::time::sleep_until(deadline) => return,
                            _ = tx.closed() => return,
                        }
                    }
                }
            }
        });

        let stream = futures_util::stream::unfold(rx, |mut rx| async move {
            rx.recv().await.map(|item| (item, rx))
        });
        ok_headers(StreamBody::new(stream).boxed())
    }

    async fn handle_fallback(&self, req: Request<Incoming>, peer: SocketAddr) -> Response<BoxBody> {
        let Some(fb) = &self.fallback else {
            return empty_status(StatusCode::NOT_FOUND);
        };
        let Ok(fb_permit) = Arc::clone(&self.fb_sem).try_acquire_owned() else {
            return empty_status(StatusCode::SERVICE_UNAVAILABLE);
        };
        let flow = Flow::new(
            Target::new(fb.server.as_str(), fb.port),
            Origin::new(&self.inbound_name, peer),
        );
        let dialed = tokio::time::timeout(FALLBACK_DIAL_TIMEOUT, async {
            let tcp = self.handler.connect(flow).await?;
            let upstream_io: Stream = if let Some(connector) = &self.fallback_tls {
                let sn = ServerName::try_from(fb.server.clone())?;
                let tls_stream = connector.connect(sn, tcp).await?;
                Box::new(tls_stream)
            } else {
                tcp
            };
            let pair = hyper::client::conn::http1::handshake(TokioIo::new(upstream_io)).await?;
            Ok::<_, anyhow::Error>(pair)
        })
        .await;
        let Ok(Ok((mut sender, conn))) = dialed else {
            return empty_status(StatusCode::BAD_GATEWAY);
        };
        tokio::spawn(async move {
            let _ = conn.await;
        });

        let (mut parts, body) = req.into_parts();
        let orig_pq = parts
            .uri
            .path_and_query()
            .map(|pq| pq.as_str())
            .unwrap_or("/");
        let joined_pq = if fb.path_prefix.is_empty() {
            orig_pq.to_owned()
        } else if orig_pq.starts_with('/') {
            format!("{}{orig_pq}", fb.path_prefix)
        } else {
            format!("{}/{orig_pq}", fb.path_prefix)
        };
        let Ok(new_uri) = Uri::try_from(joined_pq) else {
            return empty_status(StatusCode::BAD_REQUEST);
        };
        parts.uri = new_uri;
        parts.version = http::Version::HTTP_11;
        if let Some(host_hdr) = &fb.host_header
            && let Ok(hv) = HeaderValue::from_str(host_hdr)
        {
            parts.headers.insert(http::header::HOST, hv);
        }
        let proxied_req = Request::from_parts(parts, body);
        match tokio::time::timeout(Duration::from_secs(30), sender.send_request(proxied_req)).await
        {
            Ok(Ok(resp)) => {
                let (rparts, rbody) = resp.into_parts();
                let stream = futures_util::stream::unfold(
                    (rbody, fb_permit),
                    |(mut b, permit)| async move {
                        match tokio::time::timeout(FALLBACK_BODY_IDLE, b.frame()).await {
                            Ok(Some(Ok(frame))) => Some((Ok(frame), (b, permit))),
                            _ => None,
                        }
                    },
                );
                Response::from_parts(rparts, StreamBody::new(stream).boxed())
            }
            _ => empty_status(StatusCode::BAD_GATEWAY),
        }
    }
}

fn ok_headers(body: BoxBody) -> Response<BoxBody> {
    httpht_response(StatusCode::OK, body)
}

fn httpht_status(status: StatusCode) -> Response<BoxBody> {
    httpht_response(status, Full::new(Bytes::new()).boxed())
}

fn httpht_response(status: StatusCode, body: BoxBody) -> Response<BoxBody> {
    let mut resp = Response::new(body);
    *resp.status_mut() = status;
    resp.headers_mut().insert(
        http::header::CACHE_CONTROL,
        HeaderValue::from_static("no-store"),
    );
    resp.headers_mut().insert(
        http::header::CONTENT_TYPE,
        HeaderValue::from_static("application/octet-stream"),
    );
    resp
}

fn empty_status(status: StatusCode) -> Response<BoxBody> {
    let mut resp = Response::new(Full::new(Bytes::new()).boxed());
    *resp.status_mut() = status;
    resp
}

// ============================================================================
// Client side (`HttphtClient` + `HttphtClientStream` over H1 / H2 / H3)
// ============================================================================

enum TransportSender {
    H1(Mutex<Vec<hyper::client::conn::http1::SendRequest<Full<Bytes>>>>),
    H2(hyper::client::conn::http2::SendRequest<Full<Bytes>>),
    H3 {
        sender: h3::client::SendRequest<h3_quinn::OpenStreams, Bytes>,
        conn: quinn::Connection,
        _endpoint: quinn::Endpoint,
    },
}

enum TransportKind {
    Tcp {
        tls: Option<(TlsConnector, ServerName<'static>)>,
    },
    H3 {
        quic_cfg: quinn::ClientConfig,
        sni: String,
    },
}

pub struct HttphtClient {
    token_key: [u8; 32],
    scheme: &'static str,
    authority: String,
    server: String,
    port: u16,
    upstream: Upstream,
    connect_opts: ConnectOptions,
    transport_kind: TransportKind,
    shared: tokio::sync::Mutex<Option<Arc<TransportSender>>>,
}

impl HttphtClient {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        server_key: &str,
        server: String,
        port: u16,
        http_host: String,
        use_tls: bool,
        use_h3: bool,
        tls_opts: &ClientTls,
        sni: String,
        upstream: Upstream,
        connect_opts: ConnectOptions,
    ) -> Result<Arc<Self>> {
        let transport_kind = if use_h3 {
            ensure!(use_tls, "sudoku httpht HTTP/3 requires tls: true");
            let quic_cfg = build_h3_client_config(tls_opts, &sni)?;
            TransportKind::H3 { quic_cfg, sni }
        } else if use_tls {
            let cfg = build_client_tls_config(tls_opts, &sni)?;
            let server_name =
                ServerName::try_from(sni).context("invalid sudoku httpht TLS server-name")?;
            TransportKind::Tcp {
                tls: Some((TlsConnector::from(cfg), server_name)),
            }
        } else {
            TransportKind::Tcp { tls: None }
        };
        Ok(Arc::new(Self {
            token_key: derive_token_key(server_key),
            scheme: if use_tls { "https" } else { "http" },
            authority: http_host,
            server,
            port,
            upstream,
            connect_opts,
            transport_kind,
            shared: tokio::sync::Mutex::new(None),
        }))
    }

    pub async fn reset(&self) {
        let prev = self.shared.lock().await.take();
        if let Some(t) = prev
            && let TransportSender::H3 { conn, .. } = t.as_ref()
        {
            conn.close(0u32.into(), b"reset");
        }
    }

    pub fn open_stream(self: &Arc<Self>) -> HttphtClientStream {
        HttphtClientStream::spawn(Arc::clone(self))
    }

    async fn acquire_h2_or_h3(&self) -> Result<Option<Arc<TransportSender>>> {
        let mut guard = self.shared.lock().await;
        if let Some(existing) = guard.as_ref() {
            let alive = match existing.as_ref() {
                TransportSender::H2(s) => s.is_ready() || !s.is_closed(),
                TransportSender::H3 { conn, .. } => conn.close_reason().is_none(),
                TransportSender::H1(_) => true,
            };
            if alive {
                return Ok(Some(Arc::clone(existing)));
            }
            *guard = None;
        }

        match &self.transport_kind {
            TransportKind::H3 { quic_cfg, sni } => {
                let sender = self.dial_h3(quic_cfg.clone(), sni).await?;
                let arc = Arc::new(sender);
                *guard = Some(Arc::clone(&arc));
                Ok(Some(arc))
            }
            TransportKind::Tcp { tls } => {
                let tcp = self
                    .upstream
                    .tcp(&self.server, self.port, &self.connect_opts)
                    .await?;
                if let Some((connector, sn)) = tls {
                    let tls_stream = connector
                        .connect(sn.clone(), tcp)
                        .await
                        .context("sudoku httpht TLS handshake failed")?;
                    let is_h2 = tls_stream.get_ref().1.alpn_protocol() == Some(b"h2");
                    if is_h2 {
                        let (h2_sender, conn) = hyper::client::conn::http2::handshake(
                            TokioExecutor::new(),
                            TokioIo::new(tls_stream),
                        )
                        .await
                        .context("sudoku httpht HTTP/2 handshake failed")?;
                        tokio::spawn(async move {
                            let _ = conn.await;
                        });
                        let arc = Arc::new(TransportSender::H2(h2_sender));
                        *guard = Some(Arc::clone(&arc));
                        return Ok(Some(arc));
                    }
                    let (h1_sender, conn) =
                        hyper::client::conn::http1::handshake(TokioIo::new(tls_stream))
                            .await
                            .context("sudoku httpht HTTP/1.1 handshake failed")?;
                    tokio::spawn(async move {
                        let _ = conn.await;
                    });
                    let arc = Arc::new(TransportSender::H1(Mutex::new(vec![h1_sender])));
                    *guard = Some(Arc::clone(&arc));
                    Ok(Some(arc))
                } else {
                    let (h1_sender, conn) =
                        hyper::client::conn::http1::handshake(TokioIo::new(tcp))
                            .await
                            .context("sudoku httpht HTTP/1.1 handshake failed")?;
                    tokio::spawn(async move {
                        let _ = conn.await;
                    });
                    let arc = Arc::new(TransportSender::H1(Mutex::new(vec![h1_sender])));
                    *guard = Some(Arc::clone(&arc));
                    Ok(Some(arc))
                }
            }
        }
    }

    async fn dial_h1_one(&self) -> Result<hyper::client::conn::http1::SendRequest<Full<Bytes>>> {
        let tcp = self
            .upstream
            .tcp(&self.server, self.port, &self.connect_opts)
            .await?;
        let io: Stream = match &self.transport_kind {
            TransportKind::Tcp {
                tls: Some((connector, sn)),
            } => {
                let tls_stream = connector.connect(sn.clone(), tcp).await?;
                Box::new(tls_stream)
            }
            _ => tcp,
        };
        let (sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(io)).await?;
        tokio::spawn(async move {
            let _ = conn.await;
        });
        Ok(sender)
    }

    async fn dial_h3(&self, quic_cfg: quinn::ClientConfig, sni: &str) -> Result<TransportSender> {
        let runtime = quinn::default_runtime().context("no tokio runtime for quinn")?;
        let (endpoint, remote_addr) = if self.upstream.dialer.is_some() {
            let assoc = self
                .upstream
                .udp(&self.server, self.port, &self.connect_opts)
                .await?;
            let synthetic: SocketAddr = ([192, 0, 2, 1], self.port).into();
            let sock = Arc::new(TunnelUdpSocket::new(assoc, synthetic));
            let ep = quinn::Endpoint::new_with_abstract_socket(
                quinn::EndpointConfig::default(),
                None,
                sock,
                runtime,
            )?;
            (ep, synthetic)
        } else {
            let addrs = self.upstream.addresses(&self.server, self.port).await?;
            let remote = *addrs
                .first()
                .context("sudoku httpht H3: no server address resolved")?;
            let std_sock = self.upstream.open_udp(remote.is_ipv4(), 4 * 1024 * 1024)?;
            let ep =
                quinn::Endpoint::new(quinn::EndpointConfig::default(), None, std_sock, runtime)?;
            (ep, remote)
        };
        let connect_sni = strip_host_port(sni);
        let conn = tokio::time::timeout(
            Duration::from_secs(15),
            endpoint.connect_with(quic_cfg, remote_addr, connect_sni)?,
        )
        .await
        .map_err(|_| anyhow::anyhow!("sudoku httpht H3 connect timeout"))??;

        let (mut driver, sender) = h3::client::builder()
            .send_grease(false)
            .build(h3_quinn::Connection::new(conn.clone()))
            .await
            .map_err(|e| anyhow::anyhow!("sudoku httpht H3 handshake failed: {e}"))?;
        tokio::spawn(async move {
            let _ = driver.wait_idle().await;
        });
        Ok(TransportSender::H3 {
            sender,
            conn,
            _endpoint: endpoint,
        })
    }

    async fn post_push(&self, token_str: &str, payload: Bytes) -> Result<()> {
        let shared = self
            .acquire_h2_or_h3()
            .await?
            .context("no httpht transport")?;
        match shared.as_ref() {
            TransportSender::H1(pool) => {
                let popped = pool.lock().pop();
                let mut sender = match popped {
                    Some(mut s) => {
                        if s.ready().await.is_ok() {
                            s
                        } else {
                            self.dial_h1_one().await?
                        }
                    }
                    None => self.dial_h1_one().await?,
                };
                let req = Request::builder()
                    .method(Method::POST)
                    .uri(format!("/{token_str}"))
                    .header(http::header::HOST, &self.authority)
                    .header(http::header::CONTENT_TYPE, "application/octet-stream")
                    .body(Full::new(payload))?;
                let resp = sender.send_request(req).await?;
                ensure!(
                    resp.status() == StatusCode::OK,
                    "sudoku httpht push unexpected status {}",
                    resp.status()
                );
                let _ = resp.into_body().collect().await;
                let mut guard = pool.lock();
                if guard.len() < 2 * PUSHERS + 2 {
                    guard.push(sender);
                }
                Ok(())
            }
            TransportSender::H2(h2_base) => {
                let mut sender = h2_base.clone();
                sender.ready().await?;
                let uri = format!("{}://{}/{token_str}", self.scheme, self.authority);
                let req = Request::builder()
                    .method(Method::POST)
                    .uri(uri)
                    .header(http::header::CONTENT_TYPE, "application/octet-stream")
                    .body(Full::new(payload))?;
                let resp = sender.send_request(req).await?;
                ensure!(
                    resp.status() == StatusCode::OK,
                    "sudoku httpht H2 push unexpected status {}",
                    resp.status()
                );
                let _ = resp.into_body().collect().await;
                Ok(())
            }
            TransportSender::H3 { sender, .. } => {
                let mut h3_sender = sender.clone();
                let uri = format!("{}://{}/{token_str}", self.scheme, self.authority);
                let req = Request::builder()
                    .method(Method::POST)
                    .uri(uri)
                    .header(http::header::CONTENT_TYPE, "application/octet-stream")
                    .body(())?;
                let mut req_stream = h3_sender
                    .send_request(req)
                    .await
                    .map_err(|e| anyhow::anyhow!("sudoku httpht H3 push request failed: {e}"))?;
                if !payload.is_empty() {
                    req_stream
                        .send_data(payload)
                        .await
                        .map_err(|e| anyhow::anyhow!("sudoku httpht H3 push data failed: {e}"))?;
                }
                req_stream
                    .finish()
                    .await
                    .map_err(|e| anyhow::anyhow!("sudoku httpht H3 push finish failed: {e}"))?;
                let resp = req_stream
                    .recv_response()
                    .await
                    .map_err(|e| anyhow::anyhow!("sudoku httpht H3 push response failed: {e}"))?;
                ensure!(
                    resp.status() == StatusCode::OK,
                    "sudoku httpht H3 push unexpected status {}",
                    resp.status()
                );
                while req_stream
                    .recv_data()
                    .await
                    .map_err(|e| anyhow::anyhow!("sudoku httpht H3 push drain: {e}"))?
                    .is_some()
                {}
                Ok(())
            }
        }
    }

    async fn post_pull_once(
        &self,
        token_str: &str,
        shared_state: &Arc<ClientStreamShared>,
    ) -> Result<()> {
        let shared = self
            .acquire_h2_or_h3()
            .await?
            .context("no httpht transport")?;
        match shared.as_ref() {
            TransportSender::H1(pool) => {
                let popped = pool.lock().pop();
                let mut sender = match popped {
                    Some(mut s) => {
                        if s.ready().await.is_ok() {
                            s
                        } else {
                            self.dial_h1_one().await?
                        }
                    }
                    None => self.dial_h1_one().await?,
                };
                let req = Request::builder()
                    .method(Method::POST)
                    .uri(format!("/{token_str}"))
                    .header(http::header::HOST, &self.authority)
                    .header(http::header::CONTENT_TYPE, "application/octet-stream")
                    .body(Full::new(Bytes::new()))?;
                let resp = sender.send_request(req).await?;
                ensure!(
                    resp.status() == StatusCode::OK,
                    "sudoku httpht pull status {}",
                    resp.status()
                );
                let mut body = resp.into_body();
                while let Some(frame) = body.frame().await {
                    let frame = frame?;
                    if let Ok(data) = frame.into_data()
                        && !data.is_empty()
                    {
                        shared_state.push_incoming(&data).await?;
                    }
                }
                let mut guard = pool.lock();
                if guard.len() < 2 * PUSHERS + 2 {
                    guard.push(sender);
                }
                Ok(())
            }
            TransportSender::H2(h2_base) => {
                let mut sender = h2_base.clone();
                sender.ready().await?;
                let uri = format!("{}://{}/{token_str}", self.scheme, self.authority);
                let req = Request::builder()
                    .method(Method::POST)
                    .uri(uri)
                    .header(http::header::CONTENT_TYPE, "application/octet-stream")
                    .body(Full::new(Bytes::new()))?;
                let resp = sender.send_request(req).await?;
                ensure!(
                    resp.status() == StatusCode::OK,
                    "sudoku httpht H2 pull status {}",
                    resp.status()
                );
                let mut body = resp.into_body();
                while let Some(frame) = body.frame().await {
                    let frame = frame?;
                    if let Ok(data) = frame.into_data()
                        && !data.is_empty()
                    {
                        shared_state.push_incoming(&data).await?;
                    }
                }
                Ok(())
            }
            TransportSender::H3 { sender, .. } => {
                let mut h3_sender = sender.clone();
                let uri = format!("{}://{}/{token_str}", self.scheme, self.authority);
                let req = Request::builder()
                    .method(Method::POST)
                    .uri(uri)
                    .header(http::header::CONTENT_TYPE, "application/octet-stream")
                    .body(())?;
                let mut req_stream = h3_sender
                    .send_request(req)
                    .await
                    .map_err(|e| anyhow::anyhow!("sudoku httpht H3 pull send: {e}"))?;
                req_stream
                    .finish()
                    .await
                    .map_err(|e| anyhow::anyhow!("sudoku httpht H3 pull finish: {e}"))?;
                let resp = req_stream
                    .recv_response()
                    .await
                    .map_err(|e| anyhow::anyhow!("sudoku httpht H3 pull resp: {e}"))?;
                ensure!(
                    resp.status() == StatusCode::OK,
                    "sudoku httpht H3 pull status {}",
                    resp.status()
                );
                while let Some(mut chunk) = req_stream
                    .recv_data()
                    .await
                    .map_err(|e| anyhow::anyhow!("sudoku httpht H3 pull data: {e}"))?
                {
                    while chunk.has_remaining() {
                        let slice = chunk.chunk();
                        let len = slice.len();
                        shared_state.push_incoming(slice).await?;
                        chunk.advance(len);
                    }
                }
                Ok(())
            }
        }
    }
}

struct ClientInner {
    rx_buf: VecDeque<u8>,
    tx_buf: VecDeque<u8>,
    next_seq: u32,
    low_seq: u32,
    acks: BTreeMap<u32, ()>,
    err: Option<String>,
    closed: bool,
    read_waker: Option<Waker>,
    write_waker: Option<Waker>,
}

struct ClientStreamShared {
    sid: [u8; 16],
    inner: Mutex<ClientInner>,
    tx_notify: Notify,
    rx_drained: Notify,
    done: Notify,
    aborted: AtomicBool,
}

impl ClientStreamShared {
    fn fail(&self, msg: String) {
        let (rw, ww) = {
            let mut st = self.inner.lock();
            if st.err.is_some() || st.closed {
                return;
            }
            st.err = Some(msg);
            self.aborted.store(true, Ordering::Release);
            (st.read_waker.take(), st.write_waker.take())
        };
        if let Some(w) = rw {
            w.wake();
        }
        if let Some(w) = ww {
            w.wake();
        }
        self.tx_notify.notify_waiters();
        self.rx_drained.notify_waiters();
        self.done.notify_waiters();
    }

    async fn push_incoming(&self, data: &[u8]) -> Result<()> {
        loop {
            let drained = self.rx_drained.notified();
            let done = self.done.notified();
            tokio::pin!(drained);
            tokio::pin!(done);
            drained.as_mut().enable();
            done.as_mut().enable();
            let outcome = {
                let mut st = self.inner.lock();
                if st.closed || st.err.is_some() {
                    return Err(anyhow::anyhow!("sudoku httpht stream closed"));
                }
                if st.rx_buf.len() >= MAX_BUFFER {
                    None
                } else {
                    st.rx_buf.extend(data);
                    Some(st.read_waker.take())
                }
            };
            if let Some(rw) = outcome {
                if let Some(w) = rw {
                    w.wake();
                }
                return Ok(());
            }
            tokio::select! {
                _ = drained => {}
                _ = done => bail!("sudoku httpht stream closed"),
            }
        }
    }
}

pub struct HttphtClientStream {
    shared: Arc<ClientStreamShared>,
}

impl HttphtClientStream {
    fn spawn(client: Arc<HttphtClient>) -> Self {
        let sid = random_bytes::<16>();
        let shared = Arc::new(ClientStreamShared {
            sid,
            inner: Mutex::new(ClientInner {
                rx_buf: VecDeque::new(),
                tx_buf: VecDeque::new(),
                next_seq: 0,
                low_seq: 0,
                acks: BTreeMap::new(),
                err: None,
                closed: false,
                read_waker: None,
                write_waker: None,
            }),
            tx_notify: Notify::new(),
            rx_drained: Notify::new(),
            done: Notify::new(),
            aborted: AtomicBool::new(false),
        });

        let c_pull = Arc::clone(&client);
        let s_pull = Arc::clone(&shared);
        tokio::spawn(async move {
            let mut seq = 0u32;
            loop {
                let done = s_pull.done.notified();
                tokio::pin!(done);
                done.as_mut().enable();
                if s_pull.aborted.load(Ordering::Acquire) {
                    return;
                }
                let tok = Token {
                    sid: s_pull.sid,
                    kind: KIND_PULL,
                    seq,
                }
                .encode(&c_pull.token_key);
                let res = tokio::select! {
                    r = c_pull.post_pull_once(&tok, &s_pull) => r,
                    _ = done => return,
                };
                if let Err(e) = res {
                    s_pull.fail(e.to_string());
                    return;
                }
                seq = seq.wrapping_add(1);
            }
        });

        for _ in 0..PUSHERS {
            let c_push = Arc::clone(&client);
            let s_push = Arc::clone(&shared);
            tokio::spawn(async move {
                loop {
                    let notified = s_push.tx_notify.notified();
                    let done = s_push.done.notified();
                    tokio::pin!(notified);
                    tokio::pin!(done);
                    notified.as_mut().enable();
                    done.as_mut().enable();
                    let job = {
                        let mut st = s_push.inner.lock();
                        if st.closed || st.err.is_some() {
                            return;
                        }
                        if st.tx_buf.is_empty()
                            || st.next_seq.wrapping_sub(st.low_seq) >= PUSH_WINDOW
                        {
                            None
                        } else {
                            let take = st.tx_buf.len().min(MAX_PUSH);
                            let mut payload = Vec::with_capacity(take);
                            let (a, b) = st.tx_buf.as_slices();
                            if a.len() >= take {
                                payload.extend_from_slice(&a[..take]);
                            } else {
                                payload.extend_from_slice(a);
                                payload.extend_from_slice(&b[..take - a.len()]);
                            }
                            st.tx_buf.drain(..take);
                            let seq = st.next_seq;
                            st.next_seq = st.next_seq.wrapping_add(1);
                            let ww = st.write_waker.take();
                            Some((seq, Bytes::from(payload), ww))
                        }
                    };
                    let Some((seq, payload, ww)) = job else {
                        tokio::select! {
                            _ = notified => continue,
                            _ = done => return,
                        }
                    };
                    if let Some(w) = ww {
                        w.wake();
                    }
                    let tok = Token {
                        sid: s_push.sid,
                        kind: KIND_PUSH,
                        seq,
                    }
                    .encode(&c_push.token_key);
                    let done_req = s_push.done.notified();
                    tokio::pin!(done_req);
                    done_req.as_mut().enable();
                    if s_push.aborted.load(Ordering::Acquire) {
                        return;
                    }
                    let res = tokio::select! {
                        r = c_push.post_push(&tok, payload) => r,
                        _ = done_req => return,
                    };
                    if let Err(e) = res {
                        s_push.fail(e.to_string());
                        return;
                    }
                    {
                        let mut st = s_push.inner.lock();
                        st.acks.insert(seq, ());
                        while {
                            let seq = st.low_seq;
                            st.acks.remove(&seq).is_some()
                        } {
                            st.low_seq = st.low_seq.wrapping_add(1);
                        }
                        if let Some(w) = st.write_waker.take() {
                            w.wake();
                        }
                    }
                    s_push.tx_notify.notify_waiters();
                }
            });
        }

        Self { shared }
    }
}

impl AsyncRead for HttphtClientStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        let mut drained = false;
        let poll = {
            let mut st = self.shared.inner.lock();
            if !st.rx_buf.is_empty() {
                let n = st.rx_buf.len().min(buf.remaining());
                let (a, b) = st.rx_buf.as_slices();
                if a.len() >= n {
                    buf.put_slice(&a[..n]);
                } else {
                    buf.put_slice(a);
                    buf.put_slice(&b[..n - a.len()]);
                }
                st.rx_buf.drain(..n);
                drained = true;
                Poll::Ready(Ok(()))
            } else if let Some(err) = &st.err {
                Poll::Ready(Err(io::Error::new(io::ErrorKind::BrokenPipe, err.clone())))
            } else if st.closed {
                Poll::Ready(Ok(()))
            } else {
                register_waker(&mut st.read_waker, cx.waker());
                Poll::Pending
            }
        };
        if drained {
            self.shared.rx_drained.notify_waiters();
        }
        poll
    }
}

impl AsyncWrite for HttphtClientStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        let poll = {
            let mut st = self.shared.inner.lock();
            if let Some(err) = &st.err {
                return Poll::Ready(Err(io::Error::new(io::ErrorKind::BrokenPipe, err.clone())));
            }
            if st.closed {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::BrokenPipe,
                    "sudoku httpht: write after close",
                )));
            }
            if st.tx_buf.len() >= MAX_BUFFER {
                register_waker(&mut st.write_waker, cx.waker());
                Poll::Pending
            } else {
                let room = (MAX_BUFFER - st.tx_buf.len()).max(1);
                let n = buf.len().min(room);
                st.tx_buf.extend(&buf[..n]);
                Poll::Ready(Ok(n))
            }
        };
        if matches!(poll, Poll::Ready(Ok(_))) {
            self.shared.tx_notify.notify_waiters();
        }
        poll
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let mut st = self.shared.inner.lock();
        if let Some(err) = &st.err {
            return Poll::Ready(Err(io::Error::new(io::ErrorKind::BrokenPipe, err.clone())));
        }
        if st.tx_buf.is_empty() {
            Poll::Ready(Ok(()))
        } else {
            register_waker(&mut st.write_waker, cx.waker());
            self.shared.tx_notify.notify_waiters();
            Poll::Pending
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let mut st = self.shared.inner.lock();
        if let Some(err) = &st.err {
            return Poll::Ready(Err(io::Error::new(io::ErrorKind::BrokenPipe, err.clone())));
        }
        if !st.tx_buf.is_empty() || st.low_seq != st.next_seq {
            register_waker(&mut st.write_waker, cx.waker());
            self.shared.tx_notify.notify_waiters();
            return Poll::Pending;
        }
        st.closed = true;
        self.shared.aborted.store(true, Ordering::Release);
        drop(st);
        self.shared.done.notify_waiters();
        Poll::Ready(Ok(()))
    }
}

impl Drop for HttphtClientStream {
    fn drop(&mut self) {
        let (rw, ww) = {
            let mut st = self.shared.inner.lock();
            if st.closed {
                return;
            }
            st.closed = true;
            self.shared.aborted.store(true, Ordering::Release);
            (st.read_waker.take(), st.write_waker.take())
        };
        if let Some(w) = rw {
            w.wake();
        }
        if let Some(w) = ww {
            w.wake();
        }
        self.shared.tx_notify.notify_waiters();
        self.shared.rx_drained.notify_waiters();
        self.shared.done.notify_waiters();
    }
}

fn register_waker(slot: &mut Option<Waker>, new_waker: &Waker) {
    if slot.as_ref().is_none_or(|w| !w.will_wake(new_waker)) {
        *slot = Some(new_waker.clone());
    }
}
