use std::collections::BTreeMap;
use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::task::{Context, Poll};
use std::time::Duration;

use anyhow::Result;
use calibox_transport::net::{Congestion, accept_with, listen_tcp_with_interface};
use calibox_transport::{Flow, Handler, Origin, Stream, Target};
use subtle::ConstantTimeEq;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, ReadBuf};
use tokio::net::TcpListener;
use tokio::sync::Semaphore;
use tokio_rustls::TlsAcceptor;
use tracing::{debug, warn};

use crate::config::{FallbackTarget, Inbound};
use crate::frame::sha256_password;
use crate::padding::PaddingFactory;
use crate::session::Session;
use crate::tls::build_server_config;

/// Exact `forked/sing-box` commit `3451eb20c` first-read timeout after TLS handshake.
pub const FIRST_READ_TIMEOUT: Duration = Duration::from_secs(60);
pub const HANDSHAKE_CONCURRENCY_LIMIT: usize = 512;
pub const FALLBACK_CONCURRENCY_LIMIT: usize = 256;
const FALLBACK_DIAL_TIMEOUT: Duration = Duration::from_secs(10);
const FALLBACK_IDLE_TIMEOUT: Duration = Duration::from_secs(60);

struct AuthTable {
    entries: Vec<([u8; 32], usize)>,
}

impl AuthTable {
    fn from_inbound(config: &Inbound) -> Self {
        let entries = config
            .users
            .iter()
            .enumerate()
            .map(|(idx, u)| (sha256_password(&u.password), idx))
            .collect();
        Self { entries }
    }

    fn lookup(&self, candidate: &[u8; 32]) -> Option<usize> {
        let mut matched: Option<usize> = None;
        for (hash, idx) in &self.entries {
            if bool::from(hash.ct_eq(candidate)) {
                matched = Some(*idx);
            }
        }
        matched
    }
}

/// Stream wrapper that replays already-read prefix bytes before reading from `inner`.
struct PrefixedIo {
    prefix: Vec<u8>,
    pos: usize,
    inner: Stream,
    activity: Arc<AtomicU64>,
}

impl PrefixedIo {
    fn new(prefix: Vec<u8>, inner: Stream, activity: Arc<AtomicU64>) -> Self {
        Self {
            prefix,
            pos: 0,
            inner,
            activity,
        }
    }
}

impl AsyncRead for PrefixedIo {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.pos < self.prefix.len() {
            let remaining = &self.prefix[self.pos..];
            let n = remaining.len().min(buf.remaining());
            buf.put_slice(&remaining[..n]);
            self.pos += n;
            if n > 0 {
                self.activity.fetch_add(1, Ordering::Relaxed);
            }
            return Poll::Ready(Ok(()));
        }
        let before = buf.filled().len();
        let poll = Pin::new(&mut self.inner).poll_read(cx, buf);
        if buf.filled().len() > before {
            self.activity.fetch_add(1, Ordering::Relaxed);
        }
        poll
    }
}

impl AsyncWrite for PrefixedIo {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let poll = Pin::new(&mut self.inner).poll_write(cx, buf);
        if let Poll::Ready(Ok(n)) = &poll
            && *n > 0
        {
            self.activity.fetch_add(1, Ordering::Relaxed);
        }
        poll
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

pub async fn serve(
    listen: SocketAddr,
    name: String,
    config: Inbound,
    handler: Arc<dyn Handler>,
) -> Result<()> {
    prepare(listen, name, config, handler).await?.await
}

pub async fn prepare(
    listen: SocketAddr,
    name: String,
    config: Inbound,
    handler: Arc<dyn Handler>,
) -> Result<impl Future<Output = Result<()>> + Send + 'static> {
    prepare_with_interface(listen, name, config, None, handler).await
}

pub async fn prepare_with_interface(
    listen: SocketAddr,
    name: String,
    config: Inbound,
    interface: Option<&str>,
    handler: Arc<dyn Handler>,
) -> Result<impl Future<Output = Result<()>> + Send + 'static + use<>> {
    config.check()?;
    let listener = listen_tcp_with_interface(listen, config.tfo.for_listener(), interface)?;
    prepare_with_listener(listener, name, config, handler)
}

pub fn prepare_with_listener(
    listener: TcpListener,
    name: String,
    config: Inbound,
    handler: Arc<dyn Handler>,
) -> Result<impl Future<Output = Result<()>> + Send + 'static> {
    let listener = Arc::new(listener);
    prepare_with_accept(
        move || {
            let listener = Arc::clone(&listener);
            async move { listener.accept().await }
        },
        name,
        config,
        handler,
    )
}

pub(crate) fn prepare_with_accept<A, Fut>(
    mut accept_fn: A,
    name: String,
    config: Inbound,
    handler: Arc<dyn Handler>,
) -> Result<impl Future<Output = Result<()>> + Send + 'static>
where
    A: FnMut() -> Fut + Send + 'static,
    Fut: Future<Output = io::Result<(tokio::net::TcpStream, SocketAddr)>> + Send,
{
    config.check()?;
    let auth = Arc::new(AuthTable::from_inbound(&config));
    let padding = Arc::new(match &config.padding_scheme {
        Some(lines) if !lines.is_empty() => PaddingFactory::from_lines(lines)?,
        _ => PaddingFactory::default_scheme(),
    });
    let acceptor = match &config.tls {
        Some(tls) => Some(TlsAcceptor::from(build_server_config(tls)?)),
        None => None,
    };
    let fallback = config.fallback.clone();
    let fallback_for_alpn = config.fallback_for_alpn.clone();
    let allow_udp = config.allow_udp;
    let congestion: Option<Congestion> = config.congestion.map(|c| c.with_name("inbound", &name));

    let handshake_limit = Arc::new(Semaphore::new(HANDSHAKE_CONCURRENCY_LIMIT));
    let fallback_limit = Arc::new(Semaphore::new(FALLBACK_CONCURRENCY_LIMIT));
    Ok(async move {
        loop {
            let (tcp, peer) = accept_with(&mut accept_fn).await?;
            let Ok(permit) = handshake_limit.clone().try_acquire_owned() else {
                debug!("anytls inbound handshake limit reached; dropping {peer}");
                drop(tcp);
                continue;
            };
            let _ = tcp.set_nodelay(true);
            if let Some(cc) = &congestion {
                cc.apply(&tcp);
            }
            let auth = Arc::clone(&auth);
            let padding = Arc::clone(&padding);
            let acceptor = acceptor.clone();
            let handler = Arc::clone(&handler);
            let name = name.clone();
            let fallback = fallback.clone();
            let fallback_for_alpn = fallback_for_alpn.clone();
            let fallback_limit = Arc::clone(&fallback_limit);
            tokio::spawn(async move {
                if let Err(e) = handle_connection(
                    tcp,
                    peer,
                    name,
                    acceptor,
                    auth,
                    allow_udp,
                    padding,
                    fallback,
                    fallback_for_alpn,
                    fallback_limit,
                    handler,
                    permit,
                )
                .await
                {
                    debug!("anytls inbound connection from {peer} ended: {e}");
                }
            });
        }
    })
}

enum PreAuthOutcome {
    Closed,
    Fallback {
        stream: Stream,
        negotiated_alpn: Option<String>,
        prefix: Vec<u8>,
    },
    Authenticated {
        stream: Stream,
        user_index: usize,
    },
}

#[allow(clippy::too_many_arguments)]
async fn handle_connection(
    tcp: tokio::net::TcpStream,
    peer: SocketAddr,
    inbound_name: String,
    acceptor: Option<TlsAcceptor>,
    auth: Arc<AuthTable>,
    allow_udp: bool,
    padding: Arc<PaddingFactory>,
    fallback: Option<FallbackTarget>,
    fallback_for_alpn: Option<BTreeMap<String, FallbackTarget>>,
    fallback_limit: Arc<Semaphore>,
    handler: Arc<dyn Handler>,
    handshake_permit: tokio::sync::OwnedSemaphorePermit,
) -> Result<()> {
    let pre_auth = tokio::time::timeout(FIRST_READ_TIMEOUT, async {
        let (mut stream, negotiated_alpn): (Stream, Option<String>) = match acceptor {
            Some(acc) => {
                let tls_stream = acc.accept(tcp).await?;
                let alpn = tls_stream
                    .get_ref()
                    .1
                    .alpn_protocol()
                    .map(|b| String::from_utf8_lossy(b).into_owned());
                (Box::new(tls_stream), alpn)
            }
            None => (Box::new(tcp), None),
        };
        let mut prefix = Vec::with_capacity(32);
        let mut tmp = [0u8; 32];
        match stream.read(&mut tmp).await {
            Ok(0) => return Ok::<_, anyhow::Error>(PreAuthOutcome::Closed),
            Ok(n) => prefix.extend_from_slice(&tmp[..n]),
            Err(e) => return Err(e.into()),
        }
        while prefix.len() < 32 {
            let need = 32 - prefix.len();
            match tokio::time::timeout(Duration::from_millis(500), stream.read(&mut tmp[..need]))
                .await
            {
                Ok(Ok(0)) | Err(_) => {
                    return Ok(PreAuthOutcome::Fallback {
                        stream,
                        negotiated_alpn,
                        prefix,
                    });
                }
                Ok(Ok(n)) => prefix.extend_from_slice(&tmp[..n]),
                Ok(Err(e)) => return Err(e.into()),
            }
        }

        let hash: [u8; 32] = prefix[..32].try_into().expect("32 bytes");
        let Some(user_index) = auth.lookup(&hash) else {
            return Ok(PreAuthOutcome::Fallback {
                stream,
                negotiated_alpn,
                prefix,
            });
        };

        // Read and discard `padding0` before releasing the pre-auth permit.
        let pad0_len = u64::from(stream.read_u16().await?);
        if pad0_len > 0 {
            let mut limited = (&mut stream).take(pad0_len);
            let copied = tokio::io::copy(&mut limited, &mut tokio::io::sink()).await?;
            if copied < pad0_len {
                return Ok(PreAuthOutcome::Closed);
            }
        }
        Ok(PreAuthOutcome::Authenticated { stream, user_index })
    })
    .await;
    drop(handshake_permit);

    match pre_auth {
        Err(_) | Ok(Ok(PreAuthOutcome::Closed)) => Ok(()),
        Ok(Err(e)) => Err(e),
        Ok(Ok(PreAuthOutcome::Fallback {
            stream,
            negotiated_alpn,
            prefix,
        })) => {
            maybe_fallback(
                stream,
                prefix,
                peer,
                inbound_name,
                negotiated_alpn,
                fallback,
                fallback_for_alpn,
                fallback_limit,
                handler,
            )
            .await
        }
        Ok(Ok(PreAuthOutcome::Authenticated { stream, user_index })) => {
            Session::run_server(
                stream,
                inbound_name,
                peer,
                user_index,
                allow_udp,
                padding,
                handler,
            )
            .await
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn maybe_fallback(
    stream: Stream,
    prefix: Vec<u8>,
    peer: SocketAddr,
    inbound_name: String,
    alpn: Option<String>,
    fallback: Option<FallbackTarget>,
    fallback_for_alpn: Option<BTreeMap<String, FallbackTarget>>,
    fallback_limit: Arc<Semaphore>,
    handler: Arc<dyn Handler>,
) -> Result<()> {
    // Match `forked/sing-box/protocol/anytls/inbound.go` fallback selection semantics.
    let target = if let Some(alpn_val) = alpn.as_deref().filter(|s| !s.is_empty()) {
        if let Some(map) = &fallback_for_alpn
            && !map.is_empty()
        {
            match map.get(alpn_val) {
                Some(t) => Some(t.clone()),
                None => return Ok(()),
            }
        } else {
            fallback
        }
    } else {
        fallback
    };

    let Some(fb) = target else {
        return Ok(());
    };

    let Ok(_permit) = fallback_limit.try_acquire_owned() else {
        debug!("anytls fallback limit reached; dropping {peer}");
        return Ok(());
    };

    let flow = Flow::new(
        Target::new(fb.server.as_str(), fb.port),
        Origin::new(&inbound_name, peer),
    );
    let mut upstream =
        match tokio::time::timeout(FALLBACK_DIAL_TIMEOUT, handler.connect(flow)).await {
            Ok(Ok(upstream)) => upstream,
            Ok(Err(e)) => {
                warn!("anytls fallback dial failed for {peer}: {e}");
                return Ok(());
            }
            Err(_) => {
                warn!("anytls fallback dial timed out for {peer}");
                return Ok(());
            }
        };

    let activity = Arc::new(AtomicU64::new(0));
    let mut prefixed = PrefixedIo::new(prefix, stream, Arc::clone(&activity));
    let idle_watchdog = async {
        loop {
            let mark = activity.load(Ordering::Relaxed);
            tokio::time::sleep(FALLBACK_IDLE_TIMEOUT).await;
            if activity.load(Ordering::Relaxed) == mark {
                break;
            }
        }
    };
    tokio::select! {
        _ = tokio::io::copy_bidirectional(&mut prefixed, &mut upstream) => {}
        _ = idle_watchdog => {
            debug!("anytls fallback connection idle timeout for {peer}");
        }
    }
    Ok(())
}
