use std::collections::BTreeMap;
use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use anyhow::Result;
use calibox_transport::net::{Congestion, listen_tcp_with_interface};
use calibox_transport::{Flow, Handler, Origin, Stream, Target};
use subtle::ConstantTimeEq;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, ReadBuf};
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;
use tracing::{debug, warn};

use crate::config::{FallbackTarget, Inbound};
use crate::frame::sha256_password;
use crate::padding::PaddingFactory;
use crate::session::Session;
use crate::tls::build_server_config;

/// Exact `forked/sing-box` commit `3451eb20c` first-read timeout after TLS handshake.
pub const FIRST_READ_TIMEOUT: Duration = Duration::from_secs(60);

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
}

impl PrefixedIo {
    fn new(prefix: Vec<u8>, inner: Stream) -> Self {
        Self {
            prefix,
            pos: 0,
            inner,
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
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl AsyncWrite for PrefixedIo {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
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

    Ok(async move {
        loop {
            let (tcp, peer) = listener.accept().await?;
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
                    handler,
                )
                .await
                {
                    debug!("anytls inbound connection from {peer} ended: {e}");
                }
            });
        }
    })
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
    handler: Arc<dyn Handler>,
) -> Result<()> {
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

    // Read up to 32 bytes for SHA256(password), enforcing 60s first-read timeout.
    let mut prefix = Vec::with_capacity(32);
    let mut tmp = [0u8; 32];
    let first_read = tokio::time::timeout(FIRST_READ_TIMEOUT, stream.read(&mut tmp)).await;
    match first_read {
        Ok(Ok(0)) | Err(_) => return Ok(()), // EOF or 60s idle close like a web server
        Ok(Ok(n)) => prefix.extend_from_slice(&tmp[..n]),
        Ok(Err(e)) => return Err(e.into()),
    }

    while prefix.len() < 32 {
        let need = 32 - prefix.len();
        match tokio::time::timeout(Duration::from_millis(500), stream.read(&mut tmp[..need])).await
        {
            Ok(Ok(0)) | Err(_) => {
                return maybe_fallback(
                    PrefixedIo::new(prefix, stream),
                    peer,
                    inbound_name,
                    negotiated_alpn,
                    fallback,
                    fallback_for_alpn,
                    handler,
                )
                .await;
            }
            Ok(Ok(n)) => prefix.extend_from_slice(&tmp[..n]),
            Ok(Err(e)) => return Err(e.into()),
        }
    }

    let hash: [u8; 32] = prefix[..32].try_into().expect("32 bytes");
    let Some(user_index) = auth.lookup(&hash) else {
        return maybe_fallback(
            PrefixedIo::new(prefix, stream),
            peer,
            inbound_name,
            negotiated_alpn,
            fallback,
            fallback_for_alpn,
            handler,
        )
        .await;
    };

    // Read and discard `padding0`.
    let pad0_len = stream.read_u16().await? as usize;
    if pad0_len > 0 {
        let mut discard = vec![0u8; pad0_len];
        stream.read_exact(&mut discard).await?;
    }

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

async fn maybe_fallback(
    mut prefixed: PrefixedIo,
    peer: SocketAddr,
    inbound_name: String,
    alpn: Option<String>,
    fallback: Option<FallbackTarget>,
    fallback_for_alpn: Option<BTreeMap<String, FallbackTarget>>,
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

    let flow = Flow::new(
        Target::new(fb.server.as_str(), fb.port),
        Origin::new(&inbound_name, peer),
    );
    match handler.connect(flow).await {
        Ok(mut upstream) => {
            let _ = tokio::io::copy_bidirectional(&mut prefixed, &mut upstream).await;
            Ok(())
        }
        Err(e) => {
            warn!("anytls fallback dial failed for {peer}: {e}");
            Ok(())
        }
    }
}
