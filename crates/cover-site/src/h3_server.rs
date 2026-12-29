//! Loopback HTTP/3 (`xray-quinn` + `xray-h3`) cover server streaming requests to [`Origin`].

use crate::{
    HANDSHAKE_TIMEOUT, MAX_CONCURRENT_CONNECTIONS, MAX_CONCURRENT_STREAMS, MAX_HEADER_BYTES,
    origin::{
        ForwardError, Origin, STREAM_IDLE_TIMEOUT, bad_gateway, method_not_allowed,
        strip_hop_by_hop,
    },
};
use anyhow::{Context, Result};
use bytes::{Buf, Bytes};
use http::{Request, Response, header};
use http_body::{Body, Frame};
use http_body_util::BodyExt;
use std::{
    io,
    net::SocketAddr,
    pin::Pin,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    task::{Context as TaskContext, Poll},
    time::Duration,
};
use tokio::{
    sync::{OwnedSemaphorePermit, Semaphore, mpsc},
    task::JoinSet,
    time::timeout,
};

/// RFC 9114 ALPN protocol identifier for HTTP/3.
pub(crate) const H3_ALPN: &[u8] = b"h3";

/// Matches Chrome's Initial packet size (`1250` B) used by ADTP and tsubasa handshakes while
/// fitting public internet paths without relying on loopback Path MTU Discovery.
const QUIC_DATAGRAM_MTU: u16 = 1250;
/// RFC 9000 §14 minimum QUIC UDP payload when a peer advertises a smaller `max_udp_payload_size`.
const QUIC_MIN_DATAGRAM_MTU: u16 = 1200;
/// Ethernet 1500 B minus IPv6 (40 B) and UDP (8 B) headers; stays well below `quic/relay.rs`'s
/// 9216 B datagram buffer ceiling.
const QUIC_ADVERTISED_MAX_UDP_PAYLOAD: u16 = 1452;
/// Releases loopback QUIC state promptly once a relayed stranger flow goes quiet.
const QUIC_MAX_IDLE_TIMEOUT: Duration = Duration::from_secs(30);
/// Covers RFC 9114's 3 critical unidirectional streams plus browser GREASE unidirectional streams.
const MAX_H3_UNI_STREAMS: u32 = 16;
/// Small bounded chunk queue providing backpressure between HTTP/3 reads and HTTP/1.1 origin writes.
const BODY_CHANNEL_CAPACITY: usize = 4;

type H3Stream = h3::server::RequestStream<h3_quinn::BidiStream<Bytes>, Bytes>;
type H3Sender = h3::server::RequestStream<h3_quinn::SendStream<Bytes>, Bytes>;
type H3Receiver = h3::server::RequestStream<h3_quinn::RecvStream, Bytes>;

pub(crate) fn build_quic_server_config(
    certs: Vec<rustls::pki_types::CertificateDer<'static>>,
    key: rustls::pki_types::PrivateKeyDer<'static>,
) -> Result<quinn::ServerConfig> {
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut tls = rustls::ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .context("invalid server certificate or private key")?;
    tls.alpn_protocols = vec![H3_ALPN.to_vec()];

    let crypto = quinn::crypto::rustls::QuicServerConfig::try_from(tls)?;
    let mut server = quinn::ServerConfig::with_crypto(Arc::new(crypto));
    server.max_incoming(MAX_CONCURRENT_CONNECTIONS);
    server.transport_config(build_quic_transport()?);
    Ok(server)
}

fn build_quic_transport() -> Result<Arc<quinn::TransportConfig>> {
    let mut transport = quinn::TransportConfig::default();
    transport
        .max_idle_timeout(Some(QUIC_MAX_IDLE_TIMEOUT.try_into()?))
        .initial_mtu(QUIC_DATAGRAM_MTU)
        .min_mtu(QUIC_MIN_DATAGRAM_MTU)
        // Loopback MTU is 65536; PMTUD would emit oversized packets that drop on the public internet.
        .mtu_discovery_config(None)
        // Emit individual UDP datagrams on loopback instead of multi-packet GSO buffers.
        .enable_segmentation_offload(false)
        // Plain HTTP/3 websites do not advertise RFC 9221 unreliable QUIC datagrams.
        .datagram_receive_buffer_size(None)
        .max_concurrent_bidi_streams(MAX_CONCURRENT_STREAMS.into())
        .max_concurrent_uni_streams(MAX_H3_UNI_STREAMS.into());
    Ok(Arc::new(transport))
}

pub(crate) fn build_endpoint_config() -> Result<quinn::EndpointConfig> {
    let mut cfg = quinn::EndpointConfig::default();
    cfg.max_udp_payload_size(QUIC_ADVERTISED_MAX_UDP_PAYLOAD)?;
    Ok(cfg)
}

pub(crate) async fn serve_endpoint(endpoint: quinn::Endpoint, origin: Arc<Origin>) {
    let local = match endpoint.local_addr() {
        Ok(addr) => addr,
        Err(_) => SocketAddr::from(([127, 0, 0, 1], 0)),
    };
    let permits = Arc::new(Semaphore::new(MAX_CONCURRENT_CONNECTIONS));
    let mut connections = JoinSet::new();
    loop {
        tokio::select! {
            Some(_) = connections.join_next(), if !connections.is_empty() => {}
            incoming = endpoint.accept() => {
                let Some(incoming) = incoming else {
                    break;
                };
                let Ok(permit) = permits.clone().try_acquire_owned() else {
                    incoming.refuse();
                    continue;
                };
                let origin = origin.clone();
                connections.spawn(async move {
                    if let Err(error) = serve_connection(incoming, origin, local, permit).await {
                        tracing::debug!(%error, "cover-site HTTP/3 connection ended");
                    }
                });
            }
        }
    }
}

async fn serve_connection(
    incoming: quinn::Incoming,
    origin: Arc<Origin>,
    local: SocketAddr,
    _permit: OwnedSemaphorePermit,
) -> Result<()> {
    let quic_conn = timeout(HANDSHAKE_TIMEOUT, incoming)
        .await
        .context("http-target QUIC handshake timed out")??;
    let source = quic_conn.remote_address();

    let mut builder = h3::server::builder();
    builder
        .max_field_section_size(MAX_HEADER_BYTES)
        .enable_extended_connect(false)
        .enable_datagram(false)
        .enable_webtransport(false);

    let mut h3_conn = timeout(
        HANDSHAKE_TIMEOUT,
        builder.build::<_, Bytes>(h3_quinn::Connection::new(quic_conn)),
    )
    .await
    .context("http-target HTTP/3 setup timed out")??;

    let mut requests = JoinSet::new();
    loop {
        // A long download without another request is not idle.
        let idle = requests.is_empty();
        let accept = async {
            if idle {
                timeout(QUIC_MAX_IDLE_TIMEOUT, h3_conn.accept()).await
            } else {
                Ok(h3_conn.accept().await)
            }
        };
        tokio::select! {
            Some(_) = requests.join_next(), if !requests.is_empty() => {}
            accepted = accept, if requests.len() < MAX_CONCURRENT_STREAMS as usize => {
                let Some(resolver) = accepted.context("http-target HTTP/3 idle timeout")?? else {
                    break;
                };
                let origin = origin.clone();
                requests.spawn(async move {
                    let Ok(Ok((request, stream))) = timeout(HANDSHAKE_TIMEOUT, resolver.resolve_request()).await else {
                        return;
                    };
                    handle_request(origin, request, stream, source, local).await;
                });
            }
        }
    }
    while requests.join_next().await.is_some() {}
    Ok(())
}

/// Streaming request body relayed chunk-by-chunk from the HTTP/3 stream to the HTTP/1.1 origin.
struct UploadBody {
    first: Option<Bytes>,
    rest: mpsc::Receiver<io::Result<Bytes>>,
}

impl Body for UploadBody {
    type Data = Bytes;
    type Error = io::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
    ) -> Poll<Option<std::result::Result<Frame<Bytes>, io::Error>>> {
        if let Some(chunk) = self.first.take() {
            return Poll::Ready(Some(Ok(Frame::data(chunk))));
        }
        self.rest
            .poll_recv(cx)
            .map(|item| item.map(|res| res.map(Frame::data)))
    }
}

type OutgoingBody = http_body_util::Either<http_body_util::Empty<Bytes>, UploadBody>;

async fn recv_chunk(rx: &mut H3Receiver) -> Result<Option<Bytes>> {
    let data = timeout(STREAM_IDLE_TIMEOUT, rx.recv_data()).await??;
    Ok(data.map(|mut buf| buf.copy_to_bytes(buf.remaining())))
}

async fn handle_request(
    origin: Arc<Origin>,
    request: Request<()>,
    stream: H3Stream,
    source: SocketAddr,
    local: SocketAddr,
) {
    let (mut tx, mut rx) = stream.split();
    if request.headers().contains_key(header::UPGRADE) {
        // RFC 9114 §4.2 forbids HTTP/1.1 Upgrade headers on HTTP/3.
        tx.stop_stream(h3::error::Code::H3_MESSAGE_ERROR);
        return;
    }
    if request.method() == http::Method::CONNECT {
        let _ = tx.send_response(method_not_allowed(())).await;
        let _ = tx.finish().await;
        return;
    }

    let started = AtomicBool::new(false);
    match forward_h3(&origin, request, source, local, &mut tx, &mut rx, &started).await {
        Ok(()) => {}
        Err(ForwardError::MethodNotAllowed) => {
            let _ = tx.send_response(method_not_allowed(())).await;
            let _ = tx.finish().await;
        }
        Err(ForwardError::Other(error)) => {
            tracing::debug!(%error, "cover-site HTTP/3 reverse proxy failed");
            if started.load(Ordering::Relaxed) {
                tx.stop_stream(h3::error::Code::H3_INTERNAL_ERROR);
            } else {
                let _ = tx.send_response(bad_gateway(())).await;
                let _ = tx.finish().await;
            }
        }
    }
}

async fn forward_h3(
    origin: &Origin,
    request: Request<()>,
    source: SocketAddr,
    local: SocketAddr,
    tx: &mut H3Sender,
    rx: &mut H3Receiver,
    started: &AtomicBool,
) -> std::result::Result<(), ForwardError> {
    let first = recv_chunk(rx).await.map_err(ForwardError::Other)?;
    let (feed_tx, rest_rx) = mpsc::channel(BODY_CHANNEL_CAPACITY);
    let has_body = first.is_some();
    let body = match first {
        Some(chunk) => OutgoingBody::Right(UploadBody {
            first: Some(chunk),
            rest: rest_rx,
        }),
        None => OutgoingBody::Left(http_body_util::Empty::new()),
    };

    let (parts, ()) = request.into_parts();
    let upload = async {
        if has_body {
            loop {
                match recv_chunk(rx).await {
                    Ok(Some(data)) => {
                        if feed_tx.send(Ok(data)).await.is_err() {
                            break;
                        }
                    }
                    Ok(None) => break,
                    Err(error) => {
                        let _ = feed_tx.send(Err(io::Error::other(error.to_string()))).await;
                        break;
                    }
                }
            }
        }
        drop(feed_tx);
        std::future::pending::<()>().await
    };

    let exchange = async {
        let response = timeout(
            STREAM_IDLE_TIMEOUT,
            origin.send_to_dest(parts, body, source, local),
        )
        .await
        .map_err(|_| {
            ForwardError::Other(anyhow::anyhow!("http-target origin response timed out"))
        })??;

        let (mut head, mut resp_body) = response.into_parts();
        strip_hop_by_hop(&mut head.headers);
        let mut h3_head = Response::new(());
        *h3_head.status_mut() = head.status;
        *h3_head.headers_mut() = head.headers;

        started.store(true, Ordering::Relaxed);
        timeout(STREAM_IDLE_TIMEOUT, tx.send_response(h3_head))
            .await
            .map_err(|_| {
                ForwardError::Other(anyhow::anyhow!("HTTP/3 response header send timed out"))
            })?
            .map_err(|e| ForwardError::Other(e.into()))?;

        while let Some(frame) = timeout(STREAM_IDLE_TIMEOUT, resp_body.frame())
            .await
            .map_err(|_| {
                ForwardError::Other(anyhow::anyhow!("http-target origin body timed out"))
            })?
        {
            let frame = frame.map_err(|e| ForwardError::Other(e.into()))?;
            match frame.into_data() {
                Ok(data) => {
                    timeout(STREAM_IDLE_TIMEOUT, tx.send_data(data))
                        .await
                        .map_err(|_| {
                            ForwardError::Other(anyhow::anyhow!("HTTP/3 body send timed out"))
                        })?
                        .map_err(|e| ForwardError::Other(e.into()))?;
                }
                Err(frame) => {
                    if let Ok(trailers) = frame.into_trailers() {
                        timeout(STREAM_IDLE_TIMEOUT, tx.send_trailers(trailers))
                            .await
                            .map_err(|_| {
                                ForwardError::Other(anyhow::anyhow!(
                                    "HTTP/3 trailers send timed out"
                                ))
                            })?
                            .map_err(|e| ForwardError::Other(e.into()))?;
                    }
                }
            }
        }
        timeout(STREAM_IDLE_TIMEOUT, tx.finish())
            .await
            .map_err(|_| ForwardError::Other(anyhow::anyhow!("HTTP/3 stream finish timed out")))?
            .map_err(|e| ForwardError::Other(e.into()))?;
        Ok(())
    };

    tokio::pin!(upload, exchange);
    tokio::select! {
        res = &mut exchange => res,
        _ = &mut upload => unreachable!("upload waits indefinitely after closing feed_tx"),
    }
}
