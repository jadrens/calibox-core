//! Shared HTTP/1.1 reverse-proxy origin used by both TCP/TLS (`hyper`) and UDP/HTTP/3 (`h3`).

use crate::target::{TargetAddr, connect_target};
use anyhow::{Context, Result, bail, ensure};
use bytes::Bytes;
use http::{
    HeaderMap, HeaderValue, Method, Request, Response, StatusCode, Uri, Version, header,
    request::Parts,
};
use http_body::{Body, Frame, SizeHint};
use http_body_util::{BodyExt, Empty, combinators::BoxBody};
use hyper::body::Incoming;
use hyper_util::rt::TokioIo;
use std::{
    net::SocketAddr,
    pin::Pin,
    task::{Context as TaskContext, Poll},
    time::Duration,
};
use tokio::{task::AbortHandle, time::timeout};

/// Bounds how long the configured HTTP origin may take to accept a TCP/Unix connection.
pub(crate) const DEST_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
/// Bounds stalls between request/response body chunks or waiting for origin response headers.
pub(crate) const STREAM_IDLE_TIMEOUT: Duration = Duration::from_secs(30);

const HOP_BY_HOP: [header::HeaderName; 6] = [
    header::CONNECTION,
    header::PROXY_AUTHENTICATE,
    header::PROXY_AUTHORIZATION,
    header::TE,
    header::TRAILER,
    header::TRANSFER_ENCODING,
];

const EXTRA_HOP_BY_HOP: [&str; 3] = ["keep-alive", "proxy-connection", "upgrade"];

const ALLOWED_METHODS: &str = "GET, HEAD, POST, PUT, DELETE, OPTIONS, PATCH";

pub(crate) struct Origin {
    pub(crate) dest: TargetAddr,
    pub(crate) xver: u8,
    pub(crate) host: Option<HeaderValue>,
}

/// Aborts the background HTTP/1.1 client driver task as soon as the response body is dropped.
struct AbortOnDrop(AbortHandle);

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

pub(crate) struct TrackedBody {
    inner: Incoming,
    _driver: AbortOnDrop,
}

impl Body for TrackedBody {
    type Data = Bytes;
    type Error = hyper::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
    ) -> Poll<Option<std::result::Result<Frame<Bytes>, hyper::Error>>> {
        Pin::new(&mut self.inner).poll_frame(cx)
    }

    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        self.inner.size_hint()
    }
}

pub(crate) enum ForwardError {
    MethodNotAllowed,
    Other(anyhow::Error),
}

impl Origin {
    /// Forwards a TCP/TLS (`hyper` HTTP/1.1 or HTTP/2) request to the HTTP/1.1 origin.
    pub(crate) async fn forward_hyper(
        &self,
        request: Request<Incoming>,
        source: SocketAddr,
        local: SocketAddr,
    ) -> Response<BoxBody<Bytes, hyper::Error>> {
        let (parts, body) = request.into_parts();
        match self.send_to_dest(parts, body, source, local).await {
            Ok(response) => response.map(BodyExt::boxed),
            Err(ForwardError::MethodNotAllowed) => method_not_allowed(empty_body()),
            Err(ForwardError::Other(error)) => {
                tracing::debug!(%error, "http-target could not reach its site");
                bad_gateway(empty_body())
            }
        }
    }

    /// Rewrites `parts` into an HTTP/1.1 origin request, opens a connection to `dest`,
    /// streams `body` up, and returns the stripped response head + streaming `TrackedBody`.
    pub(crate) async fn send_to_dest<B>(
        &self,
        mut parts: Parts,
        body: B,
        source: SocketAddr,
        local: SocketAddr,
    ) -> std::result::Result<Response<TrackedBody>, ForwardError>
    where
        B: Body<Data = Bytes> + Send + 'static,
        B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
    {
        if parts.method == Method::CONNECT {
            return Err(ForwardError::MethodNotAllowed);
        }
        self.rewrite_parts(&mut parts)
            .map_err(ForwardError::Other)?;
        self.exchange(Request::from_parts(parts, body), source, local)
            .await
            .map_err(ForwardError::Other)
    }

    async fn exchange<B>(
        &self,
        request: Request<B>,
        source: SocketAddr,
        local: SocketAddr,
    ) -> Result<Response<TrackedBody>>
    where
        B: Body<Data = Bytes> + Send + 'static,
        B::Error: Into<Box<dyn std::error::Error + Send + Sync>>,
    {
        let upstream = timeout(
            DEST_CONNECT_TIMEOUT,
            connect_target(&self.dest, self.xver, source, local),
        )
        .await
        .context("http-target dest timed out")??;
        let (mut sender, connection) =
            hyper::client::conn::http1::handshake(TokioIo::new(upstream)).await?;
        let driver = tokio::spawn(async move {
            if let Err(error) = connection.await {
                tracing::debug!(%error, "http-target site connection ended");
            }
        });
        let guard = AbortOnDrop(driver.abort_handle());
        let response = sender.send_request(request).await?;
        if response.status().is_informational() {
            bail!("http-target site returned unexpected informational response");
        }
        let (mut head, incoming) = response.into_parts();
        strip_hop_by_hop(&mut head.headers);
        Ok(Response::from_parts(
            head,
            TrackedBody {
                inner: incoming,
                _driver: guard,
            },
        ))
    }

    /// Rewrites a stranger's request head for an HTTP/1.1 origin.
    pub(crate) fn rewrite_parts(&self, parts: &mut Parts) -> Result<()> {
        ensure!(
            parts.method != Method::CONNECT,
            "CONNECT is not supported by http-target"
        );
        let host = match &self.host {
            Some(host) => host.clone(),
            None => match parts.uri.authority() {
                Some(authority) => HeaderValue::from_str(authority.as_str())?,
                None => parts
                    .headers
                    .get(header::HOST)
                    .cloned()
                    .context("request without a host")?,
            },
        };
        let path = parts
            .uri
            .path_and_query()
            .map_or("/", |path| path.as_str())
            .to_owned();
        parts.uri = path.parse::<Uri>()?;
        parts.version = Version::HTTP_11;
        strip_hop_by_hop(&mut parts.headers);
        parts.headers.insert(header::HOST, host);
        Ok(())
    }
}

pub(crate) fn strip_hop_by_hop(headers: &mut HeaderMap) {
    let named: Vec<header::HeaderName> = headers
        .get_all(header::CONNECTION)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|value| value.split(','))
        .filter_map(|name| header::HeaderName::from_bytes(name.trim().as_bytes()).ok())
        .collect();
    for name in named.iter().chain(HOP_BY_HOP.iter()) {
        headers.remove(name);
    }
    for name in EXTRA_HOP_BY_HOP {
        headers.remove(name);
    }
}

pub(crate) fn method_not_allowed<T>(body: T) -> Response<T> {
    let mut response = Response::new(body);
    *response.status_mut() = StatusCode::METHOD_NOT_ALLOWED;
    response
        .headers_mut()
        .insert(header::ALLOW, HeaderValue::from_static(ALLOWED_METHODS));
    response
}

pub(crate) fn bad_gateway<T>(body: T) -> Response<T> {
    let mut response = Response::new(body);
    *response.status_mut() = StatusCode::BAD_GATEWAY;
    response
}

fn empty_body() -> BoxBody<Bytes, hyper::Error> {
    Empty::new().map_err(|never| match never {}).boxed()
}
