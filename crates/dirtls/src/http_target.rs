//! `transport.config.ext.http-target` of a REALITY server: instead of relaying
//! strangers to someone else's TLS server, it answers them with its own
//! certificate and serves them an HTTP site through a reverse proxy.

use crate::{HANDSHAKE, fallback};
use anyhow::{Context, Result, ensure};
use bytes::Bytes;
use calibox_transport::{relay::PrefixedStream, tls};
use http::{HeaderValue, Request, Response, StatusCode, Uri, Version, header};
use http_body_util::{BodyExt, Empty, combinators::BoxBody};
use hyper::{body::Incoming, service::service_fn};
use hyper_util::{
    rt::{TokioExecutor, TokioIo, TokioTimer},
    server::conn::auto,
};
use serde::Deserialize;
use std::{convert::Infallible, net::SocketAddr, path::PathBuf, sync::Arc, time::Duration};
use tokio::{
    io::{AsyncRead, AsyncWrite, DuplexStream},
    time::timeout,
};
use tokio_rustls::TlsAcceptor;

/// How long a stranger may take to send the headers of a request.
const HEADER_READ_TIMEOUT: Duration = Duration::from_secs(30);
/// How long the HTTP site may take to accept a connection.
const DEST_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
/// What a site such as nginx offers by default.
const DEFAULT_ALPN: [&str; 2] = ["h2", "http/1.1"];

/// Headers that belong to one hop, not to the request or the response.
const HOP_BY_HOP: [header::HeaderName; 6] = [
    header::CONNECTION,
    header::PROXY_AUTHENTICATE,
    header::PROXY_AUTHORIZATION,
    header::TE,
    header::TRAILER,
    header::TRANSFER_ENCODING,
];

#[derive(Default, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub(crate) struct HttpTargetConfig {
    /// The HTTP site: `host:port`, a port on 127.0.0.1, or a Unix socket path.
    pub(crate) dest: Option<String>,
    /// Overrides the `Host` of every request, for a site that only answers its own name.
    pub(crate) host: Option<String>,
    pub(crate) cert_file: Option<PathBuf>,
    pub(crate) key_file: Option<PathBuf>,
    /// Inline PEM lines, instead of `cert-file`.
    pub(crate) cert: Option<Vec<String>>,
    /// Inline PEM lines, instead of `key-file`.
    pub(crate) key: Option<Vec<String>>,
    /// ALPN that strangers are offered. `h2` and `http/1.1` if omitted.
    pub(crate) alpn: Option<Vec<String>>,
}

pub(crate) struct HttpTarget {
    acceptor: TlsAcceptor,
    pub(crate) dest: fallback::TargetAddr,
    /// The PROXY protocol version of the REALITY server, `xver`.
    xver: u8,
    host: Option<HeaderValue>,
}

impl HttpTargetConfig {
    /// `xver` is the PROXY protocol version that the site gets.
    pub(crate) fn build(self, xver: u8) -> Result<HttpTarget> {
        let dest = self
            .dest
            .as_deref()
            .context("transport.config.ext.http-target requires dest")?;
        let dest = fallback::TargetAddr::parse(dest)?;
        let host = self
            .host
            .map(|host| {
                let host = host.trim();
                ensure!(!host.is_empty(), "http-target host cannot be empty");
                HeaderValue::from_str(host).context("invalid http-target host")
            })
            .transpose()?;
        let alpn = self
            .alpn
            .unwrap_or_else(|| DEFAULT_ALPN.map(str::to_owned).to_vec());
        for protocol in &alpn {
            ensure!(
                matches!(protocol.as_str(), "h2" | "http/1.1"),
                "http-target alpn supports only h2 and http/1.1"
            );
        }
        let server = tls::ServerTls {
            certs: vec![tls::Certificate {
                cert: self.cert,
                key: self.key,
                cert_file: self.cert_file,
                key_file: self.key_file,
                server_names: None,
            }],
            alpn: Some(alpn),
            client_ca_file: None,
            client_ca: None,
        };
        let acceptor = calibox_link::tls::server_acceptor(&server)
            .context("invalid transport.config.ext.http-target certificate")?;
        Ok(HttpTarget {
            acceptor,
            dest,
            xver,
            host,
        })
    }
}

impl HttpTarget {
    /// A connection to this server's own TLS, as a stranger would see it. It
    /// shows the authenticated handshake what the records of the cover look like.
    pub(crate) fn probe(&self) -> DuplexStream {
        let (probe, server) = tokio::io::duplex(64 * 1024);
        let acceptor = self.acceptor.clone();
        tokio::spawn(async move {
            // The probe hangs up after the server's first flight, so this always fails.
            let _ = timeout(HANDSHAKE, acceptor.accept(server)).await;
        });
        probe
    }

    /// Serves a stranger whose first bytes, `initial`, have already been read.
    /// A TLS ClientHello gets this server's certificate; anything else is taken as plain HTTP.
    pub(crate) async fn serve<S>(
        self: &Arc<Self>,
        client: S,
        initial: &[u8],
        tls: bool,
        source: SocketAddr,
        local: SocketAddr,
    ) -> Result<()>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let client = PrefixedStream::new(client, initial.to_vec().into_boxed_slice());
        if !tls {
            return self.serve_http(client, false, source, local).await;
        }
        let stream = timeout(HANDSHAKE, self.acceptor.accept(client))
            .await
            .context("http-target TLS handshake timed out")??;
        let h2 = stream.get_ref().1.alpn_protocol() == Some(b"h2");
        self.serve_http(stream, h2, source, local).await
    }

    async fn serve_http<S>(
        self: &Arc<Self>,
        io: S,
        h2: bool,
        source: SocketAddr,
        local: SocketAddr,
    ) -> Result<()>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let this = self.clone();
        let service = service_fn(move |request| {
            let this = this.clone();
            async move { Ok::<_, Infallible>(this.forward(request, source, local).await) }
        });
        let mut builder = auto::Builder::new(TokioExecutor::new());
        builder
            .http1()
            .timer(TokioTimer::new())
            .header_read_timeout(HEADER_READ_TIMEOUT);
        builder.http2().timer(TokioTimer::new());
        let builder = if h2 {
            builder.http2_only()
        } else {
            builder.http1_only()
        };
        builder
            .serve_connection(TokioIo::new(io), service)
            .await
            .map_err(|error| anyhow::anyhow!("http-target: {error}"))
    }

    async fn forward(
        &self,
        request: Request<Incoming>,
        source: SocketAddr,
        local: SocketAddr,
    ) -> Response<BoxBody<Bytes, hyper::Error>> {
        match self.try_forward(request, source, local).await {
            Ok(response) => response,
            Err(error) => {
                tracing::debug!(%error, "http-target could not reach its site");
                let mut response = Response::new(empty());
                *response.status_mut() = StatusCode::BAD_GATEWAY;
                response
            }
        }
    }

    async fn try_forward(
        &self,
        request: Request<Incoming>,
        source: SocketAddr,
        local: SocketAddr,
    ) -> Result<Response<BoxBody<Bytes, hyper::Error>>> {
        let request = self.rewrite(request)?;
        let upstream = timeout(
            DEST_CONNECT_TIMEOUT,
            fallback::connect_target(&self.dest, self.xver, source, local),
        )
        .await
        .context("http-target dest timed out")??;
        let (mut sender, connection) =
            hyper::client::conn::http1::handshake(TokioIo::new(upstream)).await?;
        tokio::spawn(async move {
            if let Err(error) = connection.await {
                tracing::debug!(%error, "http-target site connection ended");
            }
        });
        let mut response = sender.send_request(request).await?;
        strip_hop_by_hop(response.headers_mut());
        Ok(response.map(BodyExt::boxed))
    }

    /// Turns a request of the stranger into one for an HTTP/1.1 site.
    fn rewrite(&self, request: Request<Incoming>) -> Result<Request<Incoming>> {
        let (mut parts, body) = request.into_parts();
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
        Ok(Request::from_parts(parts, body))
    }
}

fn empty() -> BoxBody<Bytes, hyper::Error> {
    Empty::new().map_err(|never| match never {}).boxed()
}

fn strip_hop_by_hop(headers: &mut http::HeaderMap) {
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
    for name in ["keep-alive", "proxy-connection", "upgrade"] {
        headers.remove(name);
    }
}
