//! What an unauthenticated HTTP/3 request gets: a fixed reply, or the reply
//! of an HTTP/1.1 origin reached through a reverse proxy.
use std::{
    io,
    net::IpAddr,
    pin::Pin,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    task::{Context as TaskContext, Poll},
    time::Duration,
};

use anyhow::{Context, Result, ensure};
use bytes::{Buf, Bytes};
use http::{
    HeaderMap, HeaderName, HeaderValue, Request, Response, StatusCode, Uri, header, uri::Authority,
};
use http_body::{Body, Frame};
use http_body_util::BodyExt;
use hyper_util::rt::TokioIo;
use tokio::{net::TcpStream, sync::mpsc, time::timeout};
use tokio_rustls::rustls as origin_tls;

use crate::{TIMEOUT, options::Masquerade};

/// Longest wait for the next piece of a request or response body.
const IDLE: Duration = Duration::from_secs(30);

pub type Stream = h3::server::RequestStream<h3_quinn::BidiStream<Bytes>, Bytes>;
type Sender = h3::server::RequestStream<h3_quinn::SendStream<Bytes>, Bytes>;
type Receiver = h3::server::RequestStream<h3_quinn::RecvStream, Bytes>;

pub enum Site {
    Fixed(Masquerade),
    Proxy(Arc<Origin>),
}

pub struct Origin {
    target: Target,
    /// `Host` sent to the origin when `rewrite-host` is set.
    host: HeaderValue,
    /// Path prefix of the configured URL, without a trailing slash.
    prefix: String,
    rewrite_host: bool,
    x_forwarded: bool,
}

enum Target {
    Tcp(String, u16),
    Tls(String, u16, tokio_rustls::TlsConnector),
    #[cfg(unix)]
    Unix(std::path::PathBuf),
}

trait Io: tokio::io::AsyncRead + tokio::io::AsyncWrite + Send + Unpin {}
impl<T: tokio::io::AsyncRead + tokio::io::AsyncWrite + Send + Unpin> Io for T {}

impl Masquerade {
    pub fn site(&self) -> Result<Site> {
        let Self::Proxy {
            url,
            rewrite_host,
            x_forwarded,
            insecure,
        } = self
        else {
            self.response()?;
            return Ok(Site::Fixed(self.clone()));
        };
        let unix = url
            .strip_prefix("unix:")
            .map(|path| path.strip_prefix("//").unwrap_or(path))
            .or_else(|| url.starts_with('/').then_some(url.as_str()));
        let (target, host, prefix) = if let Some(path) = unix {
            ensure!(
                cfg!(unix) && path.starts_with('/'),
                "invalid HY2 masquerade socket path"
            );
            ensure!(!insecure, "insecure applies to an https masquerade URL");
            #[cfg(unix)]
            let target = Target::Unix(path.into());
            #[cfg(not(unix))]
            let target = Target::Tcp(String::new(), 0);
            (target, HeaderValue::from_static("localhost"), String::new())
        } else {
            let uri: Uri = url.parse().context("invalid HY2 masquerade URL")?;
            let authority = uri.authority().context("HY2 masquerade URL has no host")?;
            ensure!(
                uri.query().is_none() && !authority.as_str().contains('@'),
                "HY2 masquerade URL takes neither query nor credentials"
            );
            let host = authority.host().trim_matches(['[', ']']).to_owned();
            let target = match uri.scheme_str() {
                Some("http") => {
                    ensure!(!insecure, "insecure applies to an https masquerade URL");
                    Target::Tcp(host, authority.port_u16().unwrap_or(80))
                }
                Some("https") => {
                    let port = authority.port_u16().unwrap_or(443);
                    Target::Tls(host, port, connector(*insecure)?)
                }
                _ => anyhow::bail!("HY2 masquerade URL must be http, https or unix"),
            };
            let prefix = uri.path().trim_end_matches('/').to_owned();
            (target, HeaderValue::from_str(authority.as_str())?, prefix)
        };
        Ok(Site::Proxy(Arc::new(Origin {
            target,
            host,
            prefix,
            rewrite_host: *rewrite_host,
            x_forwarded: *x_forwarded,
        })))
    }
}

fn connector(insecure: bool) -> Result<tokio_rustls::TlsConnector> {
    let provider = Arc::new(origin_tls::crypto::aws_lc_rs::default_provider());
    let builder = origin_tls::ClientConfig::builder_with_provider(provider.clone())
        .with_safe_default_protocol_versions()?;
    let mut tls = if insecure {
        builder
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(AnyOrigin(provider)))
            .with_no_client_auth()
    } else {
        let mut roots = origin_tls::RootCertStore::empty();
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        builder.with_root_certificates(roots).with_no_client_auth()
    };
    tls.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(tokio_rustls::TlsConnector::from(Arc::new(tls)))
}

/// `insecure`: the origin's certificate chain and name are not checked.
#[derive(Debug)]
struct AnyOrigin(Arc<origin_tls::crypto::CryptoProvider>);

impl origin_tls::client::danger::ServerCertVerifier for AnyOrigin {
    fn verify_server_cert(
        &self,
        _end_entity: &origin_tls::pki_types::CertificateDer<'_>,
        _intermediates: &[origin_tls::pki_types::CertificateDer<'_>],
        _server_name: &origin_tls::pki_types::ServerName<'_>,
        _ocsp_response: &[u8],
        _now: origin_tls::pki_types::UnixTime,
    ) -> Result<origin_tls::client::danger::ServerCertVerified, origin_tls::Error> {
        Ok(origin_tls::client::danger::ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &origin_tls::pki_types::CertificateDer<'_>,
        dss: &origin_tls::DigitallySignedStruct,
    ) -> Result<origin_tls::client::danger::HandshakeSignatureValid, origin_tls::Error> {
        origin_tls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &self.0.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &origin_tls::pki_types::CertificateDer<'_>,
        dss: &origin_tls::DigitallySignedStruct,
    ) -> Result<origin_tls::client::danger::HandshakeSignatureValid, origin_tls::Error> {
        origin_tls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &self.0.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<origin_tls::SignatureScheme> {
        self.0.signature_verification_algorithms.supported_schemes()
    }
}

/// Request body relayed from the HTTP/3 stream to the origin.
struct Upload {
    first: Option<Bytes>,
    rest: mpsc::Receiver<io::Result<Bytes>>,
}

impl Body for Upload {
    type Data = Bytes;
    type Error = io::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, io::Error>>> {
        if let Some(chunk) = self.first.take() {
            return Poll::Ready(Some(Ok(Frame::data(chunk))));
        }
        self.rest
            .poll_recv(cx)
            .map(|chunk| chunk.map(|chunk| chunk.map(Frame::data)))
    }
}

type Outgoing = http_body_util::Either<http_body_util::Empty<Bytes>, Upload>;

/// Headers that describe one connection and are never forwarded.
fn hop_by_hop(name: &HeaderName) -> bool {
    matches!(
        name.as_str(),
        "connection"
            | "proxy-connection"
            | "keep-alive"
            | "proxy-authenticate"
            | "proxy-authorization"
            | "te"
            | "trailer"
            | "transfer-encoding"
            | "upgrade"
    )
}

impl Origin {
    async fn connect(&self) -> Result<Box<dyn Io>> {
        Ok(match &self.target {
            Target::Tcp(host, port) => Box::new(TcpStream::connect((host.as_str(), *port)).await?),
            Target::Tls(host, port, connector) => {
                let name = origin_tls::pki_types::ServerName::try_from(host.clone())?;
                let tcp = TcpStream::connect((host.as_str(), *port)).await?;
                Box::new(connector.connect(name, tcp).await?)
            }
            #[cfg(unix)]
            Target::Unix(path) => Box::new(tokio::net::UnixStream::connect(path).await?),
        })
    }

    /// The origin's view of `request`, as Go's `ReverseProxy` rewrites it:
    /// the client's forwarding headers are dropped, never trusted.
    fn rewrite(
        &self,
        request: &Request<()>,
        peer: IpAddr,
        body: Outgoing,
    ) -> Result<Request<Outgoing>> {
        let uri = request.uri();
        let mut target = format!("{}{}", self.prefix, uri.path());
        if let Some(query) = uri.query() {
            target.push('?');
            target.push_str(query);
        }
        let asked: Option<Authority> = uri.authority().cloned();
        let asked = asked
            .map(|a| HeaderValue::from_str(a.as_str()))
            .transpose()?
            .or_else(|| request.headers().get(header::HOST).cloned());
        let mut out = Request::builder().method(request.method()).uri(target);
        let headers = out.headers_mut().context("invalid masquerade request")?;
        for (name, value) in request.headers() {
            let forwarding = name == header::FORWARDED || name.as_str().starts_with("x-forwarded-");
            if !hop_by_hop(name) && !forwarding && name != header::HOST {
                headers.append(name, value.clone());
            }
        }
        let host = match (&asked, self.rewrite_host) {
            (Some(asked), false) => asked.clone(),
            _ => self.host.clone(),
        };
        headers.insert(header::HOST, host);
        if self.x_forwarded {
            headers.insert("x-forwarded-for", HeaderValue::from_str(&peer.to_string())?);
            headers.insert("x-forwarded-proto", HeaderValue::from_static("https"));
            if let Some(asked) = asked {
                headers.insert("x-forwarded-host", asked);
            }
        }
        Ok(out.body(body)?)
    }
}

fn response_head(status: StatusCode, headers: &HeaderMap) -> Result<Response<()>> {
    ensure!(!status.is_informational(), "origin switched protocols");
    let mut response = Response::builder().status(status);
    let out = response.headers_mut().context("invalid origin response")?;
    for (name, value) in headers {
        if !hop_by_hop(name) {
            out.append(name, value.clone());
        }
    }
    Ok(response.body(())?)
}

async fn chunk(rx: &mut Receiver) -> Result<Option<Bytes>> {
    let data = timeout(IDLE, rx.recv_data()).await??;
    Ok(data.map(|mut data| data.copy_to_bytes(data.remaining())))
}

async fn forward(
    origin: &Origin,
    request: &Request<()>,
    peer: IpAddr,
    tx: &mut Sender,
    rx: &mut Receiver,
    started: &AtomicBool,
) -> Result<()> {
    // A request without a body ends here, so the origin gets none either.
    let first = chunk(rx).await?;
    let (feed, rest) = mpsc::channel(4);
    let body = match first {
        Some(first) => Outgoing::Right(Upload {
            first: Some(first),
            rest,
        }),
        None => Outgoing::Left(http_body_util::Empty::new()),
    };
    let has_body = matches!(body, Outgoing::Right(_));
    let outgoing = origin.rewrite(request, peer, body)?;
    let io = timeout(TIMEOUT, origin.connect())
        .await
        .context("masquerade origin connect timeout")??;
    let (mut sender, connection) = hyper::client::conn::http1::handshake(TokioIo::new(io)).await?;

    let upload = async {
        if has_body {
            loop {
                match chunk(rx).await {
                    Ok(Some(data)) => {
                        if feed.send(Ok(data)).await.is_err() {
                            break;
                        }
                    }
                    Ok(None) => break,
                    Err(error) => {
                        let _ = feed.send(Err(io::Error::other(error.to_string()))).await;
                        break;
                    }
                }
            }
        }
        drop(feed);
        std::future::pending::<()>().await
    };
    let exchange = async {
        let response = timeout(IDLE, sender.send_request(outgoing)).await??;
        let (head, mut body) = response.into_parts();
        let head = response_head(head.status, &head.headers)?;
        started.store(true, Ordering::Relaxed);
        tx.send_response(head).await?;
        while let Some(frame) = timeout(IDLE, body.frame()).await? {
            match frame?.into_data() {
                Ok(data) => tx.send_data(data).await?,
                Err(frame) => {
                    if let Ok(trailers) = frame.into_trailers() {
                        tx.send_trailers(trailers).await?;
                        let _ = tx.finish().await;
                        return Ok(());
                    }
                }
            }
        }
        tx.finish().await?;
        Ok::<_, anyhow::Error>(())
    };
    tokio::pin!(connection, upload, exchange);
    let mut connected = true;
    loop {
        tokio::select! {
            result = &mut exchange => return result,
            _ = &mut connection, if connected => connected = false,
            _ = &mut upload => {}
        }
    }
}

/// Answers one unauthenticated request from the origin, or with 502.
pub async fn proxy(origin: Arc<Origin>, request: Request<()>, stream: Stream, peer: IpAddr) {
    let (mut tx, mut rx) = stream.split();
    let started = AtomicBool::new(false);
    let Err(error) = forward(&origin, &request, peer, &mut tx, &mut rx, &started).await else {
        return;
    };
    tracing::debug!(%error, "HY2 masquerade proxy failed");
    if started.load(Ordering::Relaxed) {
        tx.stop_stream(h3::error::Code::H3_INTERNAL_ERROR);
        return;
    }
    let reply = Response::builder().status(StatusCode::BAD_GATEWAY).body(());
    if let Ok(reply) = reply {
        let _ = tx.send_response(reply).await;
        let _ = tx.finish().await;
    }
}
