use std::{
    collections::BTreeMap,
    fs, io,
    pin::Pin,
    sync::Arc,
    task::{Context, Poll, ready},
};

use anyhow::{Result, anyhow, bail};
use bytes::Bytes;
use calibox_transport::Stream;
use futures_util::{Sink, Stream as FuturesStream};
use http::Request;
use rustls::{
    ClientConfig, RootCertStore, ServerConfig,
    client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier},
    pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime, pem::PemObject},
};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio_rustls::{TlsAcceptor, TlsConnector};
use tokio_tungstenite::{
    WebSocketStream, accept_hdr_async, client_async,
    tungstenite::{
        Message,
        handshake::server::{Request as WsServerRequest, Response as WsServerResponse},
    },
};

#[derive(Clone)]
pub(crate) struct V2rayConfig {
    pub(crate) host: String,
    pub(crate) path: String,
    pub(crate) tls: bool,
    pub(crate) headers: BTreeMap<String, String>,
    pub(crate) tls_connector: Option<TlsConnector>,
    pub(crate) tls_acceptor: Option<TlsAcceptor>,
}

impl V2rayConfig {
    pub(crate) fn build_client(
        host: String,
        path: String,
        tls: bool,
        skip_cert_verify: bool,
        headers: BTreeMap<String, String>,
    ) -> Result<Self> {
        let tls_connector = if tls {
            Some(TlsConnector::from(build_client_tls_config(
                skip_cert_verify,
            )?))
        } else {
            None
        };
        Ok(Self {
            host,
            path: normalize_path(&path),
            tls,
            headers,
            tls_connector,
            tls_acceptor: None,
        })
    }

    pub(crate) fn build_server(
        host: String,
        path: String,
        tls: bool,
        certificate: Option<&str>,
        private_key: Option<&str>,
    ) -> Result<Self> {
        let tls_acceptor = if tls {
            let cert_src = certificate
                .ok_or_else(|| anyhow!("v2ray-plugin TLS server requires certificate"))?;
            let key_src = private_key
                .ok_or_else(|| anyhow!("v2ray-plugin TLS server requires private-key"))?;
            Some(TlsAcceptor::from(build_server_tls_config(
                cert_src, key_src,
            )?))
        } else {
            None
        };
        Ok(Self {
            host,
            path: normalize_path(&path),
            tls,
            headers: BTreeMap::new(),
            tls_connector: None,
            tls_acceptor,
        })
    }

    pub(crate) async fn wrap_client<S>(&self, stream: S) -> Result<Stream>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        if let Some(connector) = &self.tls_connector {
            let server_name = ServerName::try_from(strip_host_port(&self.host).to_owned())
                .map_err(|_| anyhow!("invalid v2ray-plugin TLS server name"))?;
            let tls_stream = connector.connect(server_name, stream).await?;
            let req = self.build_ws_request()?;
            let (ws, _) = client_async(req, tls_stream).await?;
            Ok(Box::new(WsStream::new(ws)))
        } else {
            let req = self.build_ws_request()?;
            let (ws, _) = client_async(req, stream).await?;
            Ok(Box::new(WsStream::new(ws)))
        }
    }

    pub(crate) async fn wrap_server<S>(&self, stream: S) -> Result<Stream>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let expected_host = self.host.clone();
        let expected_path = self.path.clone();
        if let Some(acceptor) = &self.tls_acceptor {
            let tls_stream = acceptor.accept(stream).await?;
            let ws = accept_ws_with_path(tls_stream, expected_host, expected_path).await?;
            Ok(Box::new(WsStream::new(ws)))
        } else {
            let ws = accept_ws_with_path(stream, expected_host, expected_path).await?;
            Ok(Box::new(WsStream::new(ws)))
        }
    }

    fn build_ws_request(&self) -> Result<Request<()>> {
        let scheme = if self.tls { "wss" } else { "ws" };
        let host = format_uri_host(&self.host);
        let uri = format!("{scheme}://{host}{}", self.path);
        let mut req =
            tokio_tungstenite::tungstenite::client::IntoClientRequest::into_client_request(uri)?;
        let headers = req.headers_mut();
        for (k, v) in &self.headers {
            let name = http::header::HeaderName::from_bytes(k.as_bytes())?;
            let val = http::header::HeaderValue::from_str(v)?;
            headers.insert(name, val);
        }
        Ok(req)
    }
}

fn format_uri_host(host: &str) -> std::borrow::Cow<'_, str> {
    let host = host.trim();
    if host.parse::<std::net::Ipv6Addr>().is_ok() {
        std::borrow::Cow::Owned(format!("[{host}]"))
    } else {
        std::borrow::Cow::Borrowed(host)
    }
}

fn strip_host_port(host: &str) -> &str {
    let host = host.trim();
    if let Some(bracketed) = host.strip_prefix('[')
        && let Some((addr, _)) = bracketed.split_once(']')
    {
        return addr;
    }
    if host.parse::<std::net::Ipv6Addr>().is_ok() {
        return host;
    }
    host.split_once(':').map_or(host, |(name, _)| name)
}

async fn accept_ws_with_path<S>(
    stream: S,
    expected_host: String,
    expected_path: String,
) -> Result<WebSocketStream<S>>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let ws = accept_hdr_async(stream, |req: &WsServerRequest, resp: WsServerResponse| {
        if !expected_host.is_empty() {
            let actual_host = req
                .headers()
                .get(http::header::HOST)
                .and_then(|v| v.to_str().ok())
                .map(strip_host_port)
                .unwrap_or("");
            if !actual_host.eq_ignore_ascii_case(strip_host_port(&expected_host)) {
                let mut err = http::Response::new(Some("not found".to_owned()));
                *err.status_mut() = http::StatusCode::NOT_FOUND;
                return Err(err);
            }
        }
        if expected_path != "/" && req.uri().path() != expected_path {
            let mut err = http::Response::new(Some("not found".to_owned()));
            *err.status_mut() = http::StatusCode::NOT_FOUND;
            return Err(err);
        }
        Ok(resp)
    })
    .await?;
    Ok(ws)
}

fn normalize_path(path: &str) -> String {
    if path.is_empty() {
        "/".to_owned()
    } else if path.starts_with('/') {
        path.to_owned()
    } else {
        format!("/{path}")
    }
}

pub(crate) fn build_client_tls_config(skip_cert_verify: bool) -> Result<Arc<ClientConfig>> {
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let builder =
        ClientConfig::builder_with_provider(provider).with_safe_default_protocol_versions()?;
    let mut config = if skip_cert_verify {
        builder
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(NoCertVerifier))
            .with_no_client_auth()
    } else {
        let roots = RootCertStore {
            roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
        };
        builder.with_root_certificates(roots).with_no_client_auth()
    };
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(Arc::new(config))
}

fn build_server_tls_config(cert_src: &str, key_src: &str) -> Result<Arc<ServerConfig>> {
    let cert_pem = load_pem_bytes(cert_src)?;
    let key_pem = load_pem_bytes(key_src)?;
    let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(&cert_pem)
        .collect::<std::result::Result<Vec<_>, _>>()
        .map_err(|_| anyhow!("invalid v2ray-plugin TLS certificate PEM"))?;
    if certs.is_empty() {
        bail!("empty v2ray-plugin TLS certificate");
    }
    let key = PrivateKeyDer::from_pem_slice(&key_pem)
        .map_err(|_| anyhow!("invalid v2ray-plugin TLS private key PEM"))?;
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let config = ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()?
        .with_no_client_auth()
        .with_single_cert(certs, key)?;
    Ok(Arc::new(config))
}

fn load_pem_bytes(src: &str) -> Result<Vec<u8>> {
    if src.contains("-----BEGIN ") {
        Ok(src.as_bytes().to_vec())
    } else {
        Ok(fs::read(src)?)
    }
}

#[derive(Debug)]
struct NoCertVerifier;

impl ServerCertVerifier for NoCertVerifier {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> std::result::Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &rustls::crypto::aws_lc_rs::default_provider().signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &rustls::crypto::aws_lc_rs::default_provider().signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        rustls::crypto::aws_lc_rs::default_provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}

struct WsStream<S> {
    ws: WebSocketStream<S>,
    read_buf: Vec<u8>,
    read_pos: usize,
}

impl<S> WsStream<S> {
    fn new(ws: WebSocketStream<S>) -> Self {
        Self {
            ws,
            read_buf: Vec::new(),
            read_pos: 0,
        }
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncRead for WsStream<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        loop {
            if this.read_pos < this.read_buf.len() {
                let avail = &this.read_buf[this.read_pos..];
                let n = avail.len().min(buf.remaining());
                buf.put_slice(&avail[..n]);
                this.read_pos += n;
                if this.read_pos == this.read_buf.len() {
                    this.read_buf.clear();
                    this.read_pos = 0;
                }
                return Poll::Ready(Ok(()));
            }
            match ready!(Pin::new(&mut this.ws).poll_next(cx)) {
                Some(Ok(Message::Binary(data))) => {
                    if data.is_empty() {
                        continue;
                    }
                    this.read_buf = data.to_vec();
                    this.read_pos = 0;
                }
                Some(Ok(Message::Text(text))) => {
                    if text.is_empty() {
                        continue;
                    }
                    this.read_buf = text.as_bytes().to_vec();
                    this.read_pos = 0;
                }
                Some(Ok(Message::Close(_))) | None => return Poll::Ready(Ok(())),
                Some(Ok(Message::Ping(_) | Message::Pong(_) | Message::Frame(_))) => continue,
                Some(Err(
                    tokio_tungstenite::tungstenite::Error::ConnectionClosed
                    | tokio_tungstenite::tungstenite::Error::AlreadyClosed
                    | tokio_tungstenite::tungstenite::Error::Protocol(
                        tokio_tungstenite::tungstenite::error::ProtocolError::ResetWithoutClosingHandshake,
                    ),
                )) => return Poll::Ready(Ok(())),
                Some(Err(err)) => {
                    return Poll::Ready(Err(io::Error::other(err.to_string())));
                }
            }
        }
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> AsyncWrite for WsStream<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        ready!(Pin::new(&mut this.ws).poll_ready(cx))
            .map_err(|e| io::Error::other(e.to_string()))?;
        Pin::new(&mut this.ws)
            .start_send(Message::Binary(Bytes::copy_from_slice(buf)))
            .map_err(|e| io::Error::other(e.to_string()))?;
        if let Poll::Ready(Err(e)) = Pin::new(&mut this.ws).poll_flush(cx) {
            return Poll::Ready(Err(io::Error::other(e.to_string())));
        }
        Poll::Ready(Ok(buf.len()))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        Pin::new(&mut this.ws)
            .poll_flush(cx)
            .map_err(|e| io::Error::other(e.to_string()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        // WebSocket has no half-close frame; sending Close triggers bidirectional close
        // and truncates in-flight downstream responses. Flush pending writes only.
        self.poll_flush(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ipv6_host_formatting_and_stripping() {
        let cfg =
            V2rayConfig::build_client("::1".into(), "/ws".into(), false, false, BTreeMap::new())
                .unwrap();
        let req = cfg.build_ws_request().unwrap();
        assert_eq!(req.uri().to_string(), "ws://[::1]/ws");
        assert_eq!(
            req.headers()
                .get(http::header::HOST)
                .and_then(|v| v.to_str().ok()),
            Some("[::1]")
        );

        let bracketed = V2rayConfig::build_client(
            "[::1]:8388".into(),
            "/".into(),
            true,
            true,
            BTreeMap::new(),
        )
        .unwrap();
        let req = bracketed.build_ws_request().unwrap();
        assert_eq!(req.uri().to_string(), "wss://[::1]:8388/");

        assert_eq!(strip_host_port("::1"), "::1");
        assert_eq!(strip_host_port("[::1]"), "::1");
        assert_eq!(strip_host_port("[::1]:8388"), "::1");
        assert_eq!(strip_host_port("example.com:8388"), "example.com");
    }
}
