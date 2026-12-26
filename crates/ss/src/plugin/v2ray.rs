//! WebSocket the way v2ray-plugin does it.
use std::collections::BTreeMap;

use anyhow::{Result, anyhow};
use calibox_link::{
    tls::{self, ClientTls, TlsAcceptorWrap, TlsConnectorWrap},
    ws::{self, Shutdown, WsConfig, WsOptions},
};
use calibox_transport::{
    Stream,
    tls::{Certificate, ServerTls},
};
use http::{Request, StatusCode};

/// A response can still arrive after the request has ended.
const SHUTDOWN: Shutdown = Shutdown::Flush;

#[derive(Clone)]
pub(crate) struct V2rayClient {
    host: String,
    ws: WsOptions,
    tls: Option<TlsConnectorWrap>,
}

impl V2rayClient {
    pub(crate) fn new(
        host: String,
        path: String,
        tls: bool,
        skip_cert_verify: bool,
        headers: BTreeMap<String, String>,
    ) -> Result<Self> {
        let ws = WsConfig {
            path: Some(normalize_path(&path)),
            headers,
            ..Default::default()
        };
        let tls = if tls {
            let config = ClientTls {
                skip_cert_verify,
                alpn: Some(vec!["http/1.1".to_owned()]),
                ..Default::default()
            };
            Some(tls::build_connector(&config, strip_host_port(&host))?)
        } else {
            None
        };
        Ok(Self {
            host,
            ws: ws.validate()?,
            tls,
        })
    }

    pub(crate) async fn wrap(&self, mut stream: Stream) -> Result<Stream> {
        if let Some(tls) = &self.tls {
            stream = Box::new(tls.connect(stream).await?);
        }
        ws::connect_with(stream, self.request()?, SHUTDOWN).await
    }

    fn request(&self) -> Result<Request<()>> {
        ws::build_request(&format_uri_host(&self.host), &self.ws, None)
    }
}

#[derive(Clone)]
pub(crate) struct V2rayServer {
    host: String,
    path: String,
    tls: Option<TlsAcceptorWrap>,
}

impl V2rayServer {
    pub(crate) fn new(
        host: String,
        path: String,
        tls: bool,
        certificate: Option<&str>,
        private_key: Option<&str>,
    ) -> Result<Self> {
        let tls = if tls {
            let cert = certificate
                .ok_or_else(|| anyhow!("v2ray-plugin TLS server requires certificate"))?;
            let key = private_key
                .ok_or_else(|| anyhow!("v2ray-plugin TLS server requires private-key"))?;
            let (cert, cert_file) = inline_or_file(cert);
            let (key, key_file) = inline_or_file(key);
            let config = ServerTls {
                certs: vec![Certificate {
                    cert,
                    key,
                    cert_file,
                    key_file,
                    server_names: None,
                }],
                alpn: None,
                client_ca_file: None,
                client_ca: None,
            };
            Some(tls::build_acceptor(&config)?)
        } else {
            None
        };
        Ok(Self {
            host,
            path: normalize_path(&path),
            tls,
        })
    }

    pub(crate) async fn wrap(&self, mut stream: Stream) -> Result<Stream> {
        if let Some(tls) = &self.tls {
            stream = Box::new(tls.accept(stream).await?);
        }
        let expected = strip_host_port(&self.host);
        ws::accept_with(stream, SHUTDOWN, |request| {
            let host = request.headers().get(http::header::HOST);
            let host = host
                .and_then(|v| v.to_str().ok())
                .map_or("", strip_host_port);
            if !expected.is_empty() && !host.eq_ignore_ascii_case(expected)
                || self.path != "/" && request.uri().path() != self.path
            {
                return Err(StatusCode::NOT_FOUND);
            }
            Ok(())
        })
        .await
    }
}

/// Settings can hold a PEM block or the path of one.
fn inline_or_file(source: &str) -> (Option<Vec<String>>, Option<std::path::PathBuf>) {
    if source.contains("-----BEGIN ") {
        (Some(vec![source.to_owned()]), None)
    } else {
        (None, Some(source.into()))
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

fn normalize_path(path: &str) -> String {
    if path.is_empty() {
        "/".to_owned()
    } else if path.starts_with('/') {
        path.to_owned()
    } else {
        format!("/{path}")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ipv6_host_formatting_and_stripping() {
        let cfg =
            V2rayClient::new("::1".into(), "/ws".into(), false, false, BTreeMap::new()).unwrap();
        let req = cfg.request().unwrap();
        assert_eq!(req.uri().to_string(), "ws://[::1]/ws");
        assert_eq!(
            req.headers()
                .get(http::header::HOST)
                .and_then(|v| v.to_str().ok()),
            Some("[::1]")
        );

        let bracketed =
            V2rayClient::new("[::1]:8388".into(), "/".into(), true, true, BTreeMap::new()).unwrap();
        let req = bracketed.request().unwrap();
        assert_eq!(req.uri().to_string(), "ws://[::1]:8388/");

        assert_eq!(strip_host_port("::1"), "::1");
        assert_eq!(strip_host_port("[::1]"), "::1");
        assert_eq!(strip_host_port("[::1]:8388"), "::1");
        assert_eq!(strip_host_port("example.com:8388"), "example.com");
    }
}
