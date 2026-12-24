//! Connections outside the tailnet, to the control server and the relays.
use crate::config::Config;
use anyhow::{Context, Result, bail, ensure};
use calibox_transport::{
    Dialer, Stream,
    net::{BindOptions, HappyEyeballs, HostResolver},
};
use rustls::{
    ClientConfig, RootCertStore,
    pki_types::{CertificateDer, ServerName, pem::PemObject},
};
use std::{net::SocketAddr, sync::Arc, time::Duration};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    time::timeout,
};
use url::Url;

const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_HEADERS: usize = 16 * 1024;
const MAX_BODY: u64 = 1024 * 1024;

#[derive(Clone)]
pub(crate) struct Net {
    pub(crate) resolver: Option<Arc<HostResolver>>,
    pub(crate) bind: BindOptions,
    pub(crate) dialer: Option<Dialer>,
    tls: Arc<ClientConfig>,
}

impl Net {
    pub(crate) fn new(config: &Config) -> Result<Self> {
        let mut roots = RootCertStore::from_iter(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        if let Some(path) = &config.ca_file {
            let before = roots.len();
            let read = || CertificateDer::pem_file_iter(path);
            for cert in read().with_context(|| format!("cannot read {}", path.display()))? {
                roots.add(cert.context("invalid certificate in ca")?)?;
            }
            ensure!(roots.len() > before, "ca contains no certificate");
        }
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let tls = ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()?
            .with_root_certificates(roots)
            .with_no_client_auth();
        Ok(Self {
            resolver: None,
            bind: BindOptions::default(),
            dialer: None,
            tls: Arc::new(tls),
        })
    }

    pub(crate) async fn resolve(&self, host: &str, port: u16) -> Result<Vec<SocketAddr>> {
        let resolver = self.resolver.as_deref();
        Ok(calibox_transport::net::resolve_host(host, port, resolver).await?)
    }

    pub(crate) async fn tcp(&self, host: &str, port: u16) -> Result<Stream> {
        if let Some(dialer) = &self.dialer {
            return dialer.tcp(host, port).await;
        }
        let addresses = self.resolve(host, port).await?;
        let race = HappyEyeballs {
            try_delay: Duration::from_millis(250),
            prioritize_ipv6: None,
            interleave: 1,
            max_concurrent_try: 4,
        };
        let stream = calibox_transport::net::connect_addresses_with_bind(
            &addresses,
            false,
            Some(&race),
            &self.bind,
        );
        Ok(Box::new(stream.await?))
    }

    pub(crate) async fn tls(&self, stream: Stream, name: &str) -> Result<Stream> {
        let name = ServerName::try_from(name.to_owned())?;
        let connector = tokio_rustls::TlsConnector::from(self.tls.clone());
        Ok(Box::new(connector.connect(name, stream).await?))
    }

    async fn open(&self, url: &Url) -> Result<Stream> {
        let host = url.host_str().context("the URL has no host")?;
        let host = host.trim_matches(['[', ']']);
        let port = url.port_or_known_default().context("the URL has no port")?;
        let connect = async {
            let stream = self.tcp(host, port).await?;
            if url.scheme() == "https" {
                return self.tls(stream, host).await;
            }
            Ok(stream)
        };
        let result = timeout(CONNECT_TIMEOUT, connect).await;
        result.with_context(|| format!("connection to {host} timed out"))?
    }

    pub(crate) async fn get(&self, url: &Url) -> Result<Vec<u8>> {
        let mut stream = self.open(url).await?;
        // The body of an HTTP/1.0 answer simply ends with the connection.
        let request = format!(
            "GET {} HTTP/1.0\r\nHost: {}\r\n\r\n",
            target(url),
            authority(url)
        );
        let exchange = async {
            stream.write_all(request.as_bytes()).await?;
            stream.flush().await?;
            let status = read_headers(&mut stream).await?;
            ensure!(status == 200, "{url} answered {status}");
            let mut body = Vec::new();
            match stream.take(MAX_BODY).read_to_end(&mut body).await {
                // Some servers leave out the end of TLS.
                Err(error) if error.kind() != std::io::ErrorKind::UnexpectedEof => Err(error)?,
                _ => Ok(body),
            }
        };
        timeout(CONNECT_TIMEOUT, exchange)
            .await
            .context("no answer in time")?
    }

    /// Sends a request to change the protocol, and returns the connection for the new one.
    pub(crate) async fn upgrade(
        &self,
        stream: Option<Stream>,
        method: &str,
        url: &Url,
        protocol: &str,
        header: &str,
    ) -> Result<Stream> {
        let mut stream = match stream {
            Some(stream) => stream,
            None => self.open(url).await?,
        };
        let length = if method == "POST" {
            "Content-Length: 0\r\n"
        } else {
            ""
        };
        let request = format!(
            "{method} {} HTTP/1.1\r\nHost: {}\r\nUpgrade: {protocol}\r\nConnection: upgrade\r\n{length}{header}\r\n",
            target(url),
            authority(url),
        );
        let exchange = async {
            stream.write_all(request.as_bytes()).await?;
            stream.flush().await?;
            let status = read_headers(&mut stream).await?;
            ensure!(status == 101, "{} answered {status}", authority(url));
            anyhow::Ok(())
        };
        timeout(CONNECT_TIMEOUT, exchange)
            .await
            .context("no answer in time")??;
        Ok(stream)
    }
}

fn target(url: &Url) -> String {
    match url.query() {
        Some(query) => format!("{}?{query}", url.path()),
        None => url.path().to_owned(),
    }
}

/// The host, and the port if it is not the usual one.
pub(crate) fn authority(url: &Url) -> String {
    let host = url.host_str().unwrap_or_default();
    match url.port() {
        Some(port) => format!("{host}:{port}"),
        None => host.to_owned(),
    }
}

/// Reads no further than the empty line, because another protocol may follow. Returns the status.
async fn read_headers(stream: &mut Stream) -> Result<u16> {
    let mut headers = Vec::new();
    while !headers.ends_with(b"\r\n\r\n") {
        if headers.len() >= MAX_HEADERS {
            bail!("the HTTP headers are too long");
        }
        headers.push(stream.read_u8().await?);
    }
    let line = String::from_utf8_lossy(&headers);
    let status = line
        .split(' ')
        .nth(1)
        .and_then(|status| status.parse().ok());
    status.context("not an HTTP server")
}
