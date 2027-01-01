use crate::{
    HANDSHAKE, adtp,
    config::{OrAdtp, ServerTransport, StreamTransport, xhttp_alpn},
    tls::{self, TlsAcceptorWrap},
    ws, xhttp,
};
use anyhow::{Context, Result, ensure};
use calibox_adtp::{AdtpPerf, ServerConfig};
use calibox_transport::Stream;
use std::{net::SocketAddr, sync::Arc};
use tokio::{net::TcpListener, time::timeout};

/// The server side of [`Client`](crate::Client).
pub struct Server {
    tls: Option<TlsAcceptorWrap>,
    ws: Option<ws::WsOptions>,
    xhttp: Option<Arc<xhttp::Server>>,
    adtp: Option<ServerConfig>,
}

#[allow(clippy::large_enum_variant)]
pub enum Listener {
    Tcp(TcpListener),
    Adtp(calibox_adtp::Listener),
}

impl Listener {
    pub fn local_addr(&self) -> std::io::Result<SocketAddr> {
        match self {
            Self::Tcp(listener) => listener.local_addr(),
            Self::Adtp(listener) => Ok(listener.local_addr()),
        }
    }
}

impl From<TcpListener> for Listener {
    fn from(listener: TcpListener) -> Self {
        Self::Tcp(listener)
    }
}

impl From<calibox_adtp::Listener> for Listener {
    fn from(listener: calibox_adtp::Listener) -> Self {
        Self::Adtp(listener)
    }
}

impl Server {
    pub fn new(transport: ServerTransport, adtp_perf: Option<AdtpPerf>) -> Result<Self> {
        let mut server = Self {
            tls: None,
            ws: None,
            xhttp: None,
            adtp: None,
        };
        match transport {
            OrAdtp::Adtp(config) => server.adtp = Some(adtp::server_config(*config, adtp_perf)?),
            OrAdtp::Other(StreamTransport::Tcp { .. }) => {}
            OrAdtp::Other(StreamTransport::Tls { config }) => {
                let tls = config.context("transport.type: tls requires transport.config")?;
                server.tls = Some(tls::build_acceptor(&tls)?);
            }
            OrAdtp::Other(StreamTransport::Ws { config }) => server.ws = Some(config.validate()?),
            OrAdtp::Other(StreamTransport::Wss { config }) => {
                let config = config.context("transport.type: wss requires transport.config")?;
                let (ws, tls) = config.split();
                let tls = tls.context("transport.type: wss requires transport.config.tls")?;
                server.ws = Some(ws.validate()?);
                server.tls = Some(tls::build_acceptor(&tls)?);
            }
            OrAdtp::Other(StreamTransport::Xhttp { config }) => {
                let config = config.validate()?;
                ensure!(
                    config.download.is_none(),
                    "xhttp download-settings is only supported on outbounds"
                );
                if let Some(mut tls) = config.tls {
                    ensure!(
                        tls.alpn.as_deref() != Some(&["h3".to_owned()]),
                        "xhttp over HTTP/3 is not supported yet"
                    );
                    tls.alpn.get_or_insert_with(xhttp_alpn);
                    server.tls = Some(tls::build_acceptor(&tls)?);
                }
                server.xhttp = Some(xhttp::Server::new(config.settings));
            }
        }
        Ok(server)
    }

    pub async fn bind(
        &self,
        address: SocketAddr,
        tfo: bool,
        interface: Option<&str>,
    ) -> Result<Listener> {
        Ok(match &self.adtp {
            Some(config) => adtp::bind(config.clone(), address, interface).await?.into(),
            None => {
                calibox_transport::net::listen_tcp_with_interface(address, tfo, interface)?.into()
            }
        })
    }

    /// Set if a connection can carry many streams. It serves what [`Self::accept`] returns.
    pub fn xhttp(&self) -> Option<&Arc<xhttp::Server>> {
        self.xhttp.as_ref()
    }

    /// Finishes the handshakes on a new connection.
    pub async fn accept(&self, mut stream: Stream) -> Result<Stream> {
        if let Some(tls) = &self.tls {
            stream = Box::new(timeout(HANDSHAKE, tls.accept(stream)).await??);
        }
        if let Some(options) = &self.ws {
            stream = timeout(HANDSHAKE, ws::accept(stream, options)).await??;
        }
        Ok(stream)
    }
}
