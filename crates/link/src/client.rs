use crate::{
    adtp,
    config::{ClientTransport, OrAdtp, StreamTransport, xhttp_alpn},
    tls::{self, ClientTls, TlsConnectorWrap},
    ws, xhttp,
};
use anyhow::Result;
use calibox_adtp::{AdtpPerf, EarlyGate};
use calibox_transport::{ConnectOptions, Stream, Upstream};
use std::sync::Arc;

/// Opens connections to one server.
#[derive(Clone)]
pub struct Client {
    server: String,
    port: u16,
    upstream: Upstream,
    options: ConnectOptions,
    kind: Kind,
}

#[derive(Clone)]
enum Kind {
    Tcp {
        tls: Option<TlsConnectorWrap>,
        ws: Option<ws::WsOptions>,
    },
    Xhttp(Arc<xhttp::Client>),
    Adtp(Arc<adtp::Client>),
}

pub struct Opened {
    pub stream: Stream,
    /// Watches whether the server accepts what is sent as 0-RTT data.
    pub early: Option<EarlyGate>,
}

impl Client {
    pub fn new(
        server: &str,
        port: u16,
        transport: ClientTransport,
        options: ConnectOptions,
        adtp_perf: Option<AdtpPerf>,
    ) -> Result<Self> {
        let upstream = Upstream::default();
        let kind = match transport {
            OrAdtp::Adtp(config) => Kind::Adtp(Arc::new(adtp::Client::new(
                server,
                port,
                *config,
                adtp_perf,
                upstream.clone(),
            )?)),
            OrAdtp::Other(StreamTransport::Tcp { .. }) => Kind::Tcp {
                tls: None,
                ws: None,
            },
            OrAdtp::Other(StreamTransport::Tls { config }) => Kind::Tcp {
                tls: Some(tls::build_connector(&config.unwrap_or_default(), server)?),
                ws: None,
            },
            OrAdtp::Other(StreamTransport::Ws { config }) => Kind::Tcp {
                tls: None,
                ws: Some(config.validate()?),
            },
            OrAdtp::Other(StreamTransport::Wss { config }) => {
                let (ws, tls) = config.unwrap_or_default().split();
                Kind::Tcp {
                    tls: Some(tls::build_connector(&tls.unwrap_or_default(), server)?),
                    ws: Some(ws.validate()?),
                }
            }
            OrAdtp::Other(StreamTransport::Xhttp { config }) => {
                let config = config.validate()?;
                let up = xhttp_target(server, port, config.settings, config.tls)?;
                let down = config.download.map(|(server, port, settings, tls)| {
                    xhttp_target(&server, port, settings, tls)
                });
                Kind::Xhttp(Arc::new(xhttp::Client::new(up, down.transpose()?)))
            }
        };
        Ok(Self {
            server: server.to_owned(),
            port,
            upstream,
            options,
            kind,
        })
    }

    pub fn with_upstream(mut self, upstream: Upstream) -> Result<Self> {
        if let Kind::Adtp(client) = &mut self.kind {
            *client = Arc::new(client.with_upstream(upstream.clone())?);
        }
        self.upstream = upstream;
        Ok(self)
    }

    /// For protocols that send datagrams over ADTP on their own.
    pub fn adtp(&self) -> Option<&adtp::Client> {
        match &self.kind {
            Kind::Adtp(client) => Some(client),
            _ => None,
        }
    }

    /// Whether the first bytes written become part of the handshake.
    pub fn has_early_data(&self) -> bool {
        matches!(&self.kind, Kind::Tcp { ws: Some(ws), .. } if ws.max_early_data > 0)
    }

    pub async fn open(&self) -> Result<Opened> {
        let stream = match &self.kind {
            Kind::Tcp { tls, ws } => self.open_tcp(tls.as_ref(), ws.as_ref()).await?,
            Kind::Xhttp(client) => {
                let dial = XhttpDial {
                    upstream: self.upstream.clone(),
                    options: self.options.clone(),
                };
                client.open(Arc::new(dial)).await?
            }
            Kind::Adtp(client) => {
                let stream = client.stream().await?;
                let early = Some(stream.early_gate());
                let stream = Box::new(stream);
                return Ok(Opened { stream, early });
            }
        };
        let early = None;
        Ok(Opened { stream, early })
    }

    async fn open_tcp(
        &self,
        tls: Option<&TlsConnectorWrap>,
        ws: Option<&ws::WsOptions>,
    ) -> Result<Stream> {
        let (server, port) = (&self.server, self.port);
        let mut stream = self.upstream.tcp(server, port, &self.options).await?;
        if let Some(tls) = tls {
            stream = Box::new(tls.connect(stream).await?);
        }
        if let Some(options) = ws {
            let name = tls.map(|tls| tls.server_name());
            let host = name.as_deref().unwrap_or(server);
            let authority = ws::authority(host, port, tls.is_some());
            stream = ws::connect(stream, authority, options).await?;
        }
        Ok(stream)
    }

    pub fn on_network_changed(&self) {
        if let Some(client) = self.adtp() {
            client.on_network_changed();
        }
    }
}

/// `download-settings` may name another server.
struct XhttpDial {
    upstream: Upstream,
    options: ConnectOptions,
}

impl xhttp::Dial for XhttpDial {
    fn dial(&self, server: String, port: u16) -> xhttp::BoxFuture<Result<Stream>> {
        let (upstream, options) = (self.upstream.clone(), self.options.clone());
        Box::pin(async move { upstream.tcp(&server, port, &options).await })
    }
}

fn xhttp_target(
    server: &str,
    port: u16,
    settings: xhttp::Settings,
    tls: Option<ClientTls>,
) -> Result<xhttp::ClientTarget> {
    let alpn = tls.as_ref().and_then(|t| t.alpn.as_deref());
    let http = xhttp::HttpVersion::decide(tls.is_some(), alpn)?;
    let mut tls_server_name = None;
    let tls = match tls {
        Some(mut config) => {
            config.alpn.get_or_insert_with(xhttp_alpn);
            let connector = tls::build_connector(&config, server)?;
            tls_server_name = Some(connector.server_name().into_owned());
            let wrap: xhttp::TlsWrap = Arc::new(move |stream| {
                let connector = connector.clone();
                Box::pin(async move {
                    let stream = connector.connect(stream).await?;
                    http.check_alpn(stream.get_ref().1.alpn_protocol())?;
                    Ok(Box::new(stream) as Stream)
                })
            });
            Some(wrap)
        }
        None => None,
    };
    Ok(xhttp::ClientTarget {
        server: server.to_owned(),
        port,
        settings,
        tls,
        tls_server_name,
        http,
    })
}
