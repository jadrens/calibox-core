//! Reliable streams over every `transport` that VLESS can use, for protocols with their own
//! framing. REALITY has neither Vision nor DirTLS here, as both need to know what VLESS carries.
use crate::{
    HANDSHAKE, RealityClient, RealityServer,
    config::{InboundTransport, OutboundTransport, reality_only, resolve_tfo, tcp_congestion},
    fallback, hello,
    server::{Server as Vless, read_initial_from},
    transport::Transport,
};
use anyhow::{Context, Result};
use calibox_adtp::AdtpPerf;
use calibox_link::{Listener, adtp::Streams, xhttp::OnStream};
use calibox_transport::{ConnectOptions, Stream, Upstream, net::WithTfo};
use serde::Deserialize;
use std::{future::Future, net::SocketAddr, pin::Pin, sync::Arc};
use tokio::{net::TcpStream, sync::Semaphore, time::timeout};

/// The `transport` of an outbound.
#[derive(Deserialize)]
#[serde(transparent)]
pub struct ClientTransport(WithTfo<OutboundTransport>);

/// The `transport` of an inbound.
#[derive(Deserialize)]
#[serde(transparent)]
pub struct ServerTransport(WithTfo<InboundTransport>);

/// Opens connections to one server.
pub struct Client {
    server: String,
    port: u16,
    upstream: Upstream,
    options: ConnectOptions,
    mode: ClientMode,
}

enum ClientMode {
    Reality(Box<RealityClient>),
    Link(Box<calibox_link::Client>),
}

impl Client {
    /// `unsent_limit` is explained at [`limit_unsent`](calibox_transport::net::limit_unsent).
    pub fn new(
        name: &str,
        server: &str,
        port: u16,
        transport: ClientTransport,
        unsent_limit: Option<u32>,
        adtp_perf: Option<AdtpPerf>,
    ) -> Result<Self> {
        let mut options = ConnectOptions {
            tfo: resolve_tfo(transport.0.tfo),
            unsent_limit,
            ..Default::default()
        };
        let mode =
            match transport.0.kind {
                OutboundTransport::Reality(config) => {
                    reality_only(config.flow.as_deref(), &config.ext)?;
                    let client = config.client()?;
                    let congestion = tcp_congestion(config.tcp_congestion, false)?;
                    options.congestion = congestion.map(|c| c.with_name("outbound", name));
                    ClientMode::Reality(Box::new(client))
                }
                OutboundTransport::Link(link) => ClientMode::Link(Box::new(
                    calibox_link::Client::new(server, port, link, options.clone(), adtp_perf)?,
                )),
            };
        Ok(Self {
            server: server.to_owned(),
            port,
            upstream: Upstream::default(),
            options,
            mode,
        })
    }

    pub fn with_upstream(mut self, upstream: Upstream) -> Result<Self> {
        if let ClientMode::Link(link) = &mut self.mode {
            **link = link.clone().with_upstream(upstream.clone())?;
        }
        self.upstream = upstream;
        Ok(self)
    }

    pub async fn open(&self) -> Result<Stream> {
        match &self.mode {
            ClientMode::Reality(reality) => {
                let (server, port) = (&self.server, self.port);
                let socket = self.upstream.tcp(server, port, &self.options).await?;
                Ok(Box::new(reality.connect(socket, None).await?))
            }
            ClientMode::Link(link) => Ok(link.open().await?.stream),
        }
    }

    pub fn on_network_changed(&self) {
        if let ClientMode::Link(link) = &self.mode {
            link.on_network_changed();
        }
    }
}

/// A stream from a client that has passed the transport.
pub struct Accepted {
    pub stream: Stream,
    pub source: SocketAddr,
    /// Where to send clients that turn out not to be ours. Only REALITY with `fallbacks` has it.
    pub fallback: Option<Fallback>,
}

pub struct Fallback {
    reality: Arc<RealityServer>,
    sni: String,
    alpns: Vec<String>,
    source: SocketAddr,
    local: SocketAddr,
}

impl Fallback {
    /// `initial` is what has been read from `stream`.
    pub async fn relay(self, stream: Stream, initial: &[u8]) -> Result<()> {
        let rule = fallback::select_vless_fallback(
            &self.reality.fallbacks,
            Some(&self.sni),
            &self.alpns,
            initial,
        )
        .context("no matching fallback")?;
        let (dest, xver) = (&rule.dest, rule.xver);
        let (source, local, rxcap, txcap) = (self.source, self.local, rule.rxcap, rule.txcap);
        fallback::relay(stream, dest, xver, source, local, initial, rxcap, txcap).await
    }
}

pub type Handling = Pin<Box<dyn Future<Output = Result<()>> + Send>>;
pub type OnAccepted = Arc<dyn Fn(Accepted) -> Handling + Send + Sync>;

/// The server side of [`Client`].
pub struct Server {
    tfo: bool,
    unsent_limit: Option<u32>,
    mode: ServerMode,
}

enum ServerMode {
    Reality(Arc<RealityServer>),
    Link(Box<calibox_link::Server>),
}

impl Server {
    pub fn new(
        name: &str,
        transport: ServerTransport,
        unsent_limit: Option<u32>,
        adtp_perf: Option<AdtpPerf>,
    ) -> Result<Self> {
        let tfo = resolve_tfo(transport.0.tfo).for_listener();
        let mode = match transport.0.kind {
            InboundTransport::Reality(mut config) => {
                reality_only(config.flow.as_deref(), &config.ext)?;
                let mut server = config.server()?;
                let congestion = tcp_congestion(config.tcp_congestion, false)?;
                server.congestion = congestion.map(|c| c.with_name("inbound", name));
                ServerMode::Reality(Arc::new(server))
            }
            InboundTransport::Link(link) => {
                ServerMode::Link(Box::new(calibox_link::Server::new(link, adtp_perf)?))
            }
        };
        Ok(Self {
            tfo,
            unsent_limit,
            mode,
        })
    }

    pub async fn bind(&self, address: SocketAddr, interface: Option<&str>) -> Result<Listener> {
        match &self.mode {
            ServerMode::Link(link) => link.bind(address, self.tfo, interface).await,
            ServerMode::Reality(_) => {
                let bind = calibox_transport::net::listen_tcp_with_interface;
                Ok(bind(address, self.tfo, interface)?.into())
            }
        }
    }

    pub async fn serve(self, listener: Listener, on_accepted: OnAccepted) -> Result<()> {
        let server = Arc::new(self);
        let limit = Arc::new(Semaphore::new(1024));
        match listener {
            Listener::Tcp(listener) => loop {
                let permit = limit.clone().acquire_owned().await?;
                let (client, source) = calibox_transport::net::accept(&listener).await?;
                let (server, on_accepted) = (server.clone(), on_accepted.clone());
                tokio::spawn(async move {
                    let _permit = permit;
                    if let Err(error) = server.accept(client, source, on_accepted).await {
                        tracing::debug!(%error, "inbound connection ended");
                    }
                });
            },
            Listener::Adtp(listener) => {
                let mut streams = Streams::new(listener);
                loop {
                    let permit = limit.clone().acquire_owned().await?;
                    let (stream, source) = streams.next().await?;
                    let handling = on_accepted(Accepted {
                        stream: Box::new(stream),
                        source,
                        fallback: None,
                    });
                    tokio::spawn(async move {
                        let _permit = permit;
                        if let Err(error) = handling.await {
                            tracing::debug!(%error, "inbound stream ended");
                        }
                    });
                }
            }
        }
    }

    async fn accept(
        &self,
        client: TcpStream,
        source: SocketAddr,
        on_accepted: OnAccepted,
    ) -> Result<()> {
        calibox_transport::net::apply_tcp_stream_options(&client);
        if let Some(bytes) = self.unsent_limit {
            calibox_transport::net::limit_unsent(&client, bytes);
        }
        let link = match &self.mode {
            ServerMode::Link(link) => link,
            ServerMode::Reality(reality) => {
                if let Some(congestion) = &reality.congestion {
                    congestion.apply(&client);
                }
                return match accept_reality(reality, client, source).await? {
                    Some(accepted) => on_accepted(accepted).await,
                    None => Ok(()),
                };
            }
        };
        let stream = link.accept(Box::new(client)).await?;
        let Some(xhttp) = link.xhttp() else {
            return on_accepted(Accepted {
                stream,
                source,
                fallback: None,
            })
            .await;
        };
        let on_stream: OnStream = Arc::new(move |stream, source| {
            let handling = on_accepted(Accepted {
                stream,
                source,
                fallback: None,
            });
            tokio::spawn(async move {
                if let Err(error) = handling.await {
                    tracing::debug!(%error, "inbound stream ended");
                }
            });
        });
        xhttp.serve(stream, source, on_stream).await
    }
}

/// Returns `None` once a client without the right key has been served by the target.
async fn accept_reality(
    reality: &Arc<RealityServer>,
    mut client: TcpStream,
    source: SocketAddr,
) -> Result<Option<Accepted>> {
    let local = client.local_addr()?;
    let initial = read_initial_from(&mut client).await?;
    if initial.raw.is_empty() {
        return Ok(None);
    }
    let valid = match initial.client_hello.as_deref() {
        Some(hello) => match Vless::validate_reality_with(reality, hello) {
            Ok((conn, sni)) => Some((conn, sni, hello::extract_alpns(hello))),
            Err(error) => {
                tracing::debug!(%error, "REALITY authentication failed, falling back");
                None
            }
        },
        None => None,
    };
    let Some((conn, sni, alpns)) = valid else {
        Vless::relay_to_target(reality, client, &initial, source, local).await?;
        return Ok(None);
    };
    let handshake = Vless::finish_reality(reality, conn, &sni, client, source, local);
    let stream: Transport = timeout(HANDSHAKE, handshake).await??;
    let fallback = (!reality.fallbacks.is_empty()).then(|| Fallback {
        reality: reality.clone(),
        sni,
        alpns,
        source,
        local,
    });
    Ok(Some(Accepted {
        stream: Box::new(stream),
        source,
        fallback,
    }))
}
