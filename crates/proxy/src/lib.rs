//! HTTP/1, HTTPS, SOCKS5 and mixed (HTTP + SOCKS5) adapters for calibox-core.
mod http;
mod socks;
mod tls;

use anyhow::{Context, Result, ensure};
use async_trait::async_trait;
use calibox_transport::{Flow, Handler, Stream};
use serde::Deserialize;
use std::{fmt, net::SocketAddr, path::PathBuf, sync::Arc, time::Duration};
use tokio::{
    net::{TcpListener, TcpStream},
    time::timeout,
};

const HANDSHAKE: Duration = Duration::from_secs(30);

#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum Protocol {
    Http,
    Https,
    Socks5,
    Mixed,
}

#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Auth {
    pub username: String,
    pub password: String,
}

impl fmt::Debug for Auth {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Auth([redacted])")
    }
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServerTls {
    pub cert: PathBuf,
    pub key: PathBuf,
}

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct ClientTls {
    pub server_name: Option<String>,
    pub ca_file: Option<PathBuf>,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Inbound {
    #[serde(rename = "type")]
    pub protocol: Protocol,
    pub users: Option<Vec<Auth>>,
    pub tls: Option<ServerTls>,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Proxy {
    #[serde(rename = "type")]
    pub protocol: Protocol,
    pub server: String,
    pub port: u16,
    pub auth: Option<Auth>,
    pub tls: Option<ClientTls>,
}

fn validate(protocol: Protocol, auth: Option<&Auth>, tls: bool) -> Result<()> {
    ensure!(
        protocol == Protocol::Https || !tls,
        "TLS settings require type https"
    );
    if let Some(auth) = auth {
        ensure!(
            !auth.username.is_empty() && !auth.password.is_empty(),
            "empty proxy credentials"
        );
        if matches!(protocol, Protocol::Socks5 | Protocol::Mixed) {
            ensure!(
                auth.username.len() <= 255 && auth.password.len() <= 255,
                "SOCKS5 credentials exceed 255 bytes"
            );
        }
        if protocol != Protocol::Socks5 {
            ensure!(!auth.username.contains(':'), "invalid Basic username");
        }
    }
    Ok(())
}

#[derive(Clone)]
struct Session {
    name: Arc<str>,
    interface: Option<Arc<str>>,
    peer: SocketAddr,
    auth: Arc<[Auth]>,
    user: Option<usize>,
    handler: Arc<dyn Handler>,
}

impl Session {
    fn flow(&self, host: String, port: u16) -> Flow {
        Flow {
            user: self.user,
            inbound: self.name.to_string(),
            source: self.peer,
            host,
            port,
            ingress: Default::default(),
        }
    }

    async fn connect(&self, host: String, port: u16) -> Result<calibox_transport::TcpSession> {
        timeout(HANDSHAKE, self.handler.open_tcp(self.flow(host, port))).await?
    }

    async fn relay_tcp(
        &self,
        socket: TcpStream,
        host: String,
        port: u16,
        reply: calibox_transport::TcpReply<'_>,
    ) -> Result<()> {
        self.handler
            .relay_tcp(socket, self.flow(host, port), reply)
            .await
    }
}

impl Inbound {
    fn validate_users(&self) -> Result<()> {
        validate(self.protocol, None, self.tls.is_some())?;
        if let Some(users) = &self.users {
            ensure!(!users.is_empty(), "expected nonempty users");
            let mut names = std::collections::HashSet::new();
            for auth in users {
                validate(self.protocol, Some(auth), self.tls.is_some())?;
                ensure!(names.insert(&auth.username), "duplicate proxy username");
            }
        }
        Ok(())
    }
    pub fn check(&self) -> Result<()> {
        self.validate_users()?;
        if self.protocol == Protocol::Https {
            tls::acceptor(
                self.tls
                    .clone()
                    .context("HTTPS inbound requires tls.cert and tls.key")?,
            )?;
        }
        Ok(())
    }
}
/// Serve an already-bound listener. Accepted connections run independently.
pub async fn serve(
    listener: TcpListener,
    name: String,
    config: Inbound,
    handler: Arc<dyn Handler>,
) -> Result<()> {
    serve_with_interface(listener, name, config, None, handler).await
}

pub async fn serve_with_interface(
    listener: TcpListener,
    name: String,
    config: Inbound,
    interface: Option<Arc<str>>,
    handler: Arc<dyn Handler>,
) -> Result<()> {
    config.validate_users()?;
    let acceptor = if config.protocol == Protocol::Https {
        Some(tls::acceptor(
            config
                .tls
                .context("HTTPS inbound requires tls.cert and tls.key")?,
        )?)
    } else {
        None
    };
    let name: Arc<str> = name.into();
    let auth: Arc<[Auth]> = config.users.unwrap_or_default().into();
    loop {
        let (socket, peer) = calibox_transport::net::accept(&listener).await?;
        let session = Session {
            name: name.clone(),
            interface: interface.clone(),
            peer,
            auth: auth.clone(),
            user: None,
            handler: calibox_transport::Tagged::accepted(&handler, &socket),
        };
        let acceptor = acceptor.clone();
        tokio::spawn(async move {
            let result = match config.protocol {
                Protocol::Socks5 => socks::serve(socket, session).await,
                Protocol::Http | Protocol::Https => http::serve(socket, acceptor, session).await,
                Protocol::Mixed => serve_mixed(socket, session).await,
            };
            if let Err(error) = result {
                tracing::debug!(%peer, %error, "proxy connection ended");
            }
        });
    }
}

async fn serve_mixed(socket: TcpStream, session: Session) -> Result<()> {
    let mut first = [0u8; 1];
    let n = timeout(HANDSHAKE, socket.peek(&mut first)).await??;
    ensure!(n == 1, "empty mixed proxy connection");
    if first[0] == 5 {
        socks::serve(socket, session).await
    } else {
        http::serve(socket, None, session).await
    }
}

pub struct Outbound {
    config: Proxy,
    tls: Option<tls::Client>,
    dialer: Option<calibox_transport::Dialer>,
    resolver: Option<Arc<calibox_transport::net::HostResolver>>,
    bind: calibox_transport::net::BindOptions,
}

impl Outbound {
    pub fn new(config: Proxy) -> Result<Self> {
        ensure!(
            config.protocol != Protocol::Mixed,
            "mixed protocol is inbound-only"
        );
        ensure!(
            !config.server.is_empty() && config.port != 0,
            "missing proxy address"
        );
        validate(config.protocol, config.auth.as_ref(), config.tls.is_some())?;
        let tls = if config.protocol == Protocol::Https {
            Some(tls::Client::new(&config.server, config.tls.as_ref())?)
        } else {
            None
        };
        Ok(Self {
            config,
            tls,
            dialer: None,
            resolver: None,
            bind: calibox_transport::net::BindOptions::default(),
        })
    }

    pub fn with_dialer(mut self, dialer: Option<calibox_transport::Dialer>) -> Self {
        self.dialer = dialer;
        self
    }

    pub fn with_resolver(
        mut self,
        resolver: Option<Arc<calibox_transport::net::HostResolver>>,
    ) -> Self {
        self.resolver = resolver;
        self
    }

    pub fn with_bind(mut self, bind: calibox_transport::net::BindOptions) -> Self {
        self.bind = bind;
        self
    }

    async fn dial_direct(&self) -> Result<TcpStream> {
        let addresses = calibox_transport::net::resolve_host(
            &self.config.server,
            self.config.port,
            self.resolver.as_deref(),
        )
        .await
        .context("resolving upstream proxy")?;
        calibox_transport::net::connect_addresses_with_bind(&addresses, false, None, &self.bind)
            .await
            .context("connecting to upstream proxy")
    }
}

#[async_trait]
impl Handler for Outbound {
    async fn connect(&self, flow: Flow) -> Result<Stream> {
        ensure!(flow.port != 0, "invalid destination port");
        timeout(HANDSHAKE, async {
            let socket: Stream = match &self.dialer {
                Some(dialer) => dialer.tcp(&self.config.server, self.config.port).await?,
                None => Box::new(self.dial_direct().await?),
            };
            let auth = self.config.auth.as_ref();
            match self.config.protocol {
                Protocol::Socks5 => socks::connect(socket, auth, flow).await,
                Protocol::Http | Protocol::Https => {
                    let stream: Stream = match &self.tls {
                        Some(client) => client.connect(socket).await?,
                        None => socket,
                    };
                    http::connect(stream, auth, flow).await
                }
                Protocol::Mixed => anyhow::bail!("mixed protocol is inbound-only"),
            }
        })
        .await
        .context("proxy handshake timeout")?
    }

    async fn associate(&self, flow: Flow) -> Result<Option<calibox_transport::udp::Association>> {
        ensure!(
            self.config.protocol == Protocol::Socks5,
            "UDP requires SOCKS5"
        );
        ensure!(flow.port != 0, "invalid destination port");
        timeout(HANDSHAKE, async {
            socks::associate(self, flow).await.map(Some)
        })
        .await
        .context("SOCKS5 UDP timeout")?
    }
}
