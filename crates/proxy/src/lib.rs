//! HTTP/1, HTTPS, SOCKS5 and mixed (HTTP + SOCKS5) adapters for calibox-core.
mod http;
mod socks;
mod tls;

use anyhow::{Context, Result, ensure};
use async_trait::async_trait;
use calibox_transport::{
    ConnectOptions, Flow, Handler, Origin, Stream, Target, Upstream, tls::ServerTls,
};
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

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct ClientTls {
    pub server_name: Option<String>,
    pub ca_file: Option<PathBuf>,
}

/// Has no `Debug`, because `tls` can hold a private key.
#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Inbound {
    #[serde(rename = "type")]
    pub protocol: Protocol,
    pub users: Option<Vec<Auth>>,
    pub tls: Option<ServerTls>,
    pub fullcone: Option<bool>,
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
    /// From the request, see [`http::MARK`].
    label: Option<Arc<str>>,
    handler: Arc<dyn Handler>,
}

impl Session {
    fn flow(&self, target: Target) -> Flow {
        let mut origin = Origin::new(&*self.name, self.peer).user(self.user);
        origin.ingress.label = self.label.clone();
        Flow::new(target, origin)
    }

    async fn connect(&self, target: Target) -> Result<calibox_transport::TcpSession> {
        timeout(HANDSHAKE, self.handler.open_tcp(self.flow(target))).await?
    }

    async fn relay_tcp_with_prefix(
        &self,
        socket: TcpStream,
        target: Target,
        prefix: &[u8],
        reply: calibox_transport::TcpReply<'_>,
    ) -> Result<()> {
        self.handler
            .relay_tcp_with_prefix(socket, self.flow(target), prefix, reply)
            .await
    }
}

impl Inbound {
    fn validate_users(&self) -> Result<()> {
        validate(self.protocol, None, self.tls.is_some())?;
        ensure!(
            matches!(self.protocol, Protocol::Socks5 | Protocol::Mixed) || self.fullcone.is_none(),
            "fullcone requires type socks5 or mixed"
        );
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
                    .context("HTTPS inbound requires tls.certs")?,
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
            config.tls.context("HTTPS inbound requires tls.certs")?,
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
            label: None,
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
    auth_basic: Option<Arc<str>>,
    tls: Option<tls::Client>,
    upstream: Upstream,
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
        let auth_basic = match config.protocol {
            Protocol::Http | Protocol::Https => config
                .auth
                .as_ref()
                .map(|a| Arc::from(http::credentials(a))),
            _ => None,
        };
        let tls = if config.protocol == Protocol::Https {
            Some(tls::Client::new(&config.server, config.tls.as_ref())?)
        } else {
            None
        };
        Ok(Self {
            config,
            auth_basic,
            tls,
            upstream: Upstream::default(),
        })
    }

    pub fn with_upstream(mut self, upstream: Upstream) -> Self {
        self.upstream = upstream;
        self
    }
}

#[async_trait]
impl Handler for Outbound {
    async fn connect(&self, flow: Flow) -> Result<Stream> {
        ensure!(flow.target.port != 0, "invalid destination port");
        timeout(HANDSHAKE, async {
            let (server, port) = (&self.config.server, self.config.port);
            let options = ConnectOptions::default();
            let socket = self.upstream.tcp(server, port, &options).await?;
            let auth = self.config.auth.as_ref();
            let basic = self.auth_basic.as_deref();
            match self.config.protocol {
                Protocol::Socks5 => socks::connect(socket, auth, flow).await,
                Protocol::Http => match calibox_transport::relay::take_raw_tcp(socket) {
                    Ok((tcp, initial)) => {
                        let (tcp, rem) = http::connect_io(tcp, &initial, basic, &flow).await?;
                        Ok(calibox_transport::relay::PrefixedStream::boxed(tcp, &rem))
                    }
                    Err(stream) => {
                        let (stream, rem) = http::connect_io(stream, &[], basic, &flow).await?;
                        Ok(calibox_transport::relay::PrefixedStream::wrap_stream(
                            stream, &rem,
                        ))
                    }
                },
                Protocol::Https => {
                    let client = self.tls.as_ref().context("missing HTTPS TLS client")?;
                    let tls_stream = client.connect(socket).await?;
                    let (tls_stream, rem) = http::connect_io(tls_stream, &[], basic, &flow).await?;
                    Ok(calibox_transport::relay::PrefixedStream::boxed(
                        tls_stream, &rem,
                    ))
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
        ensure!(flow.target.port != 0, "invalid destination port");
        timeout(HANDSHAKE, async {
            socks::associate(self, flow).await.map(Some)
        })
        .await
        .context("SOCKS5 UDP timeout")?
    }
}

#[doc(hidden)]
pub mod fuzz {
    use super::*;
    use hyper::{
        HeaderMap,
        header::{HeaderName, HeaderValue},
        http::uri::Authority,
    };
    use std::{
        future::Future,
        task::{Context, Poll, Waker},
    };

    fn poll_once<F: Future>(fut: F) -> Option<F::Output> {
        let mut fut = std::pin::pin!(fut);
        let mut cx = Context::from_waker(Waker::noop());
        match fut.as_mut().poll(&mut cx) {
            Poll::Ready(out) => Some(out),
            Poll::Pending => None,
        }
    }

    pub fn fuzz_wire(data: &[u8]) {
        let mut slice = data;
        let _ = poll_once(socks::read_target(&mut slice));
        let _ = poll_once(socks::unpack_udp(data));

        if let Ok(s) = std::str::from_utf8(data) {
            if let Ok(auth) = s.parse::<Authority>() {
                let _ = http::destination(&auth, None);
                let _ = http::destination(&auth, Some(80));
            }
            let mut headers = HeaderMap::new();
            for line in s.lines().take(16) {
                if let Some((k, v)) = line.split_once(':')
                    && let (Ok(name), Ok(val)) = (
                        k.trim().parse::<HeaderName>(),
                        HeaderValue::from_str(v.trim()),
                    )
                {
                    headers.append(name, val);
                }
            }
            let mut h2 = headers.clone();
            http::strip_hop_headers(&mut headers, false);
            http::strip_hop_headers(&mut h2, true);
        }
    }
}
