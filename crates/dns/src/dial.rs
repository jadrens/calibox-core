//! Sends queries to a server directly or through an outbound.
use anyhow::{Context as _, Result, bail};
use calibox_transport::{
    Dialer, Handler, Stream,
    net::BindOptions,
    udp::{Association, Datagram},
};
use quinn::{
    AsyncUdpSocket, UdpPoller,
    udp::{RecvMeta, Transmit},
};
use std::{
    fmt,
    io::{self, IoSliceMut},
    net::{Ipv4Addr, SocketAddr},
    pin::Pin,
    sync::{Arc, Mutex},
    task::{Context, Poll, ready},
};
use tokio::{net::UdpSocket, sync::mpsc, task::JoinHandle};

/// Who needs the addresses of a domain.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum QueryOrigin {
    /// A client asked for them. It is not known yet which connections follow.
    Client,
    /// The core itself, for a connection that leaves through `DIRECT` or for an IP rule.
    Direct,
}

/// How the queries for a domain reach the servers of `ns`.
pub enum QueryRoute {
    Direct,
    Node(QueryNode),
    /// Connections to the domain are rejected, so it is not looked up.
    Reject,
}

/// The engine that decided was replaced by a reload. Its clients get no answer, so that they
/// connect again and reach the new one.
#[derive(Debug)]
pub struct Retired;

impl std::fmt::Display for Retired {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("the configuration was reloaded")
    }
}

impl std::error::Error for Retired {}

/// Decides how to look up a domain. Set by the engine, which knows the outbounds.
pub type RouteQuery = dyn Fn(&str, QueryOrigin) -> Result<QueryRoute> + Send + Sync;

/// Finds the outbound of a `ts://` server. Set by the engine.
pub type FindOutbound = dyn Fn(&str) -> Result<Arc<dyn Handler>> + Send + Sync;

#[derive(Clone)]
pub struct QueryNode {
    pub name: Arc<str>,
    pub handler: Arc<dyn Handler>,
    /// Whether the node resolves the hostnames of servers itself.
    pub remote_dns: bool,
}

/// The address of a server.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub(crate) enum Peer {
    Ip(SocketAddr),
    Name(String, u16),
}

impl fmt::Display for Peer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Ip(addr) => addr.fmt(f),
            Self::Name(host, port) => write!(f, "{host}:{port}"),
        }
    }
}

/// Connections are only reused for the same server through the same outbound.
pub(crate) type PoolKey = (Option<Arc<str>>, Peer);

#[derive(Clone, Default)]
pub(crate) struct Dial {
    /// Only for direct connections.
    pub(crate) bind: BindOptions,
    pub(crate) node: Option<QueryNode>,
}

impl Dial {
    pub(crate) fn key(&self, peer: &Peer) -> PoolKey {
        (
            self.node.as_ref().map(|node| node.name.clone()),
            peer.clone(),
        )
    }

    /// The outbound with the host and port to pass to it, or the address to connect to.
    fn target(
        &self,
        peer: &Peer,
    ) -> Result<std::result::Result<(Dialer, String, u16), SocketAddr>> {
        Ok(match (&self.node, peer) {
            (Some(node), peer) => {
                let (host, port) = match peer {
                    Peer::Ip(addr) => (addr.ip().to_string(), addr.port()),
                    Peer::Name(host, port) => (host.clone(), *port),
                };
                Ok((Dialer::new(node.handler.clone()), host, port))
            }
            (None, Peer::Ip(addr)) => Err(*addr),
            (None, Peer::Name(host, _)) => bail!("DNS server {host} was not resolved"),
        })
    }

    pub(crate) async fn tcp(&self, peer: &Peer) -> Result<Stream> {
        match self.target(peer)? {
            Ok((dialer, host, port)) => dialer.tcp(&host, port).await,
            Err(addr) => Ok(Box::new(
                calibox_transport::net::connect_with_tfo_and_bind(addr, false, &self.bind).await?,
            )),
        }
    }

    pub(crate) async fn udp(&self, peer: &Peer) -> Result<Association> {
        match self.target(peer)? {
            Ok((dialer, host, port)) => dialer.udp(&host, port).await,
            Err(addr) => {
                let socket =
                    calibox_transport::net::udp_socket_with_bind(addr.is_ipv4(), &self.bind)?;
                let socket = UdpSocket::from_std(socket)?;
                socket.connect(addr).await?;
                Ok(Box::new(Direct(socket)))
            }
        }
    }

    /// A QUIC endpoint for one connection through the outbound, and the address to connect to.
    pub(crate) async fn quic_endpoint(&self, peer: &Peer) -> Result<(quinn::Endpoint, SocketAddr)> {
        let association = self.udp(peer).await?;
        let remote = match peer {
            Peer::Ip(addr) => *addr,
            // The association has a fixed destination. Quinn only needs some address for it.
            Peer::Name(_, port) => (Ipv4Addr::new(192, 0, 2, 1), *port).into(),
        };
        let endpoint = quinn::Endpoint::new_with_abstract_socket(
            quinn::EndpointConfig::default(),
            None,
            Arc::new(Tunnel::new(remote, association)),
            Arc::new(quinn::TokioRuntime),
        )
        .context("QUIC endpoint")?;
        Ok((endpoint, remote))
    }
}

/// Unlike `calibox_transport::udp::Connected`, this reports at once when the port is closed, so
/// that the next server can be asked.
struct Direct(UdpSocket);

#[async_trait::async_trait]
impl Datagram for Direct {
    async fn send(&mut self, packet: Vec<u8>) -> Result<()> {
        self.0.send(&packet).await?;
        Ok(())
    }

    async fn recv(&mut self) -> Result<Vec<u8>> {
        let mut buf = vec![0; 65535];
        let len = self.0.recv(&mut buf).await?;
        buf.truncate(len);
        Ok(buf)
    }
}

const TUNNEL_QUEUE: usize = 64;

/// A connected association as a socket for Quinn. Like the network, it drops packets it has no
/// room for.
#[derive(Debug)]
struct Tunnel {
    remote: SocketAddr,
    tx: mpsc::Sender<Vec<u8>>,
    rx: Mutex<mpsc::Receiver<Vec<u8>>>,
    worker: JoinHandle<()>,
}

impl Tunnel {
    fn new(remote: SocketAddr, mut association: Association) -> Self {
        let (tx, mut outgoing) = mpsc::channel::<Vec<u8>>(TUNNEL_QUEUE);
        let (incoming, rx) = mpsc::channel(TUNNEL_QUEUE);
        let worker = tokio::spawn(async move {
            loop {
                tokio::select! {
                    packet = outgoing.recv() => {
                        let Some(packet) = packet else { break };
                        if association.send(packet).await.is_err() {
                            break;
                        }
                    }
                    packet = association.recv() => {
                        let Ok(packet) = packet else { break };
                        let _ = incoming.try_send(packet);
                    }
                }
            }
        });
        Self {
            remote,
            tx,
            rx: Mutex::new(rx),
            worker,
        }
    }
}

impl Drop for Tunnel {
    fn drop(&mut self) {
        self.worker.abort();
    }
}

#[derive(Debug)]
struct AlwaysWritable;

impl UdpPoller for AlwaysWritable {
    fn poll_writable(self: Pin<&mut Self>, _: &mut Context) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

impl AsyncUdpSocket for Tunnel {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        Box::pin(AlwaysWritable)
    }

    fn try_send(&self, transmit: &Transmit) -> io::Result<()> {
        match self.tx.try_send(transmit.contents.to_vec()) {
            Err(mpsc::error::TrySendError::Closed(_)) => Err(io::ErrorKind::BrokenPipe.into()),
            _ => Ok(()),
        }
    }

    fn poll_recv(
        &self,
        cx: &mut Context,
        bufs: &mut [IoSliceMut<'_>],
        meta: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        let mut rx = self.rx.lock().unwrap();
        loop {
            let Some(packet) = ready!(rx.poll_recv(cx)) else {
                return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
            };
            let len = packet.len();
            if len == 0 || len > bufs[0].len() {
                continue;
            }
            bufs[0][..len].copy_from_slice(&packet);
            meta[0] = RecvMeta {
                addr: self.remote,
                len,
                stride: len,
                ..Default::default()
            };
            return Poll::Ready(Ok(1));
        }
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        Ok(if self.remote.is_ipv4() {
            ([0; 4], 0).into()
        } else {
            ([0; 16], 0).into()
        })
    }
}
