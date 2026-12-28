mod dialer;
pub use dialer::Dialer;
mod flow;
pub use flow::{Client, Flow, Origin};
pub mod ftcp;
pub mod icmp;
mod ingress;
pub use ingress::{Ingress, Tagged, invalidate_ingress_cache};
#[cfg(any(target_os = "linux", target_os = "android"))]
pub use ingress::{interface_name, packet_info};
pub mod net;
#[cfg(any(target_os = "linux", target_os = "android"))]
pub mod netlink;
#[cfg(any(target_os = "linux", target_os = "android"))]
pub mod nft;
mod private_file;
pub mod privilege;
pub use private_file::{
    create_private_dir_if_new, open_private_log, protect_database, protect_file, rotate_private_log,
};
pub mod relay;
#[cfg(any(target_os = "linux", target_os = "android"))]
pub mod splice;
mod target;
pub mod timer;
pub mod tls;
pub use target::{AddressFormat, Host, Target};
pub mod udp;
mod upstream;
pub use upstream::{ConnectOptions, Upstream};
pub mod units;
use anyhow::Result;
use async_trait::async_trait;
use std::sync::Arc;
use tokio::io::{AsyncRead, AsyncWrite};

pub trait Io: std::any::Any + AsyncRead + AsyncWrite + Send + Unpin {}
impl<T: std::any::Any + AsyncRead + AsyncWrite + Send + Unpin> Io for T {}
pub use tokio_util::sync::CancellationToken;
pub type TcpSession = (Stream, CancellationToken);
pub type Stream = Box<dyn Io>;

/// Optional bytes an inbound wants written to a raw `TcpStream` once the
/// upstream route/connection is established (or if setup fails before data).
#[derive(Clone, Copy, Debug, Default)]
pub struct TcpReply<'a> {
    pub ok: &'a [u8],
    pub err: &'a [u8],
    pub map_err: Option<fn(&anyhow::Error) -> &'a [u8]>,
}

impl<'a> TcpReply<'a> {
    #[inline]
    pub fn err_for(&self, error: &anyhow::Error) -> &'a [u8] {
        match self.map_err {
            Some(map) => map(error),
            None => self.err,
        }
    }
}

/// Takes the packets that come back.
pub type Deliver = Arc<dyn Fn(Vec<u8>) + Send + Sync>;

/// A TCP connection between the client and the target whose packets go through a tunnel. Only
/// addresses and ports are changed on the way. Dropping it frees the port in the tunnel.
pub trait PacketFlow: Send + Sync {
    /// Returns `false` if the connection cannot go on.
    fn send(&self, packet: Vec<u8>) -> bool;
    /// Whether it was closed, although nothing was sent since.
    fn is_closed(&self) -> bool {
        false
    }
}

/// Counts the packets of a flow that the kernel forwards.
pub trait PacketCount: Send + Sync {
    /// Both return `false` once the flow has to end.
    fn upload(&self, len: usize) -> bool;
    fn download(&self, len: usize) -> bool;
}

/// How an inbound that receives IP packets passes them on.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Path {
    /// The kernel can forward them unchanged, because the rules choose a plain `direct`.
    Kernel,
    /// The outbound can carry them itself, see [`Handler::open_packets`].
    Tunnel,
    /// As connections, through the other functions of the [`Handler`].
    Handler,
}

#[async_trait]
pub trait Handler: Send + Sync {
    async fn connect(&self, flow: Flow) -> Result<Stream>;
    /// Ingress owns the entire relay, including half-closed and blocked directions.
    async fn open_tcp(&self, flow: Flow) -> Result<TcpSession> {
        Ok((self.connect(flow).await?, CancellationToken::new()))
    }
    /// Relay a raw kernel `TcpStream` end-to-end, allowing implementations to bypass
    /// user-space pipes (such as Linux `splice(2)` in `dirtls` or `DIRECT`).
    async fn relay_tcp(
        &self,
        client: tokio::net::TcpStream,
        flow: Flow,
        reply: TcpReply<'_>,
    ) -> Result<()> {
        self.relay_tcp_with_prefix(client, flow, &[], reply).await
    }
    /// Same as [`Self::relay_tcp`], forwarding any initial client bytes already read
    /// alongside the inbound protocol handshake (e.g. pipelined SOCKS5 `CONNECT` payload).
    async fn relay_tcp_with_prefix(
        &self,
        mut client: tokio::net::TcpStream,
        flow: Flow,
        prefix: &[u8],
        reply: TcpReply<'_>,
    ) -> Result<()> {
        let (mut upstream, close) = match self.open_tcp(flow).await {
            Ok(session) => session,
            Err(error) => {
                let bytes = reply.err_for(&error);
                if !bytes.is_empty() {
                    let _ = tokio::io::AsyncWriteExt::write_all(&mut client, bytes).await;
                }
                return Err(error);
            }
        };
        if !reply.ok.is_empty() {
            tokio::io::AsyncWriteExt::write_all(&mut client, reply.ok).await?;
        }
        if !prefix.is_empty() {
            tokio::io::AsyncWriteExt::write_all(&mut upstream, prefix).await?;
            tokio::io::AsyncWriteExt::flush(&mut upstream).await?;
        }
        close
            .run_until_cancelled(relay::copy_bidirectional_with_sizes(
                &mut client,
                &mut upstream,
                65536,
                65536,
            ))
            .await
            .transpose()?;
        Ok(())
    }
    /// Opt in only for unbuffered TCP sockets with no remaining protocol or quota layer.
    #[cfg(any(target_os = "linux", target_os = "android"))]
    fn direct_tcp<'a>(&self, _stream: &'a mut Stream) -> Option<splice::Direct<'a>> {
        None
    }
    /// Linux/Android direct TCP relay opt-in for outbounds (such as `dirtls`) that can
    /// take ownership of a real inbound `TcpStream` without an intermediate `duplex`.
    ///
    /// Returns `Ok(None)` when the outbound took ownership and finished the relay
    /// (recording transferred bytes in `meter`), or `Ok(Some(client))` when it declines
    /// so the caller can fall back to `connect()`.
    #[cfg(any(target_os = "linux", target_os = "android"))]
    async fn relay_direct_tcp(
        &self,
        client: tokio::net::TcpStream,
        _flow: Flow,
        _prefix: &[u8],
        _reply: TcpReply<'_>,
        _meter: Option<&dyn splice::Meter>,
    ) -> Result<Option<tokio::net::TcpStream>> {
        Ok(Some(client))
    }
    /// Same as [`Self::relay_direct_tcp`], invoking `on_dial(true)` or `on_dial(false)`
    /// once when the outbound accepts ownership and finishes its initial TCP dial.
    #[cfg(any(target_os = "linux", target_os = "android"))]
    async fn relay_direct_tcp_observed(
        &self,
        client: tokio::net::TcpStream,
        flow: Flow,
        prefix: &[u8],
        reply: TcpReply<'_>,
        meter: Option<&dyn splice::Meter>,
        _on_dial: &(dyn Fn(bool) + Sync),
    ) -> Result<Option<tokio::net::TcpStream>> {
        self.relay_direct_tcp(client, flow, prefix, reply, meter)
            .await
    }
    /// Optionally reuse a UDP endpoint across authenticated tunnels. Implementations
    /// must scope the opaque ID by inbound and authenticated user before sharing.
    fn udp_endpoint(self: Arc<Self>, _id: [u8; 8]) -> Option<Arc<dyn Handler>> {
        None
    }
    /// None is reserved for request/reply handlers such as the built-in DNS resolver.
    async fn associate(&self, _flow: Flow) -> Result<Option<udp::Association>> {
        Ok(None)
    }
    async fn exchange(&self, flow: Flow, payload: Vec<u8>) -> Result<Vec<u8>> {
        let session = self
            .associate(flow)
            .await?
            .ok_or_else(|| anyhow::anyhow!("UDP unavailable"))?;
        udp::exchange(session, payload).await
    }
    /// Answers a DNS message with what the network behind this outbound knows. If `any` is
    /// false, names that do not belong to that network give `None`. This is also the answer if
    /// the network is not connected yet, unless `wait` is set.
    async fn query_dns(&self, _query: Vec<u8>, _any: bool, _wait: bool) -> Result<Option<Vec<u8>>> {
        anyhow::bail!("this outbound has no DNS of its own")
    }
    /// Which way the packets of a flow have to go. `network` is `tcp`, `udp`, `icmp` or `ip`.
    async fn path(&self, _flow: &Flow, _network: &'static str) -> Path {
        Path::Handler
    }
    /// Announces a flow for [`Path::Kernel`]. Returns `None` if it is not counted.
    async fn count_packets(
        &self,
        _flow: Flow,
        _network: &'static str,
    ) -> Result<Option<Box<dyn PacketCount>>> {
        Ok(None)
    }
    /// Opens a TCP connection by its packets. Returns `None` if that is not possible, and then
    /// [`Self::connect`] has to be used.
    async fn open_packets(&self, _flow: Flow, _: Deliver) -> Result<Option<Box<dyn PacketFlow>>> {
        Ok(None)
    }
    /// Sends a ping and waits for the answer. The ports of the flow are 0.
    async fn ping_icmp(
        &self,
        _flow: Flow,
        _echo: icmp::IcmpEchoRequest,
    ) -> Result<icmp::IcmpEchoReply> {
        anyhow::bail!("this outbound cannot carry ICMP")
    }
    /// Whether [`Self::path`] can give [`Path::Tunnel`]. This is asked for every new connection.
    fn has_tunnels(&self) -> bool {
        false
    }
    /// Whether the interface, the DSCP and the mark in [`Origin::ingress`] are of use.
    fn wants_ingress(&self) -> bool {
        false
    }
    /// Invoked when the host's physical network topology changes or wakes from sleep,
    /// allowing pooled transports (QUIC, XUDP, FullCone, DNS) to evict stale sockets.
    fn on_network_changed(&self) {}
}
