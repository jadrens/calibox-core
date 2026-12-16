mod dialer;
pub use dialer::Dialer;
pub mod net;
#[cfg(target_os = "linux")]
pub mod splice;
pub mod udp;
use anyhow::Result;
use async_trait::async_trait;
use std::{net::SocketAddr, sync::Arc};
use tokio::io::{AsyncRead, AsyncWrite};

pub trait Io: std::any::Any + AsyncRead + AsyncWrite + Send + Unpin {}
impl<T: std::any::Any + AsyncRead + AsyncWrite + Send + Unpin> Io for T {}
pub use tokio_util::sync::CancellationToken;
pub type TcpSession = (Stream, CancellationToken);
pub type Stream = Box<dyn Io>;

#[derive(Debug, Clone)]
pub struct Flow {
    /// Index in the authenticated inbound account list. Never supplied by the client.
    pub user: Option<usize>,
    pub inbound: String,
    pub source: SocketAddr,
    /// Original domain or IP literal, without brackets. Never resolve in an inbound.
    pub host: String,
    pub port: u16,
}

#[async_trait]
pub trait Handler: Send + Sync {
    async fn connect(&self, flow: Flow) -> Result<Stream>;
    /// Ingress owns the entire relay, including half-closed and blocked directions.
    async fn open_tcp(&self, flow: Flow) -> Result<TcpSession> {
        Ok((self.connect(flow).await?, CancellationToken::new()))
    }
    /// Opt in only for unbuffered TCP sockets with no remaining protocol or quota layer.
    #[cfg(target_os = "linux")]
    fn direct_tcp<'a>(&self, _stream: &'a mut Stream) -> Option<splice::Direct<'a>> {
        None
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
}
