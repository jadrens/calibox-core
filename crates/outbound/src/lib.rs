use anyhow::{Result, bail};
use calibox_transport::{Flow, Handler, Stream};
use std::sync::Arc;
use tokio::net::UdpSocket;

pub struct Direct(pub calibox_dns::Resolver);
#[async_trait::async_trait]
impl Handler for Direct {
    async fn connect(&self, flow: Flow) -> Result<Stream> {
        Ok(Box::new(
            calibox_transport::net::connect(
                self.0
                    .direct_addresses(&flow.host, flow.port)
                    .await?
                    .as_slice(),
            )
            .await?,
        ))
    }
    async fn associate(&self, flow: Flow) -> Result<Option<calibox_transport::udp::Association>> {
        let addr = self.0.direct_addresses(&flow.host, flow.port).await?[0];
        let socket = UdpSocket::from_std(calibox_transport::net::udp_socket(if addr.is_ipv4() {
            "0.0.0.0:0"
        } else {
            "[::]:0"
        })?)?;
        socket.connect(addr).await?;
        Ok(Some(Box::new(DirectUdp(socket))))
    }
}

struct DirectUdp(UdpSocket);

#[async_trait::async_trait]
impl calibox_transport::udp::Datagram for DirectUdp {
    async fn send(&mut self, payload: Vec<u8>) -> Result<()> {
        self.0.send(&payload).await?;
        Ok(())
    }
    async fn recv(&mut self) -> Result<Vec<u8>> {
        Ok(calibox_transport::udp::recv_packet(&self.0).await?)
    }
}

pub fn build(node: &calibox_config::Node) -> Result<Arc<dyn Handler>> {
    match node.kind.as_str() {
        "http" | "https" | "socks5" => Ok(Arc::new(calibox_proxy::Outbound::new(node.decode()?)?)),
        "ss" | "ss2022" => calibox_ss::outbound(&node.kind, node.decode()?),
        "hy2" => Ok(Arc::new(calibox_hy2::Outbound::new(node.decode()?)?)),
        "vless" => Ok(Arc::new(calibox_dirtls::Outbound::new(node.decode()?)?)),
        other => bail!("unknown outbound type {other}"),
    }
}
