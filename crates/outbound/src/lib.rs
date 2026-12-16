use anyhow::{Result, bail};
use calibox_transport::{Flow, Handler, Stream};
use serde::Deserialize;
use std::sync::Arc;
use tokio::net::UdpSocket;

#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DirectOptions {}

#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RejectOptions {}

pub struct Reject;

#[async_trait::async_trait]
impl Handler for Reject {
    async fn connect(&self, _flow: Flow) -> Result<Stream> {
        bail!("route rejected")
    }

    async fn associate(&self, _flow: Flow) -> Result<Option<calibox_transport::udp::Association>> {
        bail!("route rejected")
    }
}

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
        Ok(Some(Box::new(calibox_transport::udp::Connected(socket))))
    }
}

pub fn build(node: &calibox_config::Node) -> Result<Arc<dyn Handler>> {
    anyhow::ensure!(
        node.dialer_proxy.is_none(),
        "dialer-proxy needs a resolved graph"
    );
    build_with_dialer(node, None)
}

pub fn build_with_dialer(
    node: &calibox_config::Node,
    dialer: Option<calibox_transport::Dialer>,
) -> Result<Arc<dyn Handler>> {
    build_with_resolver(node, dialer, None)
}

pub fn build_with_resolver(
    node: &calibox_config::Node,
    dialer: Option<calibox_transport::Dialer>,
    resolver: Option<Arc<calibox_transport::net::HostResolver>>,
) -> Result<Arc<dyn Handler>> {
    match node.kind.as_str() {
        "http" | "https" | "socks5" => Ok(Arc::new(
            calibox_proxy::Outbound::new(node.decode()?)?.with_dialer(dialer),
        )),
        "ss" | "ss2022" => calibox_ss::outbound_with_dialer(&node.kind, node.decode()?, dialer),
        "hy2" => Ok(Arc::new(
            calibox_hy2::Outbound::new(node.decode()?)?
                .with_resolver(resolver)
                .with_dialer(dialer)?,
        )),
        "vless" => Ok(Arc::new(
            calibox_dirtls::Outbound::new(node.decode()?)?
                .with_resolver(resolver)
                .with_dialer(dialer),
        )),
        other => bail!("unknown outbound type {other}"),
    }
}
