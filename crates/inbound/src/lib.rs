pub mod tproxy;

use anyhow::{Result, bail};
use calibox_transport::Handler;
use std::{net::SocketAddr, sync::Arc};
use tokio::net::TcpListener;

enum Protocol {
    Proxy(calibox_proxy::Inbound),
    Tproxy(tproxy::Config),
    Hy2(Box<calibox_hy2::Inbound>),
    Shadowsocks(String, calibox_ss::Inbound),
    Vless(Box<calibox_dirtls::Server>),
}
pub struct Listener {
    name: String,
    addr: SocketAddr,
    protocol: Protocol,
}
impl Listener {
    pub fn new(config: &calibox_config::Inbound) -> Result<Self> {
        let node = &config.node;
        let protocol = match node.kind.as_str() {
            "http" | "https" | "socks5" | "mixed" => Protocol::Proxy(node.decode()?),
            "tproxy" => Protocol::Tproxy(node.decode()?),
            "ss" | "ss2022" => Protocol::Shadowsocks(node.kind.clone(), node.decode()?),
            "hy2" => Protocol::Hy2(node.decode()?),
            "vless" => Protocol::Vless(Box::new(calibox_dirtls::Server::new(node.decode()?)?)),
            other => bail!("unknown inbound type {other}"),
        };
        match &protocol {
            Protocol::Proxy(c) => c.check()?,
            Protocol::Tproxy(c) => c.check()?,
            Protocol::Shadowsocks(kind, c) => calibox_ss::validate(kind, c)?,
            Protocol::Hy2(c) => c.check()?,
            Protocol::Vless(_) => {}
        }
        Ok(Self {
            name: node.name.clone(),
            addr: config.listen,
            protocol,
        })
    }
    /// Bind TCP before publishing the HTTP or SOCKS endpoint to the desktop.
    pub async fn start(
        self,
        handler: Arc<dyn Handler>,
    ) -> Result<impl Future<Output = Result<()>> + Send + 'static> {
        let serve: std::pin::Pin<Box<dyn Future<Output = Result<()>> + Send>> = match self.protocol
        {
            Protocol::Proxy(config) => {
                let listener = TcpListener::bind(self.addr).await?;
                Box::pin(calibox_proxy::serve(listener, self.name, config, handler))
            }
            Protocol::Tproxy(config) => tproxy::prepare(self.addr, self.name, config, handler)?,
            Protocol::Vless(server) => {
                let listener = server.bind(self.addr).await?;
                Box::pin(server.serve(listener, self.name, handler))
            }
            Protocol::Shadowsocks(kind, config) => {
                Box::pin(calibox_ss::prepare(self.addr, self.name, &kind, config, handler).await?)
            }
            Protocol::Hy2(config) => Box::pin(calibox_hy2::prepare(
                self.addr, self.name, *config, handler,
            )?),
        };
        Ok(serve)
    }

    pub async fn serve(self, handler: Arc<dyn Handler>) -> Result<()> {
        self.start(handler).await?.await
    }
}
