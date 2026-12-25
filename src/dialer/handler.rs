use super::{Dialers, Entry};
use anyhow::Result;
use calibox_transport::{Flow, Handler, Stream, udp::Association};
use std::sync::Arc;

pub(super) struct DisabledHandler {
    pub(super) name: String,
    pub(super) reason: String,
}

#[async_trait::async_trait]
impl Handler for DisabledHandler {
    async fn connect(&self, _flow: Flow) -> Result<Stream> {
        anyhow::bail!(
            "outbound '{}' disabled (unprivileged): {}",
            self.name,
            self.reason
        )
    }

    async fn associate(&self, _flow: Flow) -> Result<Option<Association>> {
        anyhow::bail!(
            "outbound '{}' disabled (unprivileged): {}",
            self.name,
            self.reason
        )
    }
}

pub(super) struct DirectDialer {
    resolver: Option<Arc<calibox_transport::net::HostResolver>>,
    pub(super) options: calibox_outbound::DirectOptions,
    pub(super) happy_eyeballs: Option<calibox_transport::net::HappyEyeballs>,
    congestion: Option<calibox_outbound::DirectCongestion>,
    bind: calibox_transport::net::BindOptions,
}

impl DirectDialer {
    pub(super) fn new(
        resolver: Option<Arc<calibox_transport::net::HostResolver>>,
        options: calibox_outbound::DirectOptions,
        bind: calibox_transport::net::BindOptions,
    ) -> Self {
        let happy_eyeballs = options.happy_eyeballs();
        let congestion = options.congestion();
        Self {
            resolver,
            options,
            happy_eyeballs,
            congestion,
            bind,
        }
    }

    pub(super) fn with_name(mut self, name: &str) -> Self {
        self.congestion = self.congestion.map(|c| c.with_name(name));
        self
    }
}

#[async_trait::async_trait]
impl Handler for DirectDialer {
    async fn connect(&self, flow: Flow) -> Result<Stream> {
        let addresses = calibox_transport::net::resolve_host(
            &flow.target.host.text(),
            flow.target.port,
            self.resolver.as_deref(),
        )
        .await?;
        let socket = calibox_transport::net::connect_addresses_with_bind(
            addresses.as_slice(),
            self.options.tfo,
            self.happy_eyeballs.as_ref(),
            &self.bind,
        )
        .await?;
        if let Some(congestion) = &self.congestion {
            congestion.apply(&socket);
        }
        Ok(Box::new(socket))
    }

    async fn associate(&self, flow: Flow) -> Result<Option<Association>> {
        let addresses = calibox_transport::net::resolve_host(
            &flow.target.host.text(),
            flow.target.port,
            self.resolver.as_deref(),
        )
        .await?;
        let addresses = self.bind.filter_addresses(&addresses)?;
        let ordered = if let Some(he) = &self.happy_eyeballs {
            calibox_transport::net::interleave_addresses(
                &addresses,
                he.prioritize_ipv6,
                he.interleave,
            )
        } else {
            addresses
        };
        let mut last_err = None;
        for addr in ordered {
            let bind_opts = &self.bind;
            let attempt = async {
                let std_sock =
                    calibox_transport::net::udp_socket_with_bind(addr.is_ipv4(), bind_opts)?;
                let socket = tokio::net::UdpSocket::from_std(std_sock)?;
                socket.connect(addr).await?;
                Ok::<_, anyhow::Error>(socket)
            };
            match attempt.await {
                Ok(socket) => return Ok(Some(Box::new(calibox_transport::udp::Connected(socket)))),
                Err(err) => last_err = Some(err),
            }
        }
        Err(last_err.unwrap_or_else(|| anyhow::anyhow!("no address resolved")))
    }
}

pub(super) struct Outbound {
    pub(super) name: String,
    pub(super) dialers: Arc<Dialers>,
}

impl Outbound {
    fn current(&self) -> Arc<Entry> {
        self.dialers.graph.read().entries[&self.name].clone()
    }
}

#[async_trait::async_trait]
impl Handler for Outbound {
    async fn connect(&self, flow: Flow) -> Result<Stream> {
        self.current().handler.connect(flow).await
    }
    async fn associate(&self, flow: Flow) -> Result<Option<Association>> {
        self.current().handler.associate(flow).await
    }
    async fn query_dns(&self, query: Vec<u8>, any: bool, wait: bool) -> Result<Option<Vec<u8>>> {
        self.current().handler.query_dns(query, any, wait).await
    }
    // One snapshot owns the relay until it ends. A node that declines has done no
    // I/O, so the caller's later connect() may use a newer graph.
    #[cfg(any(target_os = "linux", target_os = "android"))]
    async fn relay_direct_tcp(
        &self,
        client: tokio::net::TcpStream,
        flow: Flow,
        prefix: &[u8],
        reply: calibox_transport::TcpReply<'_>,
        meter: Option<&dyn calibox_transport::splice::Meter>,
    ) -> Result<Option<tokio::net::TcpStream>> {
        let entry = self.current();
        entry
            .handler
            .relay_direct_tcp(client, flow, prefix, reply, meter)
            .await
    }
    fn on_network_changed(&self) {
        self.current().handler.on_network_changed();
    }
}
