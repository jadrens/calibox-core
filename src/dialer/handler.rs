use super::{Dialers, Entry};
use anyhow::Result;
use calibox_transport::{
    Flow, Handler, Stream,
    icmp::{IcmpEchoReply, IcmpEchoRequest},
    udp::Association,
};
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

    async fn ping_icmp(&self, _: Flow, _: IcmpEchoRequest) -> Result<IcmpEchoReply> {
        anyhow::bail!(
            "outbound '{}' disabled (unprivileged): {}",
            self.name,
            self.reason
        )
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
    async fn open_packets(
        &self,
        flow: Flow,
        deliver: calibox_transport::Deliver,
    ) -> Result<Option<Box<dyn calibox_transport::PacketFlow>>> {
        self.current().handler.open_packets(flow, deliver).await
    }
    async fn ping_icmp(&self, flow: Flow, echo: IcmpEchoRequest) -> Result<IcmpEchoReply> {
        self.current().handler.ping_icmp(flow, echo).await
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
    #[cfg(any(target_os = "linux", target_os = "android"))]
    async fn relay_direct_tcp_observed(
        &self,
        client: tokio::net::TcpStream,
        flow: Flow,
        prefix: &[u8],
        reply: calibox_transport::TcpReply<'_>,
        meter: Option<&dyn calibox_transport::splice::Meter>,
        on_dial: &(dyn Fn(bool) + Sync),
    ) -> Result<Option<tokio::net::TcpStream>> {
        let entry = self.current();
        entry
            .handler
            .relay_direct_tcp_observed(client, flow, prefix, reply, meter, on_dial)
            .await
    }
    fn on_network_changed(&self) {
        self.current().handler.on_network_changed();
    }
}
