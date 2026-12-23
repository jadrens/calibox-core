//! Looks up domains with the DNS servers behind the tunnel.
use crate::{config::OutboundConfig, outbound, stack::Stack};
use anyhow::{Result, ensure};
use calibox_dns::{QueryNode, TunnelResolver};
use calibox_transport::{Flow, Handler, Stream, net::HostResolver, udp::Association};
use hickory_proto::op::Message;
use parking_lot::Mutex;
use std::{
    collections::HashMap,
    net::IpAddr,
    sync::Arc,
    time::{Duration, Instant},
};

const MAX_TTL: Duration = Duration::from_secs(300);
const MAX_ENTRIES: usize = 1024;

pub struct Names {
    servers: TunnelResolver,
    cache: Mutex<HashMap<String, (Vec<IpAddr>, Instant)>>,
}

impl Names {
    pub fn new(servers: &[String]) -> Result<Self> {
        Ok(Self {
            servers: TunnelResolver::new(servers)?,
            cache: Mutex::default(),
        })
    }

    /// Connections to the servers belong to one tunnel.
    pub fn tunnel_changed(&self) {
        self.servers.flush();
    }

    /// Passes on a query as it is.
    pub async fn exchange(&self, query: &Message, node: &QueryNode) -> Result<Message> {
        self.servers.exchange(query, node).await
    }

    pub async fn lookup(
        &self,
        host: &str,
        node: &QueryNode,
        ipv6: bool,
    ) -> Result<Vec<IpAddr>> {
        let host = host.trim_end_matches('.').to_ascii_lowercase();
        if let Some((ips, expires)) = self.cache.lock().get(&host)
            && *expires > Instant::now()
        {
            return Ok(ips.clone());
        }
        let (ips, ttl) = self.servers.lookup(&host, ipv6, node).await?;
        ensure!(!ips.is_empty(), "{host} has no address");
        let now = Instant::now();
        let mut cache = self.cache.lock();
        if cache.len() >= MAX_ENTRIES {
            cache.retain(|_, (_, expires)| *expires > now);
        }
        if cache.len() < MAX_ENTRIES && !ttl.is_zero() {
            cache.insert(host, (ips.clone(), now + ttl.min(MAX_TTL)));
        }
        Ok(ips)
    }
}

/// Connects to the DNS servers through one tunnel.
pub(crate) struct Link {
    pub(crate) stack: Arc<Stack>,
    pub(crate) config: Arc<OutboundConfig>,
    /// For the hostnames of the servers. These cannot be looked up in the tunnel.
    pub(crate) resolver: Option<Arc<HostResolver>>,
}

impl Link {
    pub(crate) fn node(self) -> QueryNode {
        static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let id = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        QueryNode {
            // Connections are kept by name, and must not be used in another tunnel.
            name: format!("wireguard-{id}").into(),
            handler: Arc::new(self),
            remote_dns: true,
        }
    }

    async fn targets(&self, flow: &Flow) -> Result<Vec<outbound::Target>> {
        let ips = outbound::resolve_outside(flow, self.resolver.as_deref()).await?;
        outbound::targets(&self.config, ips, flow)
    }
}

#[async_trait::async_trait]
impl Handler for Link {
    async fn connect(&self, flow: Flow) -> Result<Stream> {
        outbound::connect(&self.stack, self.targets(&flow).await?).await
    }

    async fn associate(&self, flow: Flow) -> Result<Option<Association>> {
        let (source, target) = self.targets(&flow).await?[0];
        Ok(Some(Box::new(self.stack.bind_udp(source, target)?)))
    }
}
