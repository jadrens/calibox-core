//! DNS servers that belong to one outbound, such as those inside a WireGuard tunnel.
use crate::{QueryNode, upstream::UpstreamPool};
use anyhow::Result;
use hickory_proto::op::Message;
use std::{net::IpAddr, time::Duration};

/// Asks the next server after this time.
const FALLBACK: Duration = Duration::from_secs(3);
/// Repeats the lookup after this time, because a UDP query may have been lost.
const REPEAT: Duration = Duration::from_secs(2);

/// Takes the same kinds of server as `dns.ns`, except the system resolver.
#[derive(Clone)]
pub struct TunnelResolver(UpstreamPool);

impl TunnelResolver {
    pub fn new(servers: &[String]) -> Result<Self> {
        UpstreamPool::for_tunnel(servers, FALLBACK).map(Self)
    }

    /// The servers that are given by address.
    pub fn server_ips(&self) -> impl Iterator<Item = IpAddr> {
        self.0.server_ips()
    }

    /// Closes the connections to the servers.
    pub fn flush(&self) {
        self.0.flush();
    }

    /// Passes on a query as it is.
    pub async fn exchange(&self, request: &Message, node: &QueryNode) -> Result<Message> {
        self.0.exchange(request, true, |_| true, Some(node)).await
    }

    /// Returns the addresses and how long they are valid.
    pub async fn lookup(
        &self,
        host: &str,
        ipv6: bool,
        node: &QueryNode,
    ) -> Result<(Vec<IpAddr>, Duration)> {
        let lookup = || Box::pin(self.0.lookup_ips(host, ipv6, |_| true, Some(node)));
        let mut first = lookup();
        if let Ok(result) = tokio::time::timeout(REPEAT, &mut first).await {
            return match result {
                Ok(answer) => Ok(answer),
                Err(_) => lookup().await,
            };
        }
        let mut second = lookup();
        tokio::select! {
            Ok(answer) = &mut first => Ok(answer),
            Ok(answer) = &mut second => Ok(answer),
            else => anyhow::bail!("no DNS server in the tunnel answered for {host}"),
        }
    }
}
