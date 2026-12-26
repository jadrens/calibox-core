use super::Dispatcher;
use anyhow::{Context, Result, ensure};
use calibox_transport::{
    Flow,
    icmp::{IcmpEchoReply, IcmpEchoRequest, send_icmp_echo},
    net::BindOptions,
};
use std::{net::IpAddr, time::Duration};
use tokio::time::timeout;

const ANSWER_TIMEOUT: Duration = Duration::from_secs(4);
/// The first ping through a tunnel also has to open it.
const TUNNEL_TIMEOUT: Duration = Duration::from_secs(10);

impl Dispatcher {
    async fn ping_directly(
        &self,
        host: &str,
        echo: &IcmpEchoRequest,
        bind: &BindOptions,
    ) -> Result<IcmpEchoReply> {
        let mut targets: Vec<IpAddr> = if let Ok(ip) = host.parse::<IpAddr>() {
            vec![ip.to_canonical()]
        } else {
            timeout(Duration::from_secs(5), self.dns.direct_addresses(host, 0))
                .await??
                .into_iter()
                .map(|a| a.ip().to_canonical())
                .collect()
        };
        targets.retain(|ip| {
            if ip.is_ipv4() {
                bind.allows_ipv4()
            } else {
                bind.allows_ipv6()
            }
        });
        targets.sort_by_key(|ip| ip.is_ipv6() != echo.ipv6);
        ensure!(!targets.is_empty(), "no usable address for {host}");
        let mut last_err = None;
        for ip in targets {
            let (id, seq) = (echo.id, echo.seq);
            match send_icmp_echo(ip, id, seq, &echo.payload, bind, ANSWER_TIMEOUT).await {
                Ok(reply) => return Ok(reply),
                Err(error) => last_err = Some(error),
            }
        }
        Err(last_err.expect("there is at least one target"))
    }

    /// Unlike a failed connection, a missing answer says nothing about the outbound.
    pub(crate) async fn ping(
        &self,
        mut flow: Flow,
        echo: IcmpEchoRequest,
    ) -> Result<IcmpEchoReply> {
        ensure!(!flow.target.host.is_empty(), "invalid target");
        let pre = self.prepare_inner(&flow).await?;
        let decision = self.dispatch(&mut flow, pre, "icmp", None, None).await?;
        let leaf = &decision.chains[0];
        if self.direct_nodes.contains(leaf) {
            let bind = self.direct_binds.get(leaf).cloned().unwrap_or_default();
            return self
                .ping_directly(&flow.target.host.text(), &echo, &bind)
                .await;
        }
        timeout(TUNNEL_TIMEOUT, self.nodes[leaf].ping_icmp(flow, echo))
            .await
            .with_context(|| format!("no answer through {leaf}"))?
    }
}
