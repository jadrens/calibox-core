use super::Dispatcher;
use anyhow::{Result, ensure};
use calibox_transport::Flow;
use std::time::Duration;
use tokio::time::timeout;

impl Dispatcher {
    async fn ping_direct_host(
        &self,
        host: &str,
        prefer_v6: bool,
        id: u16,
        seq: u16,
        payload: &[u8],
        bind: &calibox_transport::net::BindOptions,
    ) -> Result<calibox_transport::icmp::IcmpEchoReply> {
        let mut targets: Vec<std::net::IpAddr> = if let Ok(ip) = host.parse::<std::net::IpAddr>() {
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
        targets.sort_by_key(|ip| ip.is_ipv6() != prefer_v6);
        ensure!(
            !targets.is_empty(),
            "DIRECT ICMP found no usable address for {host}"
        );
        let mut last_err = None;
        for ip in targets {
            match calibox_transport::icmp::send_icmp_echo(
                ip,
                id,
                seq,
                payload,
                bind,
                Duration::from_secs(4),
            )
            .await
            {
                Ok(rep) => return Ok(rep),
                Err(err) => last_err = Some(err),
            }
        }
        Err(last_err.unwrap_or_else(|| anyhow::anyhow!("DIRECT ICMP failed for {host}")))
    }

    pub(crate) async fn execute_tun_icmp(
        &self,
        req: calibox_transport::icmp::IcmpEchoRequest,
    ) -> Result<calibox_transport::icmp::IcmpEchoReply> {
        let flow = Flow {
            user: None,
            inbound: req.inbound.clone(),
            source: std::net::SocketAddr::new(req.source, 0),
            host: req.target.to_string(),
            port: 0,
            ingress: Default::default(),
        };
        let pre = self.prepare_icmp(&flow).await?;
        ensure!(
            !pre.unmapped_fake_ip,
            "unmapped fake IP: {}",
            pre.restored_host
        );
        let bind =
            calibox_transport::net::BindOptions::default().with_interface(req.interface.as_deref());
        self.ping_direct_host(
            &pre.restored_host,
            req.target.is_ipv6(),
            req.id,
            req.seq,
            &req.payload,
            &bind,
        )
        .await
    }
}
