use super::{Dispatcher, WarmIcmpTunnel};
use anyhow::{Context as _, Result, ensure};
use calibox_transport::{Flow, Stream};
use std::{sync::Arc, time::Duration};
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
        ensure!(!targets.is_empty(), "DIRECT ICMP found no usable address for {host}");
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

    fn take_warm_icmp_tunnel(&self, outbound_name: &str) -> Option<Stream> {
        if self.icmp_mux_pool_size == 0 {
            return None;
        }
        let idle_ttl = self.icmp_mux_idle;
        let now = std::time::Instant::now();
        let mut guard = self.icmp_tunnels.lock();
        let list = guard.get_mut(outbound_name)?;
        while let Some(entry) = list.pop() {
            if now.saturating_duration_since(entry.last_used) < idle_ttl {
                return Some(entry.stream);
            }
        }
        None
    }

    fn put_warm_icmp_tunnel(&self, outbound_name: &str, stream: Stream) {
        if self.icmp_mux_pool_size == 0 {
            return;
        }
        let idle_ttl = self.icmp_mux_idle;
        let now = std::time::Instant::now();
        let mut guard = self.icmp_tunnels.lock();
        let list = guard.entry(outbound_name.to_owned()).or_default();
        list.retain(|entry| now.saturating_duration_since(entry.last_used) < idle_ttl);
        if list.len() < self.icmp_mux_pool_size {
            list.push(WarmIcmpTunnel {
                stream,
                last_used: now,
            });
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn ping_via_tunnel(
        &self,
        outbound_name: &str,
        inbound: &str,
        source: std::net::IpAddr,
        target_host: &str,
        prefer_v6: bool,
        id: u16,
        seq: u16,
        payload: Vec<u8>,
    ) -> Result<calibox_transport::icmp::IcmpEchoReply> {
        use calibox_transport::icmp::{
            TUNNEL_HOST, TUNNEL_PORT, TunnelEchoRequest, read_tunnel_response, write_tunnel_request,
        };

        let node = self
            .nodes
            .get(outbound_name)
            .cloned()
            .with_context(|| format!("unknown ICMP outbound {outbound_name}"))?;
        let wire_req = TunnelEchoRequest {
            host: target_host.to_owned(),
            prefer_v6,
            id,
            seq,
            payload,
        };

        for attempt in 0..2 {
            let (mut stream, was_warm) = if attempt == 0
                && let Some(warm) = self.take_warm_icmp_tunnel(outbound_name)
            {
                (warm, true)
            } else {
                let tunnel_flow = Flow {
                    user: None,
                    inbound: inbound.to_owned(),
                    source: std::net::SocketAddr::new(source, 0),
                    host: TUNNEL_HOST.to_owned(),
                    port: TUNNEL_PORT,
                    ingress: Default::default(),
                };
                let fresh = timeout(Duration::from_secs(6), node.connect(tunnel_flow)).await??;
                (fresh, false)
            };

            let exchange = timeout(Duration::from_secs(5), async {
                write_tunnel_request(&mut stream, &wire_req).await?;
                read_tunnel_response(&mut stream).await
            })
            .await;

            match exchange {
                Ok(Ok(resp)) => {
                    self.put_warm_icmp_tunnel(outbound_name, stream);
                    ensure!(resp.ok, "remote ICMP echo failed for {target_host}");
                    return Ok(calibox_transport::icmp::IcmpEchoReply {
                        id: resp.id,
                        seq: resp.seq,
                        ttl: resp.ttl,
                        payload: resp.payload,
                    });
                }
                Ok(Err(_)) | Err(_) if was_warm => continue,
                Ok(Err(err)) => return Err(err.into()),
                Err(_) => anyhow::bail!("remote ICMP tunnel timed out for {target_host}"),
            }
        }
        anyhow::bail!("remote ICMP tunnel unavailable for {target_host}")
    }

    pub(crate) fn spawn_icmp_tunnel_exit(&self, tunnel_flow: Flow) -> Stream {
        use calibox_transport::icmp::{
            TunnelEchoResponse, read_tunnel_request, write_tunnel_response,
        };

        let (client_end, bridge) = tokio::io::duplex(64 * 1024);
        let dispatcher = self.clone();
        let close = self.stats.retired.child_token();
        tokio::spawn(async move {
            let (mut reader, mut writer) = tokio::io::split(bridge);
            let (resp_tx, mut resp_rx) = tokio::sync::mpsc::channel::<TunnelEchoResponse>(32);
            let slots = Arc::new(tokio::sync::Semaphore::new(32));

            let writer_task = async {
                while let Some(resp) = resp_rx.recv().await {
                    if write_tunnel_response(&mut writer, &resp).await.is_err() {
                        break;
                    }
                }
            };

            let reader_task = async {
                loop {
                    let next =
                        timeout(Duration::from_secs(60), read_tunnel_request(&mut reader)).await;
                    let Some(req) = (match next {
                        Ok(Ok(opt)) => opt,
                        _ => None,
                    }) else {
                        break;
                    };
                    let Ok(permit) = slots.clone().acquire_owned().await else {
                        break;
                    };
                    let d = dispatcher.clone();
                    let tf = tunnel_flow.clone();
                    let tx = resp_tx.clone();
                    tokio::spawn(async move {
                        let _permit = permit;
                        let res = d.handle_remote_icmp_request(&tf, &req).await;
                        let resp = match res {
                            Ok(rep) => TunnelEchoResponse {
                                ok: true,
                                ttl: rep.ttl,
                                id: rep.id,
                                seq: rep.seq,
                                payload: rep.payload,
                            },
                            Err(error) => {
                                tracing::debug!(%error, host = %req.host, "exit ICMP echo failed");
                                TunnelEchoResponse {
                                    ok: false,
                                    ttl: 0,
                                    id: req.id,
                                    seq: req.seq,
                                    payload: Vec::new(),
                                }
                            }
                        };
                        let _ = tx.send(resp).await;
                    });
                }
                drop(resp_tx);
            };

            let _ = close
                .run_until_cancelled(async {
                    tokio::join!(reader_task, writer_task);
                })
                .await;
        });
        Box::new(client_end)
    }

    async fn handle_remote_icmp_request(
        &self,
        tunnel_flow: &Flow,
        req: &calibox_transport::icmp::TunnelEchoRequest,
    ) -> Result<calibox_transport::icmp::IcmpEchoReply> {
        ensure!(
            !req.host.eq_ignore_ascii_case(calibox_transport::icmp::TUNNEL_HOST),
            "recursive ICMP tunnel target rejected"
        );
        let mut inner_flow = Flow {
            user: tunnel_flow.user,
            inbound: tunnel_flow.inbound.clone(),
            source: tunnel_flow.source,
            host: req.host.clone(),
            port: 0,
            ingress: Default::default(),
        };
        let pre = self.prepare_icmp(&inner_flow).await?;
        let decision = self.dispatch(&mut inner_flow, pre, "icmp", None, None).await?;
        let node_name = &decision.chains[0];
        if self.direct_nodes.contains(node_name) {
            let bind = self
                .direct_binds
                .get(node_name)
                .cloned()
                .unwrap_or_default();
            self.ping_direct_host(
                &inner_flow.host,
                req.prefer_v6,
                req.id,
                req.seq,
                &req.payload,
                &bind,
            )
            .await
        } else {
            self.ping_via_tunnel(
                node_name,
                &inner_flow.inbound,
                inner_flow.source.ip(),
                &inner_flow.host,
                req.prefer_v6,
                req.id,
                req.seq,
                req.payload.clone(),
            )
            .await
        }
    }

    pub(crate) async fn execute_tun_icmp(
        &self,
        req: calibox_transport::icmp::IcmpEchoRequest,
    ) -> Result<calibox_transport::icmp::IcmpEchoReply> {
        use calibox_transport::icmp::IcmpTargetMode;

        let mut flow = Flow {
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
        let prefer_v6 = req.target.is_ipv6();
        match req.mode {
            IcmpTargetMode::Direct { interface } => {
                let bind = calibox_transport::net::BindOptions::default()
                    .with_interface(interface.as_deref());
                self.ping_direct_host(
                    &pre.restored_host,
                    prefer_v6,
                    req.id,
                    req.seq,
                    &req.payload,
                    &bind,
                )
                .await
            }
            IcmpTargetMode::Proxy => {
                let decision = self.dispatch(&mut flow, pre, "icmp", None, None).await?;
                let node_name = &decision.chains[0];
                if self.direct_nodes.contains(node_name) {
                    let bind = self
                        .direct_binds
                        .get(node_name)
                        .cloned()
                        .unwrap_or_default();
                    self.ping_direct_host(
                        &flow.host,
                        prefer_v6,
                        req.id,
                        req.seq,
                        &req.payload,
                        &bind,
                    )
                    .await
                } else {
                    self.ping_via_tunnel(
                        node_name,
                        &req.inbound,
                        req.source,
                        &flow.host,
                        prefer_v6,
                        req.id,
                        req.seq,
                        req.payload,
                    )
                    .await
                }
            }
        }
    }
}
