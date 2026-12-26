use super::{Detection, Dispatcher, Engine, PreSniff, remote_detection};
use crate::accounting::Account;
use anyhow::{Result, ensure};
use calibox_dns::Resolver;
use calibox_transport::{Flow, Handler, Stream};
#[cfg(any(target_os = "linux", target_os = "android"))]
use serde_json::json;
use std::{sync::Arc, time::Duration};
use tokio::time::timeout;

const MITM_PEEK_FIRST_TIMEOUT: Duration = Duration::from_millis(200);
const MITM_PEEK_MORE_TIMEOUT: Duration = Duration::from_millis(1000);
const MITM_MAX_PEEK_BYTES: usize = 16 * 1024;

/// Peek initial client bytes for MITM / HTTP capture protocol detection.
/// Uses a short first-byte timeout (200 ms) so server-speaks-first protocols
/// (SSH, SMTP, IMAP, MySQL) fall through quickly, while continuing to read
/// fragmented TLS ClientHello or HTTP method prefixes up to 16 KiB.
async fn peek_protocol_prefix<S: tokio::io::AsyncRead + Unpin>(
    client: &mut S,
    prefix: &mut Vec<u8>,
) -> Result<()> {
    use tokio::io::AsyncReadExt;

    let more_deadline = tokio::time::Instant::now() + MITM_PEEK_MORE_TIMEOUT;
    let mut chunk = [0u8; 4096];
    while prefix.len() < MITM_MAX_PEEK_BYTES && calibox_mitm::needs_more_protocol_bytes(prefix) {
        let cap = (MITM_MAX_PEEK_BYTES - prefix.len()).min(chunk.len());
        let read_res = if prefix.is_empty() {
            timeout(MITM_PEEK_FIRST_TIMEOUT, client.read(&mut chunk[..cap])).await
        } else {
            tokio::time::timeout_at(more_deadline, client.read(&mut chunk[..cap])).await
        };
        match read_res {
            Ok(Ok(0)) | Err(_) => break,
            Ok(Ok(n)) => prefix.extend_from_slice(&chunk[..n]),
            Ok(Err(err)) => return Err(err.into()),
        }
    }
    Ok(())
}

async fn relay_inspected_tcp(
    mut client: tokio::io::DuplexStream,
    dispatcher: Dispatcher,
    mut flow: Flow,
    pre: PreSniff,
    account: Option<Arc<Account>>,
    close: calibox_transport::CancellationToken,
    mitm: Arc<calibox_mitm::MitmRuntime>,
) -> Result<()> {
    use tokio::io::AsyncWriteExt;

    let (mut prefix, mut sniffed, mut on_demand) = (Vec::new(), None, None);
    if dispatcher.routing.load().sniffing {
        if let Some(plan) = dispatcher.tcp_plan(&flow, &pre) {
            (prefix, sniffed) =
                crate::sniff::sniff_tcp_prefix(&mut client, &dispatcher.sniffer, &plan).await?;
        } else {
            on_demand = dispatcher.tcp_detection(&flow, &pre);
        }
    }
    let detection = on_demand.map(|plan| -> Detection<'_> {
        let (client, prefix, sniffer) = (&mut client, &mut prefix, &dispatcher.sniffer);
        Detection::new(plan.domain(), async move {
            let found;
            (*prefix, found) = crate::sniff::sniff_tcp_prefix(client, sniffer, &plan).await?;
            Ok(found)
        })
    });
    let mut decision = dispatcher
        .dispatch(&mut flow, pre, "tcp", sniffed, detection)
        .await?;
    let account = dispatcher.charge(account, &mut decision)?;
    let chains = decision.chains.clone();
    let decision_sniff_host = decision.sniff_host.clone();
    let user_name = decision.user_name.clone();
    let node = dispatcher.tcp_outbound(&decision);
    let (unlimited, limited) = match account {
        Some(a) if a.is_unlimited() => (a.enter_unlimited_opt(), None),
        other => (None, other),
    };
    let stats_ref = dispatcher.stats.clone();
    let meter = stats_ref.open_for_flow(
        flow.clone(),
        decision,
        "tcp",
        unlimited,
        user_name,
        close.clone(),
    );
    let _switch_guard = dispatcher.switches.register_tcp(
        &chains,
        dispatcher.dialers.entry_id(&chains[0]),
        close,
        meter.chains_handle(),
    );

    peek_protocol_prefix(&mut client, &mut prefix).await?;
    let detected = calibox_mitm::detect_protocol(&prefix);
    match &detected {
        calibox_mitm::DetectedProtocol::Tls { sni, .. } => {
            let target_host = sni
                .clone()
                .filter(|s| !s.is_empty())
                .or_else(|| decision_sniff_host.clone())
                .unwrap_or_else(|| flow.target.host.to_string());
            if mitm.should_intercept(&target_host) {
                let conn_meta = meter.capture_metadata();
                let port = flow.target.port;
                let stats_wrap = stats_ref.clone();
                let upstream_fn = move || async move {
                    let mut stream = timeout(Duration::from_secs(15), node.connect(flow)).await??;
                    if let Some(acc) = limited {
                        stream = acc.stream(stream);
                    }
                    Ok(stats_wrap.wrap_with_meter(stream, meter))
                };
                return calibox_mitm::with_connection_metadata(
                    conn_meta,
                    calibox_mitm::handle_https_mitm(
                        client,
                        prefix,
                        upstream_fn,
                        target_host,
                        port,
                        mitm,
                    ),
                )
                .await;
            }
        }
        calibox_mitm::DetectedProtocol::Http if mitm.should_capture_http() => {
            let conn_meta = meter.capture_metadata();
            let target_host = decision_sniff_host.unwrap_or_else(|| flow.target.host.to_string());
            let port = flow.target.port;
            let stats_wrap = stats_ref.clone();
            let upstream_fn = move || async move {
                let mut stream = timeout(Duration::from_secs(15), node.connect(flow)).await??;
                if let Some(acc) = limited {
                    stream = acc.stream(stream);
                }
                Ok(stats_wrap.wrap_with_meter(stream, meter))
            };
            return calibox_mitm::with_connection_metadata(
                conn_meta,
                calibox_mitm::handle_http_capture(
                    client,
                    prefix,
                    upstream_fn,
                    target_host,
                    port,
                    mitm,
                ),
            )
            .await;
        }
        _ => {}
    }

    let target_host = decision_sniff_host.unwrap_or_else(|| flow.target.host.to_string());
    let port = flow.target.port;
    let mut stream = timeout(Duration::from_secs(15), node.connect(flow)).await??;
    if let Some(acc) = limited {
        stream = acc.stream(stream);
    }
    let conn_meta = mitm
        .capture()
        .is_enabled()
        .then(|| meter.capture_metadata());
    let mut upstream = stats_ref.wrap_with_meter(stream, meter);
    if let Some(meta) = conn_meta {
        return calibox_mitm::with_connection_metadata(
            meta,
            calibox_mitm::handle_passthrough_capture(
                client,
                prefix,
                upstream,
                detected,
                target_host,
                port,
                mitm,
            ),
        )
        .await;
    }
    if !prefix.is_empty() {
        upstream.write_all(&prefix).await?;
        upstream.flush().await?;
    }
    let buf = dispatcher.relay_buffer_size;
    tokio::io::copy_bidirectional_with_sizes(&mut client, &mut upstream, buf, buf).await?;
    Ok(())
}

/// A flow whose packets are not turned into a connection.
struct CountedFlow {
    leaf: String,
    meter: Arc<crate::stats::Meter>,
    close: calibox_transport::CancellationToken,
    _switch: Option<crate::switch::SwitchGuard>,
}

impl Engine {
    async fn count_flow(
        &self,
        flow: &mut Flow,
        network: &'static str,
        close: calibox_transport::CancellationToken,
    ) -> Result<CountedFlow> {
        let account = self.account(flow)?.cloned();
        let dispatcher = self.dispatcher();
        let pre = dispatcher.prepare(flow).await?;
        let decision = dispatcher.dispatch(flow, pre, network, None, None);
        let mut decision = decision.await?;
        let account = dispatcher.charge(account, &mut decision)?;
        ensure!(
            account
                .as_ref()
                .is_none_or(|account| account.is_unlimited()),
            "a quota needs connections"
        );
        let unlimited = account.and_then(|account| account.enter_unlimited_opt());
        let chains = decision.chains.clone();
        let user_name = decision.user_name.clone();
        let meter = Arc::new(self.stats.open_for_flow(
            flow.clone(),
            decision,
            network,
            unlimited,
            user_name,
            close.clone(),
        ));
        let switch = dispatcher.switches.register_tcp(
            &chains,
            dispatcher.dialers.entry_id(&chains[0]),
            close.clone(),
            meter.chains_handle(),
        );
        Ok(CountedFlow {
            leaf: chains[0].clone(),
            meter,
            close,
            _switch: switch,
        })
    }
}

impl calibox_transport::PacketCount for CountedFlow {
    fn upload(&self, len: usize) -> bool {
        self.meter.upload(len);
        !self.close.is_cancelled()
    }
    fn download(&self, len: usize) -> bool {
        self.meter.download(len);
        !self.close.is_cancelled()
    }
}

struct CountedPackets {
    inner: Box<dyn calibox_transport::PacketFlow>,
    counted: CountedFlow,
}

impl calibox_transport::PacketFlow for CountedPackets {
    fn send(&self, packet: Vec<u8>) -> bool {
        let len = packet.len();
        let sent = !self.counted.close.is_cancelled() && self.inner.send(packet);
        if sent {
            self.counted.meter.upload(len);
        }
        sent
    }
}

#[async_trait::async_trait]
impl Handler for Engine {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    fn direct_tcp<'a>(
        &self,
        stream: &'a mut Stream,
    ) -> Option<calibox_transport::splice::Direct<'a>> {
        if !self.perf.linux.tcp_splice {
            return None;
        }
        crate::stats::direct_tcp_if(stream, |name| self.direct_nodes.contains(name))
    }

    fn udp_endpoint(self: Arc<Self>, id: [u8; 8]) -> Option<Arc<dyn Handler>> {
        Some(Arc::new(crate::fullcone::PacketHandler {
            endpoint: Some(id),
            mappings: self.udp_endpoints.clone(),
            engine: self,
        }))
    }

    async fn connect(&self, flow: Flow) -> Result<Stream> {
        let (stream, close) = self.open_tcp(flow).await?;
        Ok(Box::new(crate::switch::CancelAwareStream::new(
            stream, close,
        )))
    }
    async fn open_tcp(&self, flow: Flow) -> Result<calibox_transport::TcpSession> {
        let account = self.account(&flow)?.cloned();
        if self.intercepts_dns(&flow) {
            let stream: Stream = Box::new(self.dns.connect()?);
            return Ok((
                match account {
                    Some(a) => a.stream(stream),
                    None => stream,
                },
                self.stats.retired.child_token(),
            ));
        }
        let dispatcher = self.dispatcher();
        let pre = dispatcher.prepare(&flow).await?;
        let close = self.stats.retired.child_token();
        // When MITM or HTTP capture is active, run inspection over an in-memory duplex
        // so Smoltcp TUN (Android VpnService), HTTP/HTTPS proxy inbounds, quota-limited
        // accounts, and non-Linux platforms all receive full MITM/capture support.
        // Zero-overhead fast path: skipped completely when both MITM and capture are off.
        if let Some(mitm) = self.mitm.as_ref().filter(|m| m.is_active()).cloned() {
            let (client_end, bridge) = tokio::io::duplex(64 * 1024);
            let task_close = close.clone();
            tokio::spawn(async move {
                let res = task_close
                    .run_until_cancelled(relay_inspected_tcp(
                        bridge,
                        dispatcher,
                        flow,
                        pre,
                        account,
                        task_close.clone(),
                        mitm,
                    ))
                    .await;
                if let Some(Err(error)) = res {
                    tracing::debug!(%error, "MITM/capture open_tcp relay ended");
                }
            });
            return Ok((Box::new(client_end), close));
        }
        if self.routing.load().sniffing
            && let Some(plan) = dispatcher.tcp_plan(&flow, &pre)
        {
            return Ok((
                Box::new(crate::sniff::SniffingTcpStream::new(
                    dispatcher,
                    flow,
                    pre,
                    account,
                    close.clone(),
                    plan,
                )),
                close,
            ));
        }
        if self.routing.load().sniffing
            && let Some(plan) = dispatcher.tcp_detection(&flow, &pre)
        {
            let sniffer = dispatcher.sniffer.clone();
            let connect_close = close.clone();
            let (detection, asked) = remote_detection(plan.domain());
            let mut connect: crate::sniff::ConnectFut = Box::pin(async move {
                dispatcher
                    .connect_tcp(flow, pre, account, connect_close, None, Some(detection))
                    .await
            });
            let stream = tokio::select! {
                stream = &mut connect => stream?,
                // The data only comes once the caller has the stream.
                Ok(answer) = asked => Box::new(crate::sniff::SniffingTcpStream::detecting(
                    sniffer, plan, connect, answer,
                )),
            };
            return Ok((stream, close));
        }
        let stream = dispatcher
            .connect_tcp(flow, pre, account, close.clone(), None, None)
            .await?;
        Ok((stream, close))
    }
    #[cfg(any(target_os = "linux", target_os = "android"))]
    async fn relay_tcp(
        &self,
        mut client: tokio::net::TcpStream,
        mut flow: Flow,
        reply: calibox_transport::TcpReply<'_>,
    ) -> Result<()> {
        use crate::pipeline::{StageOutcome, TcpInterceptStage, TcpPreStage, TcpTransportStage};
        use tokio::io::AsyncWriteExt;

        let account = match self.account(&flow) {
            Ok(acc) => acc.cloned(),
            Err(error) => {
                if !reply.err.is_empty() {
                    let _ = client.write_all(reply.err).await;
                }
                return Err(error);
            }
        };
        if account.as_ref().is_some_and(|a| !a.is_unlimited()) || self.intercepts_dns(&flow) {
            let (mut upstream, close) = match self.open_tcp(flow).await {
                Ok(session) => session,
                Err(error) => {
                    if !reply.err.is_empty() {
                        let _ = client.write_all(reply.err).await;
                    }
                    return Err(error);
                }
            };
            if !reply.ok.is_empty() {
                client.write_all(reply.ok).await?;
            }
            let buf = self.relay_buffer_size;
            close
                .run_until_cancelled(tokio::io::copy_bidirectional_with_sizes(
                    &mut client,
                    &mut upstream,
                    buf,
                    buf,
                ))
                .await
                .transpose()?;
            return Ok(());
        }
        let pipe = self.pipeline.load();
        let dispatcher = self.dispatcher();
        let pre = match dispatcher.prepare(&flow).await {
            Ok(pre) => pre,
            Err(error) => {
                if !reply.err.is_empty() {
                    let _ = client.write_all(reply.err).await;
                }
                return Err(error);
            }
        };
        let close = self.stats.retired.child_token();
        let mut reply_sent = false;
        let mut prefix = Vec::new();
        let mut sniffed = None;
        let mut on_demand = None;
        for stage in pipe.tcp_pre_dispatch {
            match stage {
                TcpPreStage::Sniff => {
                    if let Some(plan) = dispatcher.tcp_plan(&flow, &pre) {
                        if !reply.ok.is_empty() {
                            client.write_all(reply.ok).await?;
                            reply_sent = true;
                        }
                        let (buf, res) =
                            crate::sniff::sniff_tcp_prefix(&mut client, &self.sniffer, &plan)
                                .await?;
                        prefix = buf;
                        sniffed = res;
                    } else {
                        on_demand = dispatcher.tcp_detection(&flow, &pre);
                    }
                }
            }
        }
        let detection = on_demand.map(|plan| -> Detection<'_> {
            let (client, prefix, reply_sent) = (&mut client, &mut prefix, &mut reply_sent);
            Detection::new(plan.domain(), async move {
                if !reply.ok.is_empty() {
                    client.write_all(reply.ok).await?;
                    *reply_sent = true;
                }
                let found;
                (*prefix, found) =
                    crate::sniff::sniff_tcp_prefix(client, &self.sniffer, &plan).await?;
                Ok(found)
            })
        });
        let charged = dispatcher
            .dispatch(&mut flow, pre, "tcp", sniffed, detection)
            .await
            .and_then(|mut decision| {
                let account = dispatcher.charge(account, &mut decision)?;
                Ok((decision, account))
            });
        let (decision, account) = match charged {
            Ok(charged) => charged,
            Err(error) => {
                if !reply_sent && !reply.err.is_empty() {
                    let _ = client.write_all(reply.err).await;
                }
                return Err(error);
            }
        };
        let mut pending_reply = if reply_sent {
            calibox_transport::TcpReply::default()
        } else {
            reply
        };
        let chains = decision.chains.clone();
        let is_direct = self.direct_nodes.contains(&chains[0]);
        let mut decision_sniff_host = decision.sniff_host.clone();
        let user_name = decision.user_name.clone();
        let mut node = dispatcher.tcp_outbound(&decision);
        // The quota of an inbound user was handled above.
        if let Some(account) = account.as_ref().filter(|a| !a.is_unlimited()) {
            node = account.outbound(node);
        }
        let mut meter = if pipe.flags.stats_active {
            let unlimited = account.as_ref().and_then(|a| a.enter_unlimited_opt());
            Some(self.stats.open_for_flow(
                flow.clone(),
                decision,
                "tcp",
                unlimited,
                user_name,
                close.clone(),
            ))
        } else {
            drop(decision);
            None
        };
        let _switch_guard = self.switches.register_tcp(
            &chains,
            self.dialers.entry_id(&chains[0]),
            close.clone(),
            meter
                .as_ref()
                .map(|m| m.chains_handle())
                .unwrap_or_default(),
        );

        let mut client = Some(client);
        let mut flow = Some(flow);
        let mut node = Some(node);

        for stage in pipe.tcp_intercept {
            let outcome = match stage {
                TcpInterceptStage::MitmCapture => {
                    if let Some(mitm) = self.mitm.as_ref().filter(|m| m.is_active()) {
                        let c = client.as_mut().expect("client available");
                        if !pending_reply.ok.is_empty() {
                            c.write_all(pending_reply.ok).await?;
                            pending_reply = calibox_transport::TcpReply::default();
                        }
                        peek_protocol_prefix(c, &mut prefix).await?;
                        let detected = calibox_mitm::detect_protocol(&prefix);
                        let mut handled = false;
                        match &detected {
                            calibox_mitm::DetectedProtocol::Tls { sni, .. } => {
                                let target_host = sni
                                    .clone()
                                    .filter(|s| !s.is_empty())
                                    .or_else(|| decision_sniff_host.clone())
                                    .unwrap_or_else(|| {
                                        flow.as_ref()
                                            .expect("flow available")
                                            .target
                                            .host
                                            .to_string()
                                    });
                                if mitm.should_intercept(&target_host) {
                                    let c = client.take().expect("client available");
                                    let f = flow.take().expect("flow available");
                                    let n = node.take().expect("node available");
                                    let m = meter.take();
                                    let mitm = mitm.clone();
                                    let conn_meta = m
                                        .as_ref()
                                        .map(|m| m.capture_metadata())
                                        .unwrap_or_else(|| json!({}));
                                    let port = f.target.port;
                                    let stats_wrap = self.stats.clone();
                                    let upstream_fn = move || async move {
                                        let stream = timeout(Duration::from_secs(15), n.connect(f))
                                            .await??;
                                        Ok(match m {
                                            Some(m) => stats_wrap.wrap_with_meter(stream, m),
                                            None => stream,
                                        })
                                    };
                                    close
                                        .run_until_cancelled(
                                            calibox_mitm::with_connection_metadata(
                                                conn_meta,
                                                calibox_mitm::handle_https_mitm(
                                                    c,
                                                    std::mem::take(&mut prefix),
                                                    upstream_fn,
                                                    target_host,
                                                    port,
                                                    mitm,
                                                ),
                                            ),
                                        )
                                        .await
                                        .transpose()?;
                                    handled = true;
                                }
                            }
                            calibox_mitm::DetectedProtocol::Http if mitm.should_capture_http() => {
                                let c = client.take().expect("client available");
                                let f = flow.take().expect("flow available");
                                let n = node.take().expect("node available");
                                let m = meter.take();
                                let mitm = mitm.clone();
                                let conn_meta = m
                                    .as_ref()
                                    .map(|m| m.capture_metadata())
                                    .unwrap_or_else(|| json!({}));
                                let target_host = decision_sniff_host
                                    .take()
                                    .unwrap_or_else(|| f.target.host.to_string());
                                let port = f.target.port;
                                let stats_wrap = self.stats.clone();
                                let upstream_fn = move || async move {
                                    let stream =
                                        timeout(Duration::from_secs(15), n.connect(f)).await??;
                                    Ok(match m {
                                        Some(m) => stats_wrap.wrap_with_meter(stream, m),
                                        None => stream,
                                    })
                                };
                                close
                                    .run_until_cancelled(calibox_mitm::with_connection_metadata(
                                        conn_meta,
                                        calibox_mitm::handle_http_capture(
                                            c,
                                            std::mem::take(&mut prefix),
                                            upstream_fn,
                                            target_host,
                                            port,
                                            mitm,
                                        ),
                                    ))
                                    .await
                                    .transpose()?;
                                handled = true;
                            }
                            _ => {}
                        }
                        if handled {
                            StageOutcome::Handled
                        } else if mitm.capture().is_enabled() {
                            let c = client.take().expect("client available");
                            let f = flow.take().expect("flow available");
                            let n = node.take().expect("node available");
                            let m = meter.take();
                            let mitm = mitm.clone();
                            let target_host = decision_sniff_host
                                .take()
                                .unwrap_or_else(|| f.target.host.to_string());
                            let port = f.target.port;
                            let Some(connect_res) = close
                                .run_until_cancelled(timeout(Duration::from_secs(15), n.connect(f)))
                                .await
                            else {
                                return Ok(());
                            };
                            let stream = connect_res??;
                            let conn_meta = m
                                .as_ref()
                                .map(|m| m.capture_metadata())
                                .unwrap_or_else(|| json!({}));
                            let upstream = match m {
                                Some(m) => self.stats.wrap_with_meter(stream, m),
                                None => stream,
                            };
                            close
                                .run_until_cancelled(calibox_mitm::with_connection_metadata(
                                    conn_meta,
                                    calibox_mitm::handle_passthrough_capture(
                                        c,
                                        std::mem::take(&mut prefix),
                                        upstream,
                                        detected,
                                        target_host,
                                        port,
                                        mitm,
                                    ),
                                ))
                                .await
                                .transpose()?;
                            StageOutcome::Handled
                        } else {
                            StageOutcome::Continue
                        }
                    } else {
                        StageOutcome::Continue
                    }
                }
            };
            if outcome == StageOutcome::Handled {
                return Ok(());
            }
        }

        let mut upstream: Option<Stream> = None;
        for stage in pipe.tcp_transport {
            if !matches!(stage, TcpTransportStage::DirectRelay) && upstream.is_none() {
                let c = client.as_mut().expect("client available");
                let f = flow.take().expect("flow available");
                let n = node.take().expect("node available");
                let Some(connect_res) = close
                    .run_until_cancelled(timeout(Duration::from_secs(15), n.connect(f)))
                    .await
                else {
                    return Ok(());
                };
                let mut connected = match connect_res {
                    Ok(Ok(stream)) => stream,
                    Ok(Err(error)) => {
                        if !pending_reply.err.is_empty() {
                            let _ = c.write_all(pending_reply.err).await;
                        }
                        return Err(error);
                    }
                    Err(error) => {
                        if !pending_reply.err.is_empty() {
                            let _ = c.write_all(pending_reply.err).await;
                        }
                        return Err(error.into());
                    }
                };
                if !pending_reply.ok.is_empty() {
                    c.write_all(pending_reply.ok).await?;
                    pending_reply = calibox_transport::TcpReply::default();
                }
                if !prefix.is_empty() {
                    connected.write_all(&prefix).await?;
                    connected.flush().await?;
                    if let Some(m) = meter.as_ref() {
                        m.upload(prefix.len());
                    }
                    prefix.clear();
                }
                upstream = Some(connected);
            }
            let outcome = match stage {
                TcpTransportStage::DirectRelay => {
                    // Fast path 1: outbound directly takes ownership of the kernel TcpStream (e.g. dirtls).
                    let c = client.take().expect("client available");
                    let f = flow.as_ref().expect("flow available").clone();
                    let n = node.as_ref().expect("node available");
                    let splice_meter = meter
                        .as_ref()
                        .map(|m| m as &dyn calibox_transport::splice::Meter);
                    let maybe_client = close
                        .run_until_cancelled(n.relay_direct_tcp(
                            c,
                            f,
                            &prefix,
                            pending_reply,
                            splice_meter,
                        ))
                        .await;
                    let Some(res) = maybe_client else {
                        return Ok(());
                    };
                    match res? {
                        Some(c) => {
                            client = Some(c);
                            StageOutcome::Continue
                        }
                        None => StageOutcome::Handled,
                    }
                }
                TcpTransportStage::DirectSplice => {
                    // Fast path 2: DIRECT outbound — bidirectional Linux splice(2) between raw TcpStreams.
                    let c = client.as_mut().expect("client available");
                    let up = upstream.as_mut().expect("upstream connected");
                    if is_direct
                        && let Some(raw_up) = ((*up).as_mut() as &mut dyn std::any::Any)
                            .downcast_mut::<tokio::net::TcpStream>()
                        && let Ok(up_pipe) =
                            calibox_transport::splice::Pipe::with_capacity(self.splice_pipe_size)
                        && let Ok(down_pipe) =
                            calibox_transport::splice::Pipe::with_capacity(self.splice_pipe_size)
                    {
                        tracing::debug!("client DIRECT TCP splice");
                        let c_ref: &tokio::net::TcpStream = &*c;
                        let up_ref: &tokio::net::TcpStream = &*raw_up;
                        match meter.as_ref() {
                            Some(m) => {
                                close
                                    .run_until_cancelled(async {
                                        tokio::try_join!(
                                            up_pipe.copy(c_ref, up_ref, |n| m.upload(n)),
                                            down_pipe.copy(up_ref, c_ref, |n| m.download(n))
                                        )
                                    })
                                    .await
                                    .transpose()?;
                            }
                            None => {
                                close
                                    .run_until_cancelled(async {
                                        tokio::try_join!(
                                            up_pipe.copy(c_ref, up_ref, |_| {}),
                                            down_pipe.copy(up_ref, c_ref, |_| {})
                                        )
                                    })
                                    .await
                                    .transpose()?;
                            }
                        }
                        StageOutcome::Handled
                    } else {
                        StageOutcome::Continue
                    }
                }
                TcpTransportStage::CopyBidirectional => {
                    // Fallback: user-space copy_bidirectional with stats meter.
                    let mut c = client.take().expect("client available");
                    let up = upstream.take().expect("upstream connected");
                    let mut tracked = match meter.take() {
                        Some(m) => self.stats.wrap_with_meter(up, m),
                        None => up,
                    };
                    let buf = self.relay_buffer_size;
                    close
                        .run_until_cancelled(tokio::io::copy_bidirectional_with_sizes(
                            &mut c,
                            &mut tracked,
                            buf,
                            buf,
                        ))
                        .await
                        .transpose()?;
                    StageOutcome::Handled
                }
            };
            if outcome == StageOutcome::Handled {
                return Ok(());
            }
        }
        Ok(())
    }
    async fn associate(&self, flow: Flow) -> Result<Option<calibox_transport::udp::Association>> {
        self.associate_udp(flow, None).await
    }
    async fn exchange(&self, flow: Flow, data: Vec<u8>) -> Result<Vec<u8>> {
        match self.associate(flow.clone()).await? {
            Some(session) => calibox_transport::udp::exchange(session, data).await,
            None => match self.account(&flow)? {
                Some(account) => {
                    let session = account.datagram(Box::new(DnsDatagram {
                        resolver: self.dns.clone(),
                        reply: None,
                    }));
                    calibox_transport::udp::exchange(session, data).await
                }
                None => self.dns.exchange_udp(data).await,
            },
        }
    }
    async fn path(&self, flow: &Flow, network: &'static str) -> calibox_transport::Path {
        use calibox_transport::Path;
        // These need the whole connection.
        let inspected = network == "tcp" && self.mitm.as_ref().is_some_and(|m| m.is_active());
        if inspected || self.intercepts_dns(flow) {
            return Path::Handler;
        }
        let path = match self.dispatcher().path(flow.clone(), network).await {
            Ok(path) => path,
            Err(error) => {
                // It fails there again, and then the client hears of it.
                tracing::debug!(%error, "no path for a packet");
                Path::Handler
            }
        };
        // A quota has to end connections, and pings do not count towards it.
        let limited = |account: Option<&Arc<Account>>| account.is_some_and(|a| !a.is_unlimited());
        if network != "icmp" && self.account(flow).map_or(true, limited) {
            return Path::Handler;
        }
        path
    }
    async fn count_packets(
        &self,
        mut flow: Flow,
        network: &'static str,
    ) -> Result<Option<Box<dyn calibox_transport::PacketCount>>> {
        if !matches!(network, "tcp" | "udp") {
            return Ok(None);
        }
        // The kernel goes on with the connection after a reload.
        let close = calibox_transport::CancellationToken::new();
        let counted = self.count_flow(&mut flow, network, close).await?;
        ensure!(
            self.packet_paths.get(&counted.leaf) == Some(&calibox_transport::Path::Kernel),
            "the rules have changed"
        );
        Ok(Some(Box::new(counted)))
    }
    async fn open_packets(
        &self,
        mut flow: Flow,
        deliver: calibox_transport::Deliver,
    ) -> Result<Option<Box<dyn calibox_transport::PacketFlow>>> {
        // The rules may put a domain there, but the packets are for this address.
        let target = flow.target.clone();
        let close = self.stats.retired.child_token();
        let counted = self.count_flow(&mut flow, "tcp", close).await?;
        flow.target = target;
        let received = counted.meter.clone();
        let deliver: calibox_transport::Deliver = Arc::new(move |packet: Vec<u8>| {
            received.download(packet.len());
            deliver(packet);
        });
        let node = self.dispatcher().nodes[&counted.leaf].clone();
        let opened = timeout(Duration::from_secs(15), node.open_packets(flow, deliver));
        let Some(inner) = opened.await?? else {
            return Ok(None);
        };
        Ok(Some(Box::new(CountedPackets { inner, counted })))
    }
    async fn ping_icmp(
        &self,
        flow: Flow,
        echo: calibox_transport::icmp::IcmpEchoRequest,
    ) -> Result<calibox_transport::icmp::IcmpEchoReply> {
        ensure!(!self.stats.retired.is_cancelled(), "retired generation");
        self.dispatcher().ping(flow, echo).await
    }
    fn wants_ingress(&self) -> bool {
        self.router.read().uses_ingress()
    }
    fn on_network_changed(&self) {
        Engine::on_network_changed(self);
    }
}

struct DnsDatagram {
    resolver: Resolver,
    reply: Option<Vec<u8>>,
}

#[async_trait::async_trait]
impl calibox_transport::udp::Datagram for DnsDatagram {
    async fn send(&mut self, packet: Vec<u8>) -> Result<()> {
        self.reply = Some(self.resolver.exchange_udp(packet).await?);
        Ok(())
    }
    async fn recv(&mut self) -> Result<Vec<u8>> {
        match self.reply.take() {
            Some(reply) => Ok(reply),
            None => std::future::pending().await,
        }
    }
}
