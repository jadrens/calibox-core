use super::{Detection, Dispatcher, Engine, PreSniff, remote_detection};
use crate::accounting::Account;
use crate::capture::{Capture, Inspected, Inspection};
use anyhow::{Result, ensure};
use calibox_dns::Resolver;
use calibox_transport::{Flow, Handler, Stream};
use std::{sync::Arc, time::Duration};
use tokio::time::timeout;

const MITM_PEEK_FIRST_TIMEOUT: Duration = Duration::from_millis(200);
const MITM_PEEK_MORE_TIMEOUT: Duration = Duration::from_millis(1000);
const MITM_MAX_PEEK_BYTES: usize = 16 * 1024;

#[cfg(any(target_os = "linux", target_os = "android"))]
pub(crate) struct SpliceSideBatch<'a> {
    meter: &'a crate::stats::Meter,
    flush_bytes: u64,
    flush_ops: u16,
    pending: u64,
    pending_ops: u16,
    last_flush: std::time::Instant,
    is_upload: bool,
}

#[cfg(any(target_os = "linux", target_os = "android"))]
impl<'a> SpliceSideBatch<'a> {
    pub(crate) fn new(
        meter: &'a crate::stats::Meter,
        tuning: crate::stats::StatsTuning,
        is_upload: bool,
    ) -> Self {
        Self {
            meter,
            flush_bytes: tuning.tcp_flush_bytes,
            flush_ops: tuning.tcp_flush_ops,
            pending: 0,
            pending_ops: 0,
            last_flush: std::time::Instant::now(),
            is_upload,
        }
    }

    #[inline]
    fn flush(&mut self) {
        if self.pending > 0 {
            let mut rem = self.pending;
            while rem > 0 {
                let chunk = rem.min(usize::MAX as u64) as usize;
                if self.is_upload {
                    self.meter.upload(chunk);
                } else {
                    self.meter.download(chunk);
                }
                rem -= chunk as u64;
            }
            self.pending = 0;
        }
        self.pending_ops = 0;
        self.last_flush = std::time::Instant::now();
    }

    #[inline]
    pub(crate) fn record(&mut self, bytes: usize) {
        if bytes == 0 {
            return;
        }
        self.pending = self.pending.saturating_add(bytes as u64);
        self.pending_ops = self.pending_ops.saturating_add(1);
        if self.pending >= self.flush_bytes
            || self.pending_ops >= self.flush_ops
            || self.last_flush.elapsed() >= Duration::from_millis(500)
        {
            self.flush();
        }
    }
}

#[cfg(any(target_os = "linux", target_os = "android"))]
impl Drop for SpliceSideBatch<'_> {
    fn drop(&mut self) {
        self.flush();
    }
}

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

struct CancelOnDrop(calibox_transport::CancellationToken);

impl Drop for CancelOnDrop {
    fn drop(&mut self) {
        self.0.cancel();
    }
}

struct ClientDialStream {
    inner: calibox_mitm::ClientEnd,
    _dial_cancel: CancelOnDrop,
}

impl tokio::io::AsyncRead for ClientDialStream {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl tokio::io::AsyncWrite for ClientDialStream {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        std::pin::Pin::new(&mut self.inner).poll_write(cx, buf)
    }
    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_flush(cx)
    }
    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

#[allow(clippy::too_many_arguments)]
async fn relay_inspected_tcp(
    mut client: tokio::io::DuplexStream,
    dispatcher: Dispatcher,
    mut flow: Flow,
    pre: PreSniff,
    account: Option<Arc<Account>>,
    close: calibox_transport::CancellationToken,
    dial_cancel: calibox_transport::CancellationToken,
    capture: Arc<Capture>,
    end: Arc<calibox_mitm::End>,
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
    let host = decision.sniff_host.clone();
    let host = host.unwrap_or_else(|| flow.target.host.to_string());
    let protocol = decision.seen.protocol;
    let connection = dispatcher.captured_connection(&capture, &flow, &decision, "tcp", end);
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
    let inspected = Inspected {
        mitm: capture.mitm.clone(),
        detected: calibox_mitm::detect_protocol(&prefix),
        host,
        port: flow.target.port,
        protocol: protocol.or_else(|| Some(calibox_sniffer::tcp_protocol(&prefix)?.as_str())),
        connection,
    };
    let leaf = chains[0].clone();
    let relay_buffer_size = dispatcher.relay_buffer_size;
    let connect = move || async move {
        let mut stream = dispatcher
            .dial_tcp_node(&*node, flow, &leaf, &dial_cancel)
            .await?
            .ok_or_else(|| anyhow::anyhow!("TCP connection cancelled"))?;
        if let Some(account) = limited {
            stream = account.stream(stream);
        }
        Ok(stats_ref.wrap_with_meter(stream, meter))
    };
    if let Some(how) = inspected.how() {
        return inspected.run(how, client, prefix, connect).await;
    }
    let mut upstream = connect().await?;
    if !prefix.is_empty() {
        upstream.write_all(&prefix).await?;
        upstream.flush().await?;
    }
    let buf = relay_buffer_size;
    calibox_transport::relay::copy_bidirectional_with_sizes(&mut client, &mut upstream, buf, buf)
        .await?;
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
        crate::stats::direct_tcp_if(stream, |_| true)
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
            let mut stream: Stream = Box::new(self.dns.connect()?);
            let dispatcher = self.dispatcher();
            if let Some(capture) = dispatcher.captures() {
                stream = captured_dns(&dispatcher, capture, &flow, stream).await;
            }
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
        let close = self.flow_close_token();
        // When MITM or HTTP capture is active, run inspection over an in-memory duplex
        // so Smoltcp TUN (Android VpnService), HTTP/HTTPS proxy inbounds, quota-limited
        // accounts, and non-Linux platforms all receive full MITM/capture support.
        // Zero-overhead fast path: skipped completely when both MITM and capture are off.
        if let Some(capture) = self.capture.clone().filter(|c| c.mitm.is_active()) {
            let (client_end, bridge) = tokio::io::duplex(64 * 1024);
            let end = Arc::<calibox_mitm::End>::default();
            let dial_cancel = close.child_token();
            let client_end = ClientDialStream {
                inner: calibox_mitm::ClientEnd::new(client_end, end.clone()),
                _dial_cancel: CancelOnDrop(dial_cancel.clone()),
            };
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
                        dial_cancel,
                        capture,
                        end,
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
        client: tokio::net::TcpStream,
        flow: Flow,
        reply: calibox_transport::TcpReply<'_>,
    ) -> Result<()> {
        self.relay_tcp_with_prefix(client, flow, &[], reply).await
    }
    #[cfg(any(target_os = "linux", target_os = "android"))]
    async fn relay_tcp_with_prefix(
        &self,
        mut client: tokio::net::TcpStream,
        mut flow: Flow,
        initial: &[u8],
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
            let before_reply = !reply.ok.is_empty() && initial.is_empty();
            let opened = tokio::select! {
                () = calibox_transport::splice::wait_client_abort(&client, before_reply) => {
                    return Ok(());
                }
                res = self.open_tcp(flow) => res,
            };
            let (mut upstream, close) = match opened {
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
            if !initial.is_empty() {
                if let Err(err) = async {
                    upstream.write_all(initial).await?;
                    upstream.flush().await
                }
                .await
                {
                    let _ = client.set_zero_linger();
                    return Err(err.into());
                }
            }
            let buf = self.relay_buffer_size;
            if let Some(Err(err)) = close
                .run_until_cancelled(calibox_transport::relay::copy_bidirectional_with_sizes(
                    &mut client,
                    &mut upstream,
                    buf,
                    buf,
                ))
                .await
            {
                let _ = client.set_zero_linger();
                return Err(err.into());
            }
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
        let close = self.flow_close_token();
        let mut reply_sent = false;
        let mut prefix = initial.to_vec();
        let mut sniffed = None;
        let mut on_demand = None;
        for stage in pipe.tcp_pre_dispatch {
            match stage {
                TcpPreStage::Sniff => {
                    if let Some(plan) = dispatcher.tcp_plan(&flow, &pre) {
                        let pre_status =
                            (!prefix.is_empty()).then(|| self.sniffer.sniff_tcp(plan, &prefix));
                        match pre_status {
                            Some(calibox_sniffer::SniffStatus::Matched(res)) => sniffed = Some(res),
                            Some(calibox_sniffer::SniffStatus::NotMatched) => sniffed = None,
                            None | Some(calibox_sniffer::SniffStatus::NeedMore) => {
                                if !reply.ok.is_empty() {
                                    client.write_all(reply.ok).await?;
                                    reply_sent = true;
                                }
                                sniffed = crate::sniff::sniff_tcp_prefix_into(
                                    &mut client,
                                    &self.sniffer,
                                    &plan,
                                    &mut prefix,
                                )
                                .await?;
                            }
                        }
                    } else {
                        on_demand = dispatcher.tcp_detection(&flow, &pre);
                    }
                }
            }
        }
        let detection = on_demand.map(|plan| -> Detection<'_> {
            let (client, prefix, reply_sent) = (&mut client, &mut prefix, &mut reply_sent);
            Detection::new(plan.domain(), async move {
                if !prefix.is_empty() {
                    match self.sniffer.sniff_tcp(plan, prefix) {
                        calibox_sniffer::SniffStatus::Matched(res) => return Ok(Some(res)),
                        calibox_sniffer::SniffStatus::NotMatched => return Ok(None),
                        calibox_sniffer::SniffStatus::NeedMore => {}
                    }
                }
                if !reply.ok.is_empty() {
                    client.write_all(reply.ok).await?;
                    *reply_sent = true;
                }
                crate::sniff::sniff_tcp_prefix_into(client, &self.sniffer, &plan, prefix).await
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
        let inspects = self.capture.as_ref().filter(|c| c.mitm.is_active());
        let mut captured = inspects.map(|capture| {
            let host = decision.sniff_host.clone();
            (
                capture.mitm.clone(),
                host.unwrap_or_else(|| flow.target.host.to_string()),
                decision.seen.protocol,
                dispatcher.captured_connection(capture, &flow, &decision, "tcp", Arc::default()),
            )
        });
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
                    if let Some((mitm, host, protocol, connection)) = captured.take() {
                        let c = client.as_mut().expect("client available");
                        if !pending_reply.ok.is_empty() {
                            c.write_all(pending_reply.ok).await?;
                            pending_reply = calibox_transport::TcpReply::default();
                        }
                        peek_protocol_prefix(c, &mut prefix).await?;
                        let sniffed = calibox_sniffer::tcp_protocol(&prefix);
                        let inspected = Inspected {
                            mitm,
                            detected: calibox_mitm::detect_protocol(&prefix),
                            host,
                            port: flow.as_ref().expect("flow available").target.port,
                            protocol: protocol.or_else(|| Some(sniffed?.as_str())),
                            connection,
                        };
                        if let Some(how) = inspected.how() {
                            let c = client.take().expect("client available");
                            let f = flow.take().expect("flow available");
                            let n = node.take().expect("node available");
                            let m = meter.take();
                            let stats = self.stats.clone();
                            let dial_disp = self.dispatcher();
                            let leaf = chains[0].clone();
                            let dial_close = close.clone();
                            let watched = calibox_transport::splice::duplicate(&c)?;
                            let connect = move || async move {
                                let stream = tokio::select! {
                                    () = calibox_transport::splice::wait_client_abort(&watched, false) => None,
                                    res = dial_disp.dial_tcp_node(&*n, f, &leaf, &dial_close) => res?,
                                };
                                let stream = stream
                                    .ok_or_else(|| anyhow::anyhow!("TCP connection cancelled"))?;
                                Ok(match m {
                                    Some(m) => stats.wrap_with_meter(stream, m),
                                    None => stream,
                                })
                            };
                            let prefix = std::mem::take(&mut prefix);
                            close
                                .run_until_cancelled(inspected.run(how, c, prefix, connect))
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
                let before_reply = !pending_reply.ok.is_empty() && prefix.is_empty();
                let connect_res = tokio::select! {
                    () = close.cancelled() => return Ok(()),
                    () = calibox_transport::splice::wait_client_abort(&*c, before_reply) => {
                        return Ok(());
                    }
                    res = timeout(Duration::from_secs(15), n.connect(f)) => res,
                };
                let mut connected = match connect_res {
                    Ok(Ok(stream)) => {
                        dispatcher.record_tcp_dial_result(&chains[0], true, &close);
                        stream
                    }
                    Ok(Err(error)) => {
                        dispatcher.record_tcp_dial_result(&chains[0], false, &close);
                        if !pending_reply.err.is_empty() {
                            let _ = c.write_all(pending_reply.err).await;
                        }
                        return Err(error);
                    }
                    Err(error) => {
                        dispatcher.record_tcp_dial_result(&chains[0], false, &close);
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
                    if let Err(err) = async {
                        connected.write_all(&prefix).await?;
                        connected.flush().await
                    }
                    .await
                    {
                        let _ = c.set_zero_linger();
                        return Err(err.into());
                    }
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
                    if is_direct {
                        StageOutcome::Continue
                    } else {
                        let c = client.take().expect("client available");
                        let f = flow.as_ref().expect("flow available").clone();
                        let n = node.as_ref().expect("node available");
                        let splice_meter = meter
                            .as_ref()
                            .map(|m| m as &dyn calibox_transport::splice::Meter);
                        let on_dial = |ok: bool| {
                            dispatcher.record_tcp_dial_result(&chains[0], ok, &close);
                        };
                        let maybe_client = close
                            .run_until_cancelled(n.relay_direct_tcp_observed(
                                c,
                                f,
                                &prefix,
                                pending_reply,
                                splice_meter,
                                &on_dial,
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
                }
                TcpTransportStage::DirectSplice => {
                    let c = client.as_mut().expect("client available");
                    let up = upstream.as_mut().expect("upstream connected");
                    let raw_up: Option<&tokio::net::TcpStream> = if let Some(prefixed) =
                        ((*up).as_mut() as &mut dyn std::any::Any)
                            .downcast_mut::<calibox_transport::relay::PrefixedTcpStream>()
                    {
                        while !prefixed.pending().is_empty() {
                            let Some(res) =
                                close.run_until_cancelled(c.write(prefixed.pending())).await
                            else {
                                let _ = c.set_zero_linger();
                                return Ok(());
                            };
                            let n = match res {
                                Ok(0) => {
                                    let _ = c.set_zero_linger();
                                    return Err(std::io::Error::from(
                                        std::io::ErrorKind::WriteZero,
                                    )
                                    .into());
                                }
                                Ok(n) => n,
                                Err(err) => {
                                    let _ = c.set_zero_linger();
                                    return Err(err.into());
                                }
                            };
                            prefixed.consume(n);
                            if let Some(m) = meter.as_ref() {
                                m.download(n);
                            }
                        }
                        Some(prefixed.inner())
                    } else {
                        ((*up).as_ref() as &dyn std::any::Any)
                            .downcast_ref::<tokio::net::TcpStream>()
                    };
                    if let Some(up_ref) = raw_up {
                        tracing::debug!("client raw TCP splice");
                        let c_ref: &tokio::net::TcpStream = &*c;
                        let cap = self.splice_pipe_size;
                        let spliced = match meter.as_ref() {
                            Some(m) => {
                                let tuning = self.stats.tuning();
                                let mut up_batch = SpliceSideBatch::new(m, tuning, true);
                                let mut down_batch = SpliceSideBatch::new(m, tuning, false);
                                close
                                    .run_until_cancelled(
                                        calibox_transport::splice::copy_bidirectional(
                                            c_ref,
                                            up_ref,
                                            cap,
                                            |n| up_batch.record(n),
                                            |n| down_batch.record(n),
                                        ),
                                    )
                                    .await
                            }
                            None => {
                                close
                                    .run_until_cancelled(
                                        calibox_transport::splice::copy_bidirectional(
                                            c_ref,
                                            up_ref,
                                            cap,
                                            |_| {},
                                            |_| {},
                                        ),
                                    )
                                    .await
                            }
                        };
                        let Some(res) = spliced else {
                            return Ok(());
                        };
                        match res {
                            Ok(Some(_)) => StageOutcome::Handled,
                            Ok(None) => StageOutcome::Continue,
                            Err(err) => {
                                let _ = c.set_zero_linger();
                                return Err(err.into());
                            }
                        }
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
                    if let Some(Err(err)) = close
                        .run_until_cancelled(
                            calibox_transport::relay::copy_bidirectional_with_sizes(
                                &mut c,
                                &mut tracked,
                                buf,
                                buf,
                            ),
                        )
                        .await
                    {
                        let _ = c.set_zero_linger();
                        return Err(err.into());
                    }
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
        if let Some(session) = self.associate(flow.clone()).await? {
            return calibox_transport::udp::exchange(session, data).await;
        }
        let dispatcher = self.dispatcher();
        let query = dispatcher.captures().map(|capture| (capture, data.clone()));
        let answer = match self.account(&flow)? {
            Some(account) => {
                let session = account.datagram(Box::new(DnsDatagram {
                    resolver: self.dns.clone(),
                    reply: None,
                }));
                calibox_transport::udp::exchange(session, data).await
            }
            None => self.dns.exchange_udp(data).await,
        };
        if let Some((capture, query)) = query {
            capture_dns(&dispatcher, capture, &flow, &query, answer.as_deref().ok()).await;
        }
        answer
    }
    async fn path(&self, flow: &Flow, network: &'static str) -> calibox_transport::Path {
        use calibox_transport::Path;
        // These need the whole connection.
        let inspected = self.mitm.as_ref().is_some_and(|mitm| {
            network == "tcp" && mitm.is_active() || mitm.capture().is_enabled()
        });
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
        let close = self.kernel_cancel.read().child_token();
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
        let close = self.flow_close_token();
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

/// Records a query that calibox answers.
pub(super) async fn capture_dns(
    dispatcher: &Dispatcher,
    capture: &Arc<Capture>,
    flow: &Flow,
    query: &[u8],
    answer: Option<&[u8]>,
) {
    let (host, port) = (flow.target.host.to_string(), flow.target.port);
    let key = ("udp", flow.origin.client.source, format!("{host}:{port}"));
    let mut start = None;
    if !capture.has(&key) {
        let end = Arc::default();
        let connection = dispatcher.captured_query(capture, flow, "udp", end).await;
        start = Some(move || {
            let extra = crate::capture::dns_question(query);
            let name = extra.get("query").and_then(|name| name.as_str());
            let host = name
                .filter(|name| !name.is_empty())
                .unwrap_or(&host)
                .to_owned();
            calibox_mitm::PacketCapture::start(connection, "dns", &host, Some(port), extra)
        });
    }
    capture.exchange(key, start, |record| {
        let question = crate::capture::dns_question(query);
        let text = |key| {
            question
                .get(key)
                .and_then(|text| text.as_str())
                .unwrap_or("?")
        };
        let asked = format!("{} {}", text("query_type"), text("query"));
        record.packet("c2s", query, format!("Query {asked}"));
        if let Some(answer) = answer {
            record.packet("s2c", answer, format!("Answer {asked}"));
        }
    });
}

/// The same for a TCP connection.
async fn captured_dns(
    dispatcher: &Dispatcher,
    capture: &Arc<Capture>,
    flow: &Flow,
    resolver: Stream,
) -> Stream {
    let end = Arc::<calibox_mitm::End>::default();
    let connection = dispatcher
        .captured_query(capture, flow, "tcp", end.clone())
        .await;
    let inspected = Inspected {
        mitm: capture.mitm.clone(),
        detected: calibox_mitm::DetectedProtocol::Other,
        host: flow.target.host.to_string(),
        port: flow.target.port,
        protocol: Some("dns"),
        connection,
    };
    let (client, bridge) = tokio::io::duplex(64 * 1024);
    let relay = Inspection::Relay;
    tokio::spawn(inspected.run(
        relay,
        bridge,
        Vec::new(),
        move || async move { Ok(resolver) },
    ));
    Box::new(calibox_mitm::ClientEnd::new(client, end))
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
