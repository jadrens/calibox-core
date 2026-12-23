use std::{
    borrow::Cow,
    collections::{HashMap, VecDeque},
    future::poll_fn,
    io,
    net::SocketAddr,
    sync::Arc,
    time::{Duration, Instant},
};

use crate::{Config, ForwardIcmp, Stack};
use anyhow::{Context, Result, bail, ensure};
use calibox_transport::{
    Flow, Handler,
    icmp::{IcmpEchoRequest, IcmpTargetMode},
};
use etherparse::{IpNumber, IpSlice, PacketBuilder, TcpSlice, UdpSlice};
use futures_util::{Sink, StreamExt};
use netstack_smoltcp::{IpFilters, StackBuilder};

pub(crate) mod frag;
mod icmp;
#[cfg(any(target_os = "linux", target_os = "android"))]
mod nat;
#[cfg(any(target_os = "linux", target_os = "android"))]
mod system;

#[derive(Clone, Copy, Debug, Hash, Eq, PartialEq)]
struct Endpoints {
    pub source: SocketAddr,
    pub target: SocketAddr,
}

use tokio::{
    io::copy_bidirectional_with_sizes,
    sync::{OwnedSemaphorePermit, Semaphore, mpsc},
    task::JoinSet,
    time::{interval, timeout},
};
use tracing::debug;

#[cfg(test)]
mod tests;

pub(crate) const DEFAULT_MTU: u16 = 1500;
pub(crate) const DEFAULT_MAX_TCP: usize = 8192;
pub(crate) const DEFAULT_MAX_UDP: usize = 2048;
/// Per-buffer size for netstack-smoltcp (which allocates 4 buffers per TCP socket:
/// 2 in smoltcp + 2 in TcpSocketControl, so 64 KiB = 256 KiB total per connection).
const SMOLTCP_TCP_BUFFER_SIZE: u32 = 64 * 1024;
const DEFAULT_RELAY_BUFFER_SIZE: usize = 64 * 1024;
const TIMEOUT: Duration = Duration::from_secs(30);

/// Each operation transfers exactly one raw IP packet, without a TUN PI header.
#[allow(async_fn_in_trait)]
pub trait PacketDevice {
    async fn read_packet(&self, buf: &mut [u8]) -> io::Result<usize>;
    async fn write_packet(&self, packet: &[u8]) -> io::Result<usize>;
}

pub(crate) struct Dispatcher {
    inbound: String,
    handler: Arc<dyn Handler>,
    tcp_slots: Arc<Semaphore>,
    icmp_slots: Arc<Semaphore>,
    icmp_limit: usize,
    tcp_limit: usize,
    relay_buffer_size: usize,
    last_overflow: std::sync::Mutex<Option<Instant>>,
}

pub(super) enum Incoming<'a> {
    Tcp {
        source: SocketAddr,
        target: SocketAddr,
        dscp: u8,
        segment: TcpSlice<'a>,
    },
    Udp {
        source: SocketAddr,
        target: SocketAddr,
        dscp: u8,
        data: &'a [u8],
    },
    IcmpLocal {
        reply: Vec<u8>,
    },
    IcmpForward {
        source: std::net::IpAddr,
        target: std::net::IpAddr,
        id: u16,
        seq: u16,
        data: &'a [u8],
        mode: IcmpTargetMode,
    },
}

/// Fast-path check for whether a raw IPv4/IPv6 packet might be fragmented.
/// Avoids a full `IpSlice::from_slice` parse and `Instant::now()` syscall on the
/// >99.9% non-fragmented packet fast path (TCP/UDP/ICMP with no fragment offset/MF).
#[inline]
fn may_be_fragmented(bytes: &[u8]) -> bool {
    let Some(&first) = bytes.first() else {
        return false;
    };
    match first >> 4 {
        4 => {
            if bytes.len() < 20 {
                return false;
            }
            // IPv4 Flags (MF = 0x2000) | Fragment Offset (0x1FFF)
            (u16::from_be_bytes([bytes[6], bytes[7]]) & 0x3FFF) != 0
        }
        6 => {
            if bytes.len() < 40 {
                return false;
            }
            // Fast path: directly TCP (6), UDP (17), or ICMPv6 (58) with no extension headers.
            !matches!(bytes[6], 6 | 17 | 58)
        }
        _ => false,
    }
}

fn defragment<'a>(bytes: &'a [u8], reassembler: &mut frag::Reassembler) -> Option<Cow<'a, [u8]>> {
    if !may_be_fragmented(bytes) {
        return Some(Cow::Borrowed(bytes));
    }
    let ip = IpSlice::from_slice(bytes).ok()?;
    if ip.is_fragmenting_payload() {
        reassembler.push(bytes, Instant::now()).map(Cow::Owned)
    } else {
        Some(Cow::Borrowed(bytes))
    }
}

fn parse<'a>(
    bytes: &'a [u8],
    filters: &IpFilters<'_>,
    forward_icmp: &ForwardIcmp,
) -> Option<Incoming<'a>> {
    let ip = IpSlice::from_slice(bytes).ok()?;
    let source = ip.source_addr();
    let target = ip.destination_addr();
    if ip.is_fragmenting_payload() || !filters.is_allowed(&source, &target) {
        return None;
    }
    let dscp = match &ip {
        IpSlice::Ipv4(ip) => ip.header().dcp().value(),
        IpSlice::Ipv6(ip) => ip.header().traffic_class() >> 2,
    };
    let payload = ip.payload();
    match payload.ip_number {
        IpNumber::TCP => {
            let segment = TcpSlice::from_slice(payload.payload).ok()?;
            Some(Incoming::Tcp {
                source: SocketAddr::new(source, segment.source_port()),
                target: SocketAddr::new(target, segment.destination_port()),
                dscp,
                segment,
            })
        }
        // Parse datagrams directly to preserve zero-length UDP payloads.
        IpNumber::UDP => {
            let datagram = UdpSlice::from_slice(payload.payload).ok()?;
            Some(Incoming::Udp {
                source: SocketAddr::new(source, datagram.source_port()),
                target: SocketAddr::new(target, datagram.destination_port()),
                dscp,
                data: datagram.payload(),
            })
        }
        IpNumber::ICMP | IpNumber::IPV6_ICMP => match forward_icmp {
            ForwardIcmp::Blackhole => None,
            ForwardIcmp::Local => {
                let reply = icmp::echo_reply(source, target, payload.payload)?;
                Some(Incoming::IcmpLocal { reply })
            }
            ForwardIcmp::Proxy => {
                let (id, seq, data) = icmp::parse_echo_request(source.is_ipv4(), payload.payload)?;
                Some(Incoming::IcmpForward {
                    source,
                    target,
                    id,
                    seq,
                    data,
                    mode: IcmpTargetMode::Proxy,
                })
            }
            ForwardIcmp::Direct => {
                let (id, seq, data) = icmp::parse_echo_request(source.is_ipv4(), payload.payload)?;
                Some(Incoming::IcmpForward {
                    source,
                    target,
                    id,
                    seq,
                    data,
                    mode: IcmpTargetMode::Direct { interface: None },
                })
            }
            ForwardIcmp::Device(iface) => {
                let (id, seq, data) = icmp::parse_echo_request(source.is_ipv4(), payload.payload)?;
                Some(Incoming::IcmpForward {
                    source,
                    target,
                    id,
                    seq,
                    data,
                    mode: IcmpTargetMode::Direct {
                        interface: Some(iface.clone()),
                    },
                })
            }
        },
        _ => None,
    }
}

const MAX_INFLIGHT_ICMP: usize = 256;

fn udp_session_limit(limit: usize) -> usize {
    if limit == 0 { usize::MAX } else { limit }
}

impl Dispatcher {
    pub(crate) fn new(inbound: String, handler: Arc<dyn Handler>, tcp_limit: usize) -> Self {
        let slots = if tcp_limit == 0 {
            Semaphore::MAX_PERMITS
        } else {
            tcp_limit.min(Semaphore::MAX_PERMITS)
        };
        Self {
            inbound,
            handler,
            tcp_limit,
            icmp_limit: MAX_INFLIGHT_ICMP,
            relay_buffer_size: DEFAULT_RELAY_BUFFER_SIZE,
            tcp_slots: Arc::new(Semaphore::new(slots)),
            icmp_slots: Arc::new(Semaphore::new(MAX_INFLIGHT_ICMP)),
            last_overflow: Default::default(),
        }
    }

    pub(crate) fn with_relay_buffer_size(mut self, size: Option<usize>) -> Self {
        if let Some(size) = size {
            self.relay_buffer_size = size;
        }
        self
    }

    pub(crate) fn with_icmp_concurrency(mut self, limit: Option<usize>) -> Self {
        if let Some(limit) = limit {
            let clamped = limit.clamp(4, 4096);
            self.icmp_limit = clamped;
            self.icmp_slots = Arc::new(Semaphore::new(clamped));
        }
        self
    }

    pub(super) fn icmp_concurrency(&self) -> usize {
        self.icmp_limit
    }

    #[cfg(any(target_os = "linux", target_os = "android"))]
    fn tcp_available(&self) -> bool {
        if self.tcp_slots.available_permits() > 0 {
            return true;
        }
        self.report_overflow();
        false
    }

    pub(super) fn report_overflow(&self) {
        let mut last = self.last_overflow.lock().unwrap();
        if last.is_none_or(|t| t.elapsed() >= Duration::from_secs(1)) {
            *last = Some(Instant::now());
            tracing::warn!(limit = self.tcp_limit, "TUN TCP session limit reached");
        }
    }

    pub(crate) fn reserve_tcp(&self) -> Option<OwnedSemaphorePermit> {
        self.tcp_slots
            .clone()
            .try_acquire_owned()
            .inspect_err(|_| self.report_overflow())
            .ok()
    }

    fn flow(&self, source: SocketAddr, target: SocketAddr, dscp: Option<u8>) -> Flow {
        Flow {
            user: None,
            inbound: self.inbound.clone(),
            source,
            host: target.ip().to_string(),
            port: target.port(),
            ingress: calibox_transport::Ingress {
                dscp,
                ..Default::default()
            },
        }
    }

    pub(crate) async fn tcp(
        &self,
        _slot: OwnedSemaphorePermit,
        mut client: impl calibox_transport::Io,
        source: SocketAddr,
        target: SocketAddr,
        dscp: u8,
    ) -> Result<()> {
        let flow = self.flow(source, target, Some(dscp));
        let (mut upstream, close) = timeout(TIMEOUT, self.handler.open_tcp(flow))
                .await
                .context("TCP connect timeout")??;
        let buf_size = self.relay_buffer_size;
        close
            .run_until_cancelled(copy_bidirectional_with_sizes(
                &mut client,
                &mut upstream,
                buf_size,
                buf_size,
            ))
            .await
            .transpose()?;
        Ok(())
    }

    #[cfg(any(target_os = "linux", target_os = "android"))]
    pub(crate) async fn tcp_direct(
        &self,
        _slot: OwnedSemaphorePermit,
        client: tokio::net::TcpStream,
        source: SocketAddr,
        target: SocketAddr,
        dscp: Option<u8>,
    ) -> Result<()> {
        calibox_transport::Tagged::accepted(&self.handler, &client)
            .relay_tcp(
                client,
                self.flow(source, target, dscp),
                calibox_transport::TcpReply::default(),
            )
            .await
    }

    #[cfg(any(target_os = "linux", target_os = "android"))]
    pub(super) fn udp_with_key<K>(
        &self,
        sessions: &mut calibox_transport::udp::Sessions<K>,
        key: K,
        source: SocketAddr,
        target: SocketAddr,
        dscp: Option<u8>,
        data: Vec<u8>,
    ) where
        K: Clone + Eq + std::hash::Hash + Send + 'static,
    {
        sessions.send(key, &self.handler, self.flow(source, target, dscp), data);
    }

    fn udp(
        &self,
        sessions: &mut calibox_transport::udp::Sessions<Endpoints>,
        source: SocketAddr,
        target: SocketAddr,
        dscp: Option<u8>,
        data: Vec<u8>,
    ) {
        sessions.send(
            Endpoints { source, target },
            &self.handler,
            self.flow(source, target, dscp),
            data,
        );
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn icmp_forward(
        &self,
        reply_tx: &mpsc::Sender<Vec<u8>>,
        source: std::net::IpAddr,
        target: std::net::IpAddr,
        id: u16,
        seq: u16,
        payload: Vec<u8>,
        mode: IcmpTargetMode,
    ) {
        let Ok(permit) = self.icmp_slots.clone().try_acquire_owned() else {
            debug!("dropping inbound TUN ICMP echo: inflight queue full");
            return;
        };
        let handler = self.handler.clone();
        let inbound = self.inbound.clone();
        let reply_tx = reply_tx.clone();
        tokio::spawn(async move {
            let _permit = permit;
            let req = IcmpEchoRequest {
                inbound,
                source,
                target,
                id,
                seq,
                payload,
                mode,
            };
            match handler.ping_icmp(req).await {
                Ok(rep) => {
                    if let Some(pkt) = icmp::build_echo_reply(
                        source,
                        target,
                        rep.id,
                        rep.seq,
                        rep.ttl,
                        &rep.payload,
                    ) {
                        let _ = reply_tx.send(pkt).await;
                    }
                }
                Err(error) => {
                    debug!(%error, %target, "TUN ICMP forward failed");
                }
            }
        });
    }
}

fn packet_builder(
    source: SocketAddr,
    target: SocketAddr,
) -> Result<etherparse::PacketBuilderStep<etherparse::IpHeaders>> {
    Ok(match (source, target) {
        (SocketAddr::V4(from), SocketAddr::V4(to)) => {
            PacketBuilder::ipv4(from.ip().octets(), to.ip().octets(), 64)
        }
        (SocketAddr::V6(from), SocketAddr::V6(to)) => {
            PacketBuilder::ipv6(from.ip().octets(), to.ip().octets(), 64)
        }
        _ => bail!("mixed IP families"),
    })
}

fn udp_packet(source: SocketAddr, target: SocketAddr, reply: &[u8]) -> Result<Vec<u8>> {
    let builder = packet_builder(source, target)?.udp(source.port(), target.port());
    ensure!(
        builder.size(reply.len()) <= u16::MAX as usize,
        "UDP reply too large"
    );
    let mut packet = Vec::with_capacity(builder.size(reply.len()));
    builder.write(&mut packet, reply)?;
    Ok(packet)
}

fn tcp_next_seq(segment: &TcpSlice<'_>) -> u32 {
    segment
        .sequence_number()
        .wrapping_add(segment.payload().len() as u32)
        .wrapping_add(u32::from(segment.syn()))
        .wrapping_add(u32::from(segment.fin()))
}

fn advance_seq(current: u32, candidate: u32) -> u32 {
    if (candidate.wrapping_sub(current) as i32) > 0 {
        candidate
    } else {
        current
    }
}

fn tcp_rst_packet(
    source: SocketAddr,
    target: SocketAddr,
    seq: u32,
    ack: Option<u32>,
) -> Result<Vec<u8>> {
    let builder = packet_builder(source, target)?;
    let tcp = builder.tcp(source.port(), target.port(), seq, 0).rst();
    let mut packet = Vec::with_capacity(64);
    match ack {
        Some(ack_num) => tcp.ack(ack_num).write(&mut packet, &[])?,
        None => tcp.write(&mut packet, &[])?,
    }
    Ok(packet)
}

struct TcpConnState {
    dscp: u8,
    pending_permit: Option<OwnedSemaphorePermit>,
    client_next_seq: u32,
    server_next_seq: Option<u32>,
    last_seen: Instant,
}

struct TcpConnGuard {
    endpoints: Endpoints,
    failed: bool,
    closed_tx: mpsc::UnboundedSender<(Endpoints, bool)>,
}

impl Drop for TcpConnGuard {
    fn drop(&mut self) {
        let _ = self.closed_tx.send((self.endpoints, self.failed));
    }
}

/// Runs the stack on any source of IP packets. Only the `smoltcp` stack works without a real
/// interface. Reads must be cancellation safe.
pub async fn run(
    device: impl PacketDevice,
    config: Config,
    inbound: String,
    handler: Arc<dyn Handler>,
) -> Result<()> {
    let dispatcher = Arc::new(
        Dispatcher::new(inbound, handler, config.max_tcp_sessions)
            .with_relay_buffer_size(config.relay_buffer_size)
            .with_icmp_concurrency(config.icmp_concurrency),
    );
    run_with_dispatcher(device, config, dispatcher).await
}

pub(crate) async fn run_with_dispatcher(
    device: impl PacketDevice,
    config: Config,
    dispatcher: Arc<Dispatcher>,
) -> Result<()> {
    run_with_mode(device, config, dispatcher, false).await
}

#[cfg(any(target_os = "linux", target_os = "android"))]
pub(crate) async fn run_inherited(
    device: impl PacketDevice,
    config: Config,
    inbound: String,
    handler: Arc<dyn Handler>,
) -> Result<()> {
    let dispatcher = Arc::new(
        Dispatcher::new(inbound, handler, config.max_tcp_sessions)
            .with_relay_buffer_size(config.relay_buffer_size)
            .with_icmp_concurrency(config.icmp_concurrency),
    );
    run_with_mode(device, config, dispatcher, true).await
}

async fn run_with_mode(
    device: impl PacketDevice,
    config: Config,
    dispatcher: Arc<Dispatcher>,
    inherited_fd: bool,
) -> Result<()> {
    if config.stack != Stack::Smoltcp {
        #[cfg(any(target_os = "linux", target_os = "android"))]
        return system::run(device, config, dispatcher, inherited_fd).await;
        #[cfg(not(any(target_os = "linux", target_os = "android")))]
        {
            let _ = inherited_fd;
            bail!("system and mixed stacks are supported only on Linux and Android");
        }
    }
    let _ = inherited_fd;
    let mtu = config.mtu;
    let tcp_buf = config.tcp_buffer_size.unwrap_or(SMOLTCP_TCP_BUFFER_SIZE);
    let (stack, runner, _, listener) = StackBuilder::default()
        .mtu(mtu.into())
        .enable_tcp(true)
        .tcp_recv_buffer_size(tcp_buf)
        .tcp_send_buffer_size(tcp_buf)
        .build()?;
    let (mut stack_tx, mut stack_rx) = StreamExt::split(stack);
    let runner = runner.context("missing TCP runner")?;
    let mut listener = listener.context("missing TCP listener")?;
    let mut tcp = JoinSet::new();
    let mut active_tcp: HashMap<Endpoints, TcpConnState> = HashMap::new();
    let (closed_tx, mut closed_rx) = mpsc::unbounded_channel::<(Endpoints, bool)>();
    let (icmp_tx, mut icmp_rx) = mpsc::channel::<Vec<u8>>(dispatcher.icmp_concurrency());
    let mut udp = calibox_transport::udp::Sessions::<Endpoints>::new(udp_session_limit(
        config.max_udp_sessions,
    ));
    if config.endpoint_independent_nat {
        udp.set_reply_peer(|key, peer| key.target = peer);
    }
    let mut reassembler = frag::Reassembler::default();
    let mut frag_tick = interval(Duration::from_secs(10));
    let mut buf = vec![0; usize::from(mtu).max(1500) + 64];
    let filters = IpFilters::with_non_broadcast();
    let mut pending_tcp: VecDeque<Vec<u8>> = VecDeque::new();
    let mut stack_needs_flush = false;

    // Poll the driver independently and decouple stack input from output so a
    // full stack input queue never blocks draining outbound packets or accepts.
    const MAX_PENDING_TCP: usize = 256;
    let pump = async {
        loop {
            let has_pending = !pending_tcp.is_empty();
            let packet = tokio::select! {
                _ = frag_tick.tick() => {
                    let now = Instant::now();
                    reassembler.expire(now);
                    active_tcp.retain(|_, state| {
                        state.pending_permit.is_none()
                            || now.saturating_duration_since(state.last_seen) < TIMEOUT
                    });
                    continue;
                }
                result = device.read_packet(&mut buf) => {
                    let n = result.context("read TUN packet")?;
                    ensure!(n != 0, "TUN device closed");
                    let Some(bytes) = defragment(&buf[..n], &mut reassembler) else {
                        continue;
                    };
                    match parse(&bytes, &filters, &config.forward_icmp) {
                        Some(Incoming::Tcp {
                            source,
                            target,
                            dscp,
                            segment,
                        }) => {
                            let endpoints = Endpoints { source, target };
                            let now = Instant::now();
                            let next_seq = tcp_next_seq(&segment);
                            if segment.syn() && !segment.ack() {
                                if let Some(state) = active_tcp.get_mut(&endpoints) {
                                    // Deduplicate SYN retransmissions: netstack-smoltcp allocates
                                    // a new socket on every SYN, so ignore duplicates for active
                                    // 4-tuples.
                                    state.last_seen = now;
                                    state.client_next_seq = next_seq;
                                    continue;
                                }
                                if pending_tcp.len() >= MAX_PENDING_TCP {
                                    debug!("dropping inbound TCP SYN: smoltcp queue full");
                                    continue;
                                }
                                let Some(permit) = dispatcher.reserve_tcp() else {
                                    continue;
                                };
                                active_tcp.insert(
                                    endpoints,
                                    TcpConnState {
                                        pending_permit: Some(permit),
                                        dscp,
                                        client_next_seq: next_seq,
                                        server_next_seq: None,
                                        last_seen: now,
                                    },
                                );
                                pending_tcp.push_back(bytes.into_owned());
                            } else {
                                if let Some(state) = active_tcp.get_mut(&endpoints) {
                                    state.last_seen = now;
                                    state.client_next_seq =
                                        advance_seq(state.client_next_seq, next_seq);
                                }
                                if pending_tcp.len() < MAX_PENDING_TCP {
                                    pending_tcp.push_back(bytes.into_owned());
                                } else {
                                    debug!("dropping inbound TCP packet: smoltcp queue full");
                                }
                            }
                        }
                        Some(Incoming::Udp { source, target, dscp, data }) => {
                            dispatcher.udp(&mut udp, source, target, Some(dscp), data.to_vec());
                        }
                        Some(Incoming::IcmpLocal { reply }) => {
                            if let Err(error) = write_fragmented(&device, reply, mtu).await {
                                debug!(%error, "TUN ICMP reply write failed");
                            }
                        }
                        Some(Incoming::IcmpForward {
                            source,
                            target,
                            id,
                            seq,
                            data,
                            mode,
                        }) => {
                            dispatcher.icmp_forward(
                                &icmp_tx,
                                source,
                                target,
                                id,
                                seq,
                                data.to_vec(),
                                mode,
                            );
                        }
                        _ => {}
                    }
                    continue;
                }
                res = poll_fn(|cx| {
                    if has_pending {
                        Pin::new(&mut stack_tx).poll_ready(cx)
                    } else {
                        Pin::new(&mut stack_tx).poll_flush(cx)
                    }
                }), if has_pending || stack_needs_flush => {
                    res.context("TCP stack input failed")?;
                    if let Some(pkt) = pending_tcp.pop_front() {
                        Pin::new(&mut stack_tx)
                            .start_send(pkt)
                            .context("TCP stack input failed")?;
                        stack_needs_flush = true;
                    } else {
                        stack_needs_flush = false;
                    }
                    continue;
                }
                connection = listener.next() => {
                    let (stream, source, target) = connection.context("TCP listener stopped")?;
                    let endpoints = Endpoints { source, target };
                    let slot = active_tcp
                        .get_mut(&endpoints)
                        .and_then(|state| state.pending_permit.take())
                        .or_else(|| dispatcher.reserve_tcp());
                    let Some(slot) = slot else {
                        if let Some(state) = active_tcp.remove(&endpoints) {
                            if let Ok(smol_rst) =
                                tcp_rst_packet(source, target, state.client_next_seq, None)
                            {
                                pending_tcp.push_front(smol_rst);
                            }
                            let srv_seq = state.server_next_seq.unwrap_or(0);
                            if let Ok(client_rst) = tcp_rst_packet(
                                target,
                                source,
                                srv_seq,
                                Some(state.client_next_seq),
                            ) && let Err(error) = write_fragmented(&device, client_rst, mtu).await
                            {
                                debug!(%error, "TUN TCP RST write failed");
                            }
                        }
                        continue;
                    };
                    let dscp = active_tcp.get(&endpoints).map_or(0, |state| state.dscp);
                    let dispatcher = dispatcher.clone();
                    let closed_tx = closed_tx.clone();
                    tcp.spawn(async move {
                        let mut guard = TcpConnGuard {
                            endpoints,
                            failed: true,
                            closed_tx,
                        };
                        let result = dispatcher.tcp(slot, stream, source, target, dscp).await;
                        guard.failed = result.is_err();
                        result
                    });
                    continue;
                }
                Some((endpoints, failed)) = closed_rx.recv() => {
                    if let Some(state) = active_tcp.remove(&endpoints)
                        && failed
                    {
                        // Abort the smoltcp socket immediately with a synthetic client->server
                        // RST so it transitions to Closed instead of lingering in FIN_WAIT for
                        // 7200s, and send a server->client RST to the local peer.
                        if let Ok(smol_rst) = tcp_rst_packet(
                            endpoints.source,
                            endpoints.target,
                            state.client_next_seq,
                            None,
                        ) {
                            pending_tcp.push_front(smol_rst);
                        }
                        let srv_seq = state.server_next_seq.unwrap_or(0);
                        if let Ok(client_rst) = tcp_rst_packet(
                            endpoints.target,
                            endpoints.source,
                            srv_seq,
                            Some(state.client_next_seq),
                        ) && let Err(error) = write_fragmented(&device, client_rst, mtu).await
                        {
                            debug!(%error, "TUN TCP RST write failed");
                        }
                    }
                    continue;
                }
                Some(result) = tcp.join_next() => {
                    // The Handler may include sensitive context in its errors.
                    match result {
                        Ok(Err(_)) => debug!("TUN TCP connection failed"),
                        Ok(Ok(())) => {}
                        Err(err) => tracing::warn!(%err, "TUN TCP task panicked"),
                    }
                    continue;
                }
                (pair, reply) = udp.recv() => {
                    let Ok(packet) = udp_packet(pair.target, pair.source, &reply) else { continue };
                    packet
                }
                Some(packet) = icmp_rx.recv() => packet,
                packet = stack_rx.next() => {
                    let packet = packet.context("TCP stack stopped")??;
                    if let Ok(ip) = IpSlice::from_slice(&packet)
                        && ip.payload().ip_number == IpNumber::TCP
                        && let Ok(seg) = TcpSlice::from_slice(ip.payload().payload)
                    {
                        let endpoints = Endpoints {
                            source: SocketAddr::new(ip.destination_addr(), seg.destination_port()),
                            target: SocketAddr::new(ip.source_addr(), seg.source_port()),
                        };
                        if let Some(state) = active_tcp.get_mut(&endpoints) {
                            let srv_next = tcp_next_seq(&seg);
                            state.server_next_seq = Some(match state.server_next_seq {
                                Some(cur) => advance_seq(cur, srv_next),
                                None => srv_next,
                            });
                        }
                    }
                    packet
                }
            };
            if let Err(error) = write_fragmented(&device, packet, mtu).await {
                debug!(%error, "TUN packet write failed");
            }
        }
    };
    tokio::select! {
        result = runner => {
            result.context("TCP runner failed")?;
            bail!("TCP runner stopped")
        }
        result = pump => result,
    }
}

async fn write(device: &impl PacketDevice, packet: &[u8]) -> Result<()> {
    let n = device
        .write_packet(packet)
        .await
        .context("write TUN packet")?;
    ensure!(n == packet.len(), "partial TUN packet write");
    Ok(())
}

async fn write_fragmented(device: &impl PacketDevice, packet: Vec<u8>, mtu: u16) -> Result<()> {
    if packet.len() <= usize::from(mtu) {
        return write(device, &packet).await;
    }
    for frag in frag::fragment_if_needed(packet, mtu)? {
        write(device, &frag).await?;
    }
    Ok(())
}
