use std::{
    borrow::Cow,
    io,
    net::{IpAddr, SocketAddr},
    sync::Arc,
    time::{Duration, Instant},
};

use crate::{Config, ForwardIcmp, Stack, icmp};
use anyhow::{Context, Result, bail, ensure};
use calibox_transport::{Flow, Handler, Origin, Target, icmp::IcmpEchoRequest};
use etherparse::{IpNumber, IpSlice, PacketBuilder, TcpSlice, UdpSlice};

pub(crate) mod frag;
#[cfg(any(target_os = "linux", target_os = "android", target_os = "windows"))]
mod nat;
mod passing;
#[cfg(any(target_os = "linux", target_os = "android", target_os = "windows"))]
mod system;
mod tcp;

#[cfg(target_os = "windows")]
pub(crate) use system::peer_ip_for_net;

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
mod passing_tests;
#[cfg(test)]
mod portable_tests;
#[cfg(test)]
use portable_tests::MemDevice;
#[cfg(all(test, unix))]
mod tests;

pub(crate) const DEFAULT_MTU: u16 = 1500;
pub(crate) const DEFAULT_MAX_TCP: usize = 8192;
pub(crate) const DEFAULT_MAX_UDP: usize = 2048;
/// Per-buffer size for smoltcp (2 buffers per TCP socket: rx + tx).
const SMOLTCP_TCP_BUFFER_SIZE: u32 = 64 * 1024;
const DEFAULT_RELAY_BUFFER_SIZE: usize = 64 * 1024;
const TIMEOUT: Duration = Duration::from_secs(30);
const MAX_PACKET_BATCH: usize = 64;

/// Each operation transfers exactly one raw IP packet, without a TUN PI header.
#[allow(async_fn_in_trait)]
pub trait PacketDevice {
    /// The packets stay on this computer, so TCP needs no congestion control and can confirm
    /// every packet at once.
    const LOCAL: bool = false;

    async fn read_packet(&self, buf: &mut [u8]) -> io::Result<usize>;
    async fn write_packet(&self, packet: &[u8]) -> io::Result<usize>;

    async fn read_packet_vec(&self, buf: &mut Vec<u8>) -> io::Result<usize> {
        self.read_packet(buf).await
    }

    fn try_read_packet_vec(&self, _buf: &mut Vec<u8>) -> io::Result<Option<usize>> {
        Ok(None)
    }

    fn try_write_packet(&self, _packet: &[u8]) -> io::Result<bool> {
        Ok(false)
    }
}

pub(crate) struct Dispatcher {
    inbound: String,
    user: Option<usize>,
    handler: Arc<dyn Handler>,
    tcp_slots: Arc<Semaphore>,
    icmp_slots: Arc<Semaphore>,
    icmp_limit: usize,
    tcp_limit: usize,
    relay_buffer_size: usize,
    last_overflow: std::sync::Mutex<Option<Instant>>,
    /// Whether packets may go through the tunnel of an outbound as they are.
    passes: bool,
}

pub(super) enum Incoming<'a> {
    Tcp {
        source: SocketAddr,
        target: SocketAddr,
        dscp: u8,
        ip: IpSlice<'a>,
        tcp_bytes: &'a [u8],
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
        dscp: u8,
        id: u16,
        seq: u16,
        data: &'a [u8],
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

#[inline]
pub(super) fn is_unicast_pair(src: IpAddr, dst: IpAddr) -> bool {
    let ok = |ip: IpAddr| match ip {
        IpAddr::V4(a) => !(a.is_broadcast() || a.is_multicast() || a.is_unspecified()),
        IpAddr::V6(a) => !(a.is_multicast() || a.is_unspecified()),
    };
    ok(src) && ok(dst)
}

fn parse<'a>(bytes: &'a [u8], forward_icmp: ForwardIcmp) -> Option<Incoming<'a>> {
    let ip = IpSlice::from_slice(bytes).ok()?;
    let source = ip.source_addr();
    let target = ip.destination_addr();
    if ip.is_fragmenting_payload() || !is_unicast_pair(source, target) {
        return None;
    }
    let dscp = match &ip {
        IpSlice::Ipv4(ip) => ip.header().dcp().value(),
        IpSlice::Ipv6(ip) => ip.header().traffic_class() >> 2,
    };
    let payload = ip.payload();
    let proto = payload.ip_number;
    let l4_bytes = payload.payload;
    match proto {
        IpNumber::TCP => {
            let segment = TcpSlice::from_slice(l4_bytes).ok()?;
            Some(Incoming::Tcp {
                source: SocketAddr::new(source, segment.source_port()),
                target: SocketAddr::new(target, segment.destination_port()),
                dscp,
                ip,
                tcp_bytes: l4_bytes,
                segment,
            })
        }
        // Parse datagrams directly to preserve zero-length UDP payloads.
        IpNumber::UDP => {
            let datagram = UdpSlice::from_slice(l4_bytes).ok()?;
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
                let reply = icmp::echo_reply(source, target, l4_bytes)?;
                Some(Incoming::IcmpLocal { reply })
            }
            ForwardIcmp::Route => {
                let (id, seq, data) = icmp::parse_echo_request(source.is_ipv4(), l4_bytes)?;
                Some(Incoming::IcmpForward {
                    source,
                    target,
                    dscp,
                    id,
                    seq,
                    data,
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
            user: None,
            handler,
            tcp_limit,
            icmp_limit: MAX_INFLIGHT_ICMP,
            relay_buffer_size: DEFAULT_RELAY_BUFFER_SIZE,
            tcp_slots: Arc::new(Semaphore::new(slots)),
            icmp_slots: Arc::new(Semaphore::new(MAX_INFLIGHT_ICMP)),
            last_overflow: Default::default(),
            passes: false,
        }
    }

    pub(crate) fn from_config(
        inbound: String,
        handler: Arc<dyn Handler>,
        config: &Config,
        passes: bool,
    ) -> Arc<Self> {
        let new = Self::new(inbound, handler, config.max_tcp_sessions);
        Arc::new(
            Self { passes, ..new }
                .with_user(config.user)
                .with_relay_buffer_size(config.relay_buffer_size)
                .with_icmp_concurrency(config.icmp_concurrency),
        )
    }

    pub(crate) fn with_relay_buffer_size(mut self, size: Option<usize>) -> Self {
        if let Some(size) = size {
            self.relay_buffer_size = size;
        }
        self
    }

    pub(crate) fn with_user(mut self, user: Option<usize>) -> Self {
        self.user = user;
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

    #[cfg(any(target_os = "linux", target_os = "android", target_os = "windows"))]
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
        Flow::new(
            Target::new(target.ip().to_string(), target.port()),
            Origin {
                ingress: calibox_transport::Ingress {
                    dscp,
                    ..Default::default()
                },
                ..Origin::new(self.inbound.clone(), source).user(self.user)
            },
        )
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

    #[cfg(target_os = "windows")]
    pub(crate) async fn tcp_direct(
        &self,
        _slot: OwnedSemaphorePermit,
        mut client: tokio::net::TcpStream,
        source: SocketAddr,
        target: SocketAddr,
        dscp: Option<u8>,
    ) -> Result<()> {
        let handler = calibox_transport::Tagged::accepted(&self.handler, &client);
        let (mut upstream, close) =
            timeout(TIMEOUT, handler.open_tcp(self.flow(source, target, dscp)))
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

    #[cfg(any(target_os = "linux", target_os = "android", target_os = "windows"))]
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
        dscp: u8,
        id: u16,
        seq: u16,
        payload: Vec<u8>,
    ) {
        let Ok(permit) = self.icmp_slots.clone().try_acquire_owned() else {
            debug!("dropping inbound TUN ICMP echo: inflight queue full");
            return;
        };
        let handler = self.handler.clone();
        let flow = self.flow(
            SocketAddr::new(source, 0),
            SocketAddr::new(target, 0),
            Some(dscp),
        );
        let reply_tx = reply_tx.clone();
        tokio::spawn(async move {
            let _permit = permit;
            let echo = IcmpEchoRequest {
                id,
                seq,
                payload,
                ipv6: target.is_ipv6(),
            };
            match handler.ping_icmp(flow, echo).await {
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

/// Runs the stack on any source of IP packets. Only the `smoltcp` stack works without a real
/// interface. Reads must be cancellation safe. Every connection ends here.
pub async fn run(
    device: impl PacketDevice,
    config: Config,
    inbound: String,
    handler: Arc<dyn Handler>,
) -> Result<()> {
    let dispatcher = Dispatcher::from_config(inbound, handler, &config, false);
    run_tun(device, config, dispatcher, false, None).await
}

pub(crate) async fn run_tun(
    device: impl PacketDevice,
    config: Config,
    dispatcher: Arc<Dispatcher>,
    inherited_fd: bool,
    win_if_index: Option<u32>,
) -> Result<()> {
    let clock = tcp::Clock::Monotonic;
    run_inner(
        device,
        config,
        dispatcher,
        inherited_fd,
        win_if_index,
        clock,
        None,
    )
    .await
}

#[cfg(test)]
async fn run_with_mode<D: PacketDevice>(
    device: D,
    config: Config,
    dispatcher: Arc<Dispatcher>,
    inherited_fd: bool,
    clock: tcp::Clock,
    wake_rx: Option<tokio::sync::watch::Receiver<u64>>,
) -> Result<()> {
    run_inner(
        device,
        config,
        dispatcher,
        inherited_fd,
        None,
        clock,
        wake_rx,
    )
    .await
}

async fn run_inner<D: PacketDevice>(
    device: D,
    config: Config,
    dispatcher: Arc<Dispatcher>,
    inherited_fd: bool,
    win_if_index: Option<u32>,
    clock: tcp::Clock,
    wake_rx: Option<tokio::sync::watch::Receiver<u64>>,
) -> Result<()> {
    if config.stack != Stack::Smoltcp {
        #[cfg(any(target_os = "linux", target_os = "android"))]
        {
            let _ = (win_if_index, clock, wake_rx);
            return system::run(
                device,
                config,
                dispatcher,
                system::SystemMode::Linux { inherited_fd },
            )
            .await;
        }
        #[cfg(target_os = "windows")]
        {
            let _ = (inherited_fd, clock, wake_rx);
            return system::run(
                device,
                config,
                dispatcher,
                system::SystemMode::Windows {
                    if_index: win_if_index,
                },
            )
            .await;
        }
        #[cfg(not(any(target_os = "linux", target_os = "android", target_os = "windows")))]
        {
            let _ = (inherited_fd, win_if_index, clock, wake_rx);
            bail!("system and mixed stacks are supported only on Linux, Android, and Windows");
        }
    }
    let _ = (inherited_fd, win_if_index);
    let mut wake_rx = wake_rx;
    let mtu = config.mtu;
    let tcp_buf = config.tcp_buffer_size.unwrap_or(SMOLTCP_TCP_BUFFER_SIZE);
    let checksum_fn = config
        .checksum_fn
        .unwrap_or_else(|| crate::checksum::select_checksum_fn(true));
    let tcp_stack = Arc::new(tcp::TcpStack::new_with_clock(
        mtu,
        tcp_buf,
        checksum_fn,
        D::LOCAL,
        clock,
    ));
    let mut tcp = JoinSet::new();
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
    let mut egress_batch: Vec<Vec<u8>> = Vec::with_capacity(MAX_PACKET_BATCH);
    let mut passing = passing::Passing::new(dispatcher.clone());

    loop {
        let next_tcp_delay = tcp_stack.poll_egress(&mut egress_batch);
        for packet in egress_batch.drain(..) {
            if let Err(error) = write_fragmented(&device, packet, mtu).await {
                debug!(%error, "TUN packet write failed");
            }
        }

        tokio::select! {
            _ = frag_tick.tick() => {
                reassembler.expire(Instant::now());
            }
            () = tcp_stack.work() => {}
            _ = async {
                match &mut wake_rx {
                    Some(rx) => {
                        let _ = rx.changed().await;
                    }
                    None => std::future::pending().await,
                }
            } => {}
            () = async {
                match next_tcp_delay {
                    Some(d) if d.is_zero() => tokio::task::yield_now().await,
                    Some(d) => tokio::time::sleep(d).await,
                    None => std::future::pending().await,
                }
            } => {}
            result = device.read_packet_vec(&mut buf) => {
                let mut n = result.context("read TUN packet")?;
                let mut processed = 0usize;
                loop {
                    ensure!(n != 0, "TUN device closed");
                    handle_inbound_packet(
                        &buf[..n],
                        config.forward_icmp,
                        &mut reassembler,
                        &mut passing,
                        &tcp_stack,
                        &dispatcher,
                        &mut tcp,
                        &mut udp,
                        &icmp_tx,
                        &mut egress_batch,
                    );
                    processed += 1;
                    if processed >= MAX_PACKET_BATCH {
                        break;
                    }
                    match device.try_read_packet_vec(&mut buf).context("read TUN packet")? {
                        Some(next_n) => n = next_n,
                        None => break,
                    }
                }
            }
            event = passing.next() => match event {
                passing::Event::Write(packet) => egress_batch.push(packet),
                passing::Event::Stack(packet) => handle_inbound_packet(
                    &packet,
                    config.forward_icmp,
                    &mut reassembler,
                    &mut passing,
                    &tcp_stack,
                    &dispatcher,
                    &mut tcp,
                    &mut udp,
                    &icmp_tx,
                    &mut egress_batch,
                ),
            },
            Some(result) = tcp.join_next() => {
                match result {
                    Ok(Err(_)) => debug!("TUN TCP connection failed"),
                    Ok(Ok(())) => {}
                    Err(err) => tracing::warn!(%err, "TUN TCP task panicked"),
                }
            }
            (pair, reply) = udp.recv() => {
                if let Ok(packet) = udp_packet(pair.target, pair.source, &reply) {
                    egress_batch.push(packet);
                }
            }
            Some(packet) = icmp_rx.recv() => {
                egress_batch.push(packet);
                while egress_batch.len() < MAX_PACKET_BATCH
                    && let Ok(next_pkt) = icmp_rx.try_recv()
                {
                    egress_batch.push(next_pkt);
                }
            }
        }

        for packet in egress_batch.drain(..) {
            if let Err(error) = write_fragmented(&device, packet, mtu).await {
                debug!(%error, "TUN packet write failed");
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn handle_inbound_packet(
    raw: &[u8],
    forward_icmp: ForwardIcmp,
    reassembler: &mut frag::Reassembler,
    passing: &mut passing::Passing,
    tcp_stack: &Arc<tcp::TcpStack>,
    dispatcher: &Arc<Dispatcher>,
    tcp_tasks: &mut JoinSet<Result<()>>,
    udp: &mut calibox_transport::udp::Sessions<Endpoints>,
    icmp_tx: &mpsc::Sender<Vec<u8>>,
    egress_batch: &mut Vec<Vec<u8>>,
) {
    let Some(bytes) = defragment(raw, reassembler) else {
        return;
    };
    if passing.take(&bytes) {
        return;
    }
    match parse(&bytes, forward_icmp) {
        Some(Incoming::Tcp {
            source,
            target,
            dscp,
            ip,
            tcp_bytes,
            segment,
        }) => {
            if !tcp::verify_tcp_checksums(&ip, tcp_bytes, tcp_stack.checksum_fn()) {
                return;
            }
            let is_pure_syn = segment.syn() && !segment.ack();
            let is_rst = segment.rst();
            if let Some(accepted) = tcp_stack.ingest(
                source,
                target,
                dscp,
                is_pure_syn,
                is_rst,
                &bytes,
                dispatcher,
            ) {
                let dispatcher = dispatcher.clone();
                tcp_tasks.spawn(async move {
                    dispatcher
                        .tcp(
                            accepted.permit,
                            accepted.stream,
                            accepted.source,
                            accepted.target,
                            accepted.dscp,
                        )
                        .await
                });
            }
        }
        Some(Incoming::Udp {
            source,
            target,
            dscp,
            data,
        }) => {
            dispatcher.udp(udp, source, target, Some(dscp), data.to_vec());
        }
        Some(Incoming::IcmpLocal { reply }) => {
            egress_batch.push(reply);
        }
        Some(Incoming::IcmpForward {
            source,
            target,
            dscp,
            id,
            seq,
            data,
        }) => {
            dispatcher.icmp_forward(icmp_tx, source, target, dscp, id, seq, data.to_vec());
        }
        None => {}
    }
}

async fn write(device: &impl PacketDevice, packet: &[u8]) -> Result<()> {
    if device
        .try_write_packet(packet)
        .context("write TUN packet")?
    {
        return Ok(());
    }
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

#[cfg(any(target_os = "linux", target_os = "android", target_os = "windows"))]
async fn write_slice(device: &impl PacketDevice, packet: &[u8], mtu: u16) -> Result<()> {
    if packet.len() <= usize::from(mtu) {
        return write(device, packet).await;
    }
    for frag in frag::fragment_if_needed(packet.to_vec(), mtu)? {
        write(device, &frag).await?;
    }
    Ok(())
}
