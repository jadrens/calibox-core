use std::{
    borrow::Cow,
    io,
    net::SocketAddr,
    sync::Arc,
    time::{Duration, Instant},
};

use crate::{Config, Stack};
use anyhow::{Context, Result, bail, ensure};
use calibox_transport::{Flow, Handler};
use etherparse::{IpNumber, IpSlice, PacketBuilder, TcpSlice, UdpSlice};
use futures_util::{SinkExt, StreamExt};
use netstack_smoltcp::{IpFilters, StackBuilder};

pub(crate) mod frag;
mod icmp;
#[cfg(target_os = "linux")]
mod nat;
#[cfg(target_os = "linux")]
mod system;

#[derive(Clone, Copy, Debug, Hash, Eq, PartialEq)]
struct Endpoints {
    pub source: SocketAddr,
    pub target: SocketAddr,
}

use tokio::{
    io::copy_bidirectional,
    sync::{OwnedSemaphorePermit, Semaphore},
    task::JoinSet,
    time::{interval, timeout},
};
use tracing::debug;

#[cfg(test)]
mod tests;

pub(crate) const DEFAULT_MTU: u16 = 1500;
pub(crate) const DEFAULT_MAX_TCP: usize = 8192;
pub(crate) const DEFAULT_MAX_UDP: usize = 2048;
const TIMEOUT: Duration = Duration::from_secs(30);

/// Each operation transfers exactly one raw IP packet, without a TUN PI header.
pub(crate) trait PacketDevice {
    async fn read_packet(&self, buf: &mut [u8]) -> io::Result<usize>;
    async fn write_packet(&self, packet: &[u8]) -> io::Result<usize>;
}

pub(crate) struct Dispatcher {
    inbound: String,
    handler: Arc<dyn Handler>,
    tcp_slots: Arc<Semaphore>,
    tcp_limit: usize,
    last_overflow: std::sync::Mutex<Option<Instant>>,
}

enum Incoming<'a> {
    Tcp {
        #[cfg(target_os = "linux")]
        source: SocketAddr,
        #[cfg(target_os = "linux")]
        target: SocketAddr,
        segment: TcpSlice<'a>,
    },
    Udp {
        source: SocketAddr,
        target: SocketAddr,
        data: &'a [u8],
    },
    Icmp {
        reply: Vec<u8>,
    },
}

fn defragment<'a>(
    bytes: &'a [u8],
    reassembler: &mut frag::Reassembler,
    now: Instant,
) -> Option<Cow<'a, [u8]>> {
    let ip = IpSlice::from_slice(bytes).ok()?;
    if ip.is_fragmenting_payload() {
        reassembler.push(bytes, now).map(Cow::Owned)
    } else {
        Some(Cow::Borrowed(bytes))
    }
}

fn parse<'a>(bytes: &'a [u8], filters: &IpFilters<'_>, enable_icmp: bool) -> Option<Incoming<'a>> {
    let ip = IpSlice::from_slice(bytes).ok()?;
    let source = ip.source_addr();
    let target = ip.destination_addr();
    if ip.is_fragmenting_payload() || !filters.is_allowed(&source, &target) {
        return None;
    }
    let payload = ip.payload();
    match payload.ip_number {
        IpNumber::TCP => {
            let segment = TcpSlice::from_slice(payload.payload).ok()?;
            Some(Incoming::Tcp {
                #[cfg(target_os = "linux")]
                source: SocketAddr::new(source, segment.source_port()),
                #[cfg(target_os = "linux")]
                target: SocketAddr::new(target, segment.destination_port()),
                segment,
            })
        }
        // Parse datagrams directly to preserve zero-length UDP payloads.
        IpNumber::UDP => {
            let datagram = UdpSlice::from_slice(payload.payload).ok()?;
            Some(Incoming::Udp {
                source: SocketAddr::new(source, datagram.source_port()),
                target: SocketAddr::new(target, datagram.destination_port()),
                data: datagram.payload(),
            })
        }
        IpNumber::ICMP | IpNumber::IPV6_ICMP if enable_icmp => {
            let reply = icmp::echo_reply(source, target, payload.payload)?;
            Some(Incoming::Icmp { reply })
        }
        _ => None,
    }
}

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
            tcp_slots: Arc::new(Semaphore::new(slots)),
            last_overflow: Default::default(),
        }
    }

    fn tcp_available(&self) -> bool {
        if self.tcp_slots.available_permits() > 0 {
            return true;
        }
        self.report_overflow();
        false
    }

    fn report_overflow(&self) {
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

    fn flow(&self, source: SocketAddr, target: SocketAddr) -> Flow {
        Flow {
            user: None,
            inbound: self.inbound.clone(),
            source,
            host: target.ip().to_string(),
            port: target.port(),
        }
    }

    pub(crate) async fn tcp(
        &self,
        _slot: OwnedSemaphorePermit,
        mut client: impl calibox_transport::Io,
        source: SocketAddr,
        target: SocketAddr,
    ) -> Result<()> {
        let (mut upstream, close) =
            timeout(TIMEOUT, self.handler.open_tcp(self.flow(source, target)))
                .await
                .context("TCP connect timeout")??;
        close
            .run_until_cancelled(copy_bidirectional(&mut client, &mut upstream))
            .await
            .transpose()?;
        Ok(())
    }

    #[cfg(target_os = "linux")]
    pub(crate) async fn tcp_direct(
        &self,
        _slot: OwnedSemaphorePermit,
        client: tokio::net::TcpStream,
        source: SocketAddr,
        target: SocketAddr,
    ) -> Result<()> {
        self.handler
            .relay_tcp(
                client,
                self.flow(source, target),
                calibox_transport::TcpReply::default(),
            )
            .await
    }

    fn udp(
        &self,
        sessions: &mut calibox_transport::udp::Sessions<Endpoints>,
        source: SocketAddr,
        target: SocketAddr,
        data: Vec<u8>,
    ) {
        sessions.send(
            Endpoints { source, target },
            &self.handler,
            self.flow(source, target),
            data,
        );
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

pub(crate) async fn run(
    device: impl PacketDevice,
    config: Config,
    inbound: String,
    handler: Arc<dyn Handler>,
) -> Result<()> {
    let dispatcher = Arc::new(Dispatcher::new(inbound, handler, config.max_tcp_sessions));
    run_with_dispatcher(device, config, dispatcher).await
}

pub(crate) async fn run_with_dispatcher(
    device: impl PacketDevice,
    config: Config,
    dispatcher: Arc<Dispatcher>,
) -> Result<()> {
    if config.stack != Stack::Smoltcp {
        #[cfg(target_os = "linux")]
        return system::run(device, config, dispatcher).await;
        #[cfg(not(target_os = "linux"))]
        bail!("system and mixed stacks are supported only on Linux");
    }
    let mtu = config.mtu;
    let (mut stack, runner, _, listener) = StackBuilder::default()
        .mtu(mtu.into())
        .enable_tcp(true)
        .tcp_recv_buffer_size(64 * 1024)
        .tcp_send_buffer_size(64 * 1024)
        .build()?;
    let runner = runner.context("missing TCP runner")?;
    let mut listener = listener.context("missing TCP listener")?;
    let mut tcp = JoinSet::new();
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

    // Poll the driver independently so a full stack input queue can always drain.
    let pump = async {
        loop {
            let packet = tokio::select! {
                _ = frag_tick.tick() => {
                    reassembler.expire(Instant::now());
                    continue;
                }
                result = device.read_packet(&mut buf) => {
                    let n = result.context("read TUN packet")?;
                    ensure!(n != 0, "TUN device closed");
                    let Some(bytes) = defragment(&buf[..n], &mut reassembler, Instant::now()) else {
                        continue;
                    };
                    match parse(&bytes, &filters, config.icmp) {
                        Some(Incoming::Tcp { segment, .. })
                            if !segment.syn()
                                || segment.ack()
                                || dispatcher.tcp_available() =>
                        {
                            stack.send(bytes.into_owned()).await?;
                        }
                        Some(Incoming::Udp { source, target, data }) => {
                            dispatcher.udp(&mut udp, source, target, data.to_vec());
                        }
                        Some(Incoming::Icmp { reply }) => {
                            write_fragmented(&device, reply, mtu).await?;
                        }
                        _ => {}
                    }
                    continue;
                }
                connection = listener.next() => {
                    let (stream, source, target) = connection.context("TCP listener stopped")?;
                    if let Some(slot) = dispatcher.reserve_tcp() {
                        let dispatcher = dispatcher.clone();
                        tcp.spawn(async move { dispatcher.tcp(slot, stream, source, target).await });
                    }
                    continue;
                }
                Some(result) = tcp.join_next() => {
                    // The Handler may include sensitive context in its errors.
                    if result?.is_err() {
                        debug!("TUN TCP connection failed");
                    }
                    continue;
                }
                (pair, reply) = udp.recv() => {
                    let Ok(packet) = udp_packet(pair.target, pair.source, &reply) else { continue };
                    packet
                }
                packet = stack.next() => packet.context("TCP stack stopped")??,
            };
            write_fragmented(&device, packet, mtu).await?;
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
