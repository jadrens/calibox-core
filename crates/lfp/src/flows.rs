//! Which packets of a client the kernel forwards, and which have to become connections first.
use crate::MTU;
use calibox_transport::{Deliver, Flow, Handler, Origin, PacketCount, PacketFlow, Path};
use calibox_wireguard::nat::{self, ICMP, ICMPV6, Side, TCP, UDP};
use parking_lot::Mutex;
use std::{
    collections::HashMap,
    future::poll_fn,
    io,
    net::{IpAddr, SocketAddr},
    sync::{Arc, Weak},
    time::{Duration, Instant},
};
use tokio::{
    sync::mpsc::{self, Receiver, Sender},
    task::AbortHandle,
};

/// The rules are asked again for a flow that was silent for so long.
const IDLE: Duration = Duration::from_secs(120);
const MAX_KNOWN: usize = 8192;
/// Packets that wait for the stack.
const QUEUE: usize = 512;
/// A connection that passes through a tunnel may be silent for so long, as RFC 5382 asks.
const SILENT: Duration = Duration::from_secs(2 * 60 * 60 + 4 * 60);
/// The same, once one side has closed it.
const CLOSING: Duration = Duration::from_secs(4 * 60);
const RESET: Duration = Duration::from_secs(10);
const SWEEP: Duration = Duration::from_secs(10);
const FIN: u8 = 1;
const SYN: u8 = 2;
const RST: u8 = 4;
const ACK: u8 = 16;

/// The sizes for connections that the kernel does not forward.
#[derive(Clone, Copy)]
pub struct Buffers {
    pub tcp: u32,
    pub relay: usize,
}

/// Where the connections of an inbound go.
#[derive(Clone)]
pub(crate) struct Ingress {
    pub(crate) inbound: String,
    pub(crate) handler: Arc<dyn Handler>,
    pub(crate) buffers: Buffers,
}

/// The protocol, the port of the client or the number of the ping, and the target.
type Key = (u8, u16, SocketAddr);

/// What happens to a packet.
#[derive(Clone)]
pub(crate) enum Way {
    /// With the count, if there is one.
    Kernel(Option<Arc<Passage>>),
    /// It becomes part of a connection.
    Stack,
    Tunnel(Arc<Passage>),
}

struct Known {
    way: Way,
    /// The number of the packet that opened a TCP connection.
    syn: Option<u32>,
    used: Instant,
}

enum Passing {
    /// With the packet that opens the connection.
    Opening(Vec<u8>),
    Open(Box<dyn PacketFlow>),
    Counted(Box<dyn PacketCount>),
    /// Silent for too long.
    Expired,
    Closed,
}

/// A flow whose packets stay as they are: they go through the tunnel of an outbound, or the
/// kernel forwards them and they are only counted.
pub(crate) struct Passage {
    passing: Mutex<Passing>,
    /// When the connection is forgotten.
    ends: Mutex<Instant>,
    limit: Mutex<Duration>,
}

impl Passage {
    fn new(passing: Passing, limit: Duration) -> Arc<Self> {
        Arc::new(Self {
            passing: Mutex::new(passing),
            ends: Mutex::new(Instant::now() + limit),
            limit: Mutex::new(limit),
        })
    }

    fn count(count: Box<dyn PacketCount>, protocol: u8) -> Arc<Self> {
        let limit = if protocol == TCP { SILENT } else { IDLE };
        let passage = Self::new(Passing::Counted(count), limit);
        tokio::spawn(Self::expire(Arc::downgrade(&passage)));
        passage
    }

    async fn expire(passage: Weak<Self>) {
        loop {
            tokio::time::sleep(SWEEP).await;
            let Some(passage) = passage.upgrade() else {
                return;
            };
            if passage.is_over() {
                return;
            }
            if *passage.ends.lock() < Instant::now() {
                *passage.passing.lock() = Passing::Expired;
                return;
            }
        }
    }

    fn open(handler: Arc<dyn Handler>, flow: Flow, syn: Vec<u8>, deliver: Deliver) -> Arc<Self> {
        let passage = Self::new(Passing::Opening(syn), SILENT);
        let weak = Arc::downgrade(&passage);
        let seen = weak.clone();
        let deliver: Deliver = Arc::new(move |packet: Vec<u8>| {
            if let Some(passage) = seen.upgrade() {
                passage.saw(&packet);
                deliver(packet);
            }
        });
        tokio::spawn(async move {
            let opened = handler.open_packets(flow, deliver).await;
            let Some(passage) = weak.upgrade() else {
                return;
            };
            let next = match opened {
                Ok(Some(flow)) => Passing::Open(flow),
                // The client sends its packet again, and then the stack answers.
                Ok(None) => Passing::Closed,
                Err(error) => {
                    tracing::debug!(%error, "no tunnel for a connection");
                    Passing::Closed
                }
            };
            let before = std::mem::replace(&mut *passage.passing.lock(), next);
            if let Passing::Opening(syn) = before {
                passage.send(&syn);
            }
            drop(passage);
            Self::expire(weak).await;
        });
        passage
    }

    fn saw(&self, packet: &[u8]) {
        let mut limit = self.limit.lock();
        if let Some((TCP, start)) = nat::transport(packet)
            && let Some(flags) = packet.get(start + 13)
        {
            if flags & RST != 0 {
                *limit = RESET;
            } else if flags & FIN != 0 {
                *limit = CLOSING.min(*limit);
            }
        }
        *self.ends.lock() = Instant::now() + *limit;
    }

    /// Returns `false` if the connection is gone.
    pub(crate) fn send(&self, packet: &[u8]) -> bool {
        let mut passing = self.passing.lock();
        match &*passing {
            Passing::Opening(_) => true,
            Passing::Open(flow) => {
                self.saw(packet);
                let sent = flow.send(packet.to_vec());
                if !sent {
                    *passing = Passing::Closed;
                }
                sent
            }
            Passing::Counted(count) => {
                self.saw(packet);
                let goes_on = count.upload(packet.len());
                if !goes_on {
                    *passing = Passing::Closed;
                }
                goes_on
            }
            Passing::Expired | Passing::Closed => false,
        }
    }

    /// Counts a packet from the kernel. Returns `false` if the flow was closed.
    pub(crate) fn received(&self, packet: &[u8]) -> bool {
        let mut passing = self.passing.lock();
        if let Passing::Counted(count) = &*passing {
            self.saw(packet);
            if !count.download(packet.len()) {
                *passing = Passing::Closed;
            }
        }
        !matches!(*passing, Passing::Closed)
    }

    fn is_over(&self) -> bool {
        matches!(*self.passing.lock(), Passing::Expired | Passing::Closed)
    }

    /// Whether the rules have to be asked again for the flow. A TCP connection that was closed on
    /// purpose stays closed.
    fn is_forgotten(&self, protocol: u8) -> bool {
        match *self.passing.lock() {
            Passing::Expired => true,
            Passing::Closed => protocol != TCP,
            _ => false,
        }
    }
}

/// The flows of one tunnel that are counted, for the packets that the kernel sends back.
#[derive(Default)]
pub(crate) struct Counts(Mutex<Counted>);

#[derive(Default)]
struct Counted {
    flows: HashMap<Key, Weak<Passage>>,
    /// The sender and the flow of the last fragmented packet.
    fragmented: Option<(IpAddr, Weak<Passage>)>,
    /// When to look for flows that are gone.
    limit: usize,
}

impl Counts {
    fn set(&self, key: Key, way: &Way) {
        let mut counted = self.0.lock();
        let Way::Kernel(Some(passage)) = way else {
            counted.flows.remove(&key);
            return;
        };
        if counted.flows.len() >= counted.limit {
            counted
                .flows
                .retain(|_, passage| passage.strong_count() > 0);
            counted.limit = (counted.flows.len() * 2).max(64);
        }
        counted.flows.insert(key, Arc::downgrade(passage));
    }

    /// Returns `false` if the packet belongs to a flow that was closed.
    pub(crate) fn received(&self, packet: &[u8]) -> bool {
        let Some(from) = nat::address(packet, Side::Source) else {
            return true;
        };
        let mut counted = self.0.lock();
        let found = match nat::transport(packet) {
            None => (counted.fragmented.as_ref())
                .filter(|(sender, _)| *sender == from)
                .map(|(_, passage)| passage.clone()),
            Some((protocol @ (TCP | UDP), start)) => {
                let Some([a, b, c, d]) = packet.get(start..).and_then(|p| p.first_chunk()) else {
                    return true;
                };
                let sender = SocketAddr::new(from, u16::from_be_bytes([*a, *b]));
                let key = (protocol, u16::from_be_bytes([*c, *d]), sender);
                let found = counted.flows.get(&key).cloned();
                if is_fragmented(packet) {
                    counted.fragmented = found.clone().map(|passage| (from, passage));
                }
                found
            }
            Some(_) => None,
        };
        drop(counted);
        let passage = found.and_then(|passage| passage.upgrade());
        passage.is_none_or(|passage| passage.received(packet))
    }
}

/// The flows of one tunnel.
pub(crate) struct Flows {
    ingress: Ingress,
    user: usize,
    deliver: Deliver,
    known: HashMap<Key, Known>,
    counts: Arc<Counts>,
    /// The way of the last fragmented packet, for the fragments that have no ports.
    fragmented: Option<(IpAddr, Way)>,
    stack: Option<Stack>,
}

struct Packet {
    network: &'static str,
    protocol: u8,
    /// The port of the client, or the number of a ping.
    port: u16,
    target_port: u16,
    /// The number of the packet, if it opens a TCP connection.
    syn: Option<u32>,
}

impl Packet {
    /// `None` if only the kernel can know what the packet belongs to, such as an ICMP error.
    fn read(packet: &[u8], protocol: u8, start: usize) -> Option<Self> {
        let number = |at: usize| {
            let bytes = packet.get(start + at..start + at + 2)?;
            Some(u16::from_be_bytes([bytes[0], bytes[1]]))
        };
        let (network, port, target_port) = match (protocol, packet.get(start)) {
            (TCP, _) => ("tcp", number(0)?, number(2)?),
            (UDP, _) => ("udp", number(0)?, number(2)?),
            (ICMP, Some(8)) | (ICMPV6, Some(128)) => ("icmp", number(4)?, 0),
            (ICMP | ICMPV6, _) => return None,
            _ => ("ip", 0, 0),
        };
        Some(Self {
            network,
            protocol,
            port,
            target_port,
            syn: if protocol == TCP && packet.get(start + 13)? & (SYN | ACK) == SYN {
                Some(u32::from(number(4)?) << 16 | u32::from(number(6)?))
            } else {
                None
            },
        })
    }
}

fn is_fragmented(packet: &[u8]) -> bool {
    match packet.first().map(|byte| byte >> 4) {
        Some(4) => packet.get(6).is_some_and(|flags| flags & 0x20 != 0),
        _ => packet.get(6) == Some(&44),
    }
}

impl Flows {
    /// `deliver` takes packets for the address of the tunnel.
    pub(crate) fn new(ingress: Ingress, user: usize, deliver: Deliver) -> Self {
        Self {
            ingress,
            user,
            deliver,
            known: HashMap::new(),
            counts: Arc::default(),
            fragmented: None,
            stack: None,
        }
    }

    pub(crate) fn counts(&self) -> Arc<Counts> {
        self.counts.clone()
    }

    /// `source` is the address that the server has given to the tunnel.
    pub(crate) async fn way(&mut self, packet: &[u8], source: IpAddr, target: IpAddr) -> Way {
        let Some((protocol, start)) = nat::transport(packet) else {
            return match &self.fragmented {
                Some((to, way)) if *to == target => way.clone(),
                _ => Way::Kernel(None),
            };
        };
        let way = match Packet::read(packet, protocol, start) {
            Some(first) => self.ask(&first, packet, source, target).await,
            None => Way::Kernel(None),
        };
        if is_fragmented(packet) {
            self.fragmented = Some((target, way.clone()));
        }
        way
    }

    async fn ask(&mut self, packet: &Packet, bytes: &[u8], source: IpAddr, to: IpAddr) -> Way {
        let target = SocketAddr::new(to, packet.target_port);
        let key = (packet.protocol, packet.port, target);
        if let Some(known) = self.known.get_mut(&key)
            && (packet.syn.is_none() || packet.syn == known.syn)
            && (packet.protocol == TCP || known.used.elapsed() < IDLE)
            && !matches!(&known.way, Way::Kernel(Some(count)) if count.is_forgotten(packet.protocol))
        {
            known.used = Instant::now();
            return known.way.clone();
        }
        let port = if packet.network == "icmp" {
            0
        } else {
            packet.port
        };
        let origin = Origin::new(self.ingress.inbound.clone(), SocketAddr::new(source, port));
        let flow = Flow::new(target, origin.user(self.user));
        let handler = &self.ingress.handler;
        let way = match handler.path(&flow, packet.network).await {
            Path::Kernel => match handler.count_packets(flow, packet.network).await {
                Ok(count) => Way::Kernel(count.map(|count| Passage::count(count, packet.protocol))),
                // It fails there again, and then the client hears of it.
                Err(error) => {
                    tracing::debug!(%error, "cannot count a flow");
                    Way::Stack
                }
            },
            Path::Tunnel if packet.syn.is_some() => {
                let deliver = self.deliver.clone();
                let passage = Passage::open(handler.clone(), flow, bytes.to_vec(), deliver);
                Way::Tunnel(passage)
            }
            // In the middle of a connection it is too late for a tunnel. The stack refuses it.
            Path::Tunnel | Path::Handler => Way::Stack,
        };
        if self.known.len() >= MAX_KNOWN {
            // Asking again costs time, but does no harm. Only open connections have to stay.
            let is_open = |known: &Known| match &known.way {
                Way::Tunnel(passage) | Way::Kernel(Some(passage)) => !passage.is_over(),
                _ => false,
            };
            self.known
                .retain(|_, known| is_open(known) || known.used.elapsed() < IDLE);
            if self.known.len() >= MAX_KNOWN {
                self.known.retain(|_, known| is_open(known));
            }
        }
        self.counts.set(key, &way);
        let known = Known {
            way: way.clone(),
            syn: packet.syn,
            used: Instant::now(),
        };
        self.known.insert(key, known);
        way
    }

    /// Gives a packet to the stack, which turns it into connections.
    pub(crate) fn receive(&mut self, packet: Vec<u8>) {
        if self
            .stack
            .as_ref()
            .is_none_or(|stack| stack.packets.is_closed())
        {
            self.stack = Some(Stack::start(&self.ingress, self.user, &self.deliver));
        }
        if let Some(stack) = &self.stack {
            let _ = stack.packets.try_send(packet);
        }
    }
}

struct Stack {
    packets: Sender<Vec<u8>>,
    task: AbortHandle,
}

impl Stack {
    fn start(ingress: &Ingress, user: usize, deliver: &Deliver) -> Self {
        let (packets, received) = mpsc::channel(QUEUE);
        let device = Device {
            packets: Mutex::new(received),
            deliver: deliver.clone(),
        };
        let config = calibox_tun::Config {
            stack: calibox_tun::Stack::Smoltcp,
            mtu: MTU,
            forward_icmp: calibox_tun::ForwardIcmp::Route,
            tcp_buffer_size: Some(ingress.buffers.tcp),
            relay_buffer_size: Some(ingress.buffers.relay),
            user: Some(user),
            ..Default::default()
        };
        let (inbound, handler) = (ingress.inbound.clone(), ingress.handler.clone());
        let task = tokio::spawn(async move {
            if let Err(error) = calibox_tun::run_device(device, config, inbound, handler).await {
                tracing::debug!(%error, "the stack of an lfp tunnel stopped");
            }
        });
        Self {
            packets,
            task: task.abort_handle(),
        }
    }
}

impl Drop for Stack {
    fn drop(&mut self) {
        self.task.abort();
    }
}

struct Device {
    packets: Mutex<Receiver<Vec<u8>>>,
    deliver: Deliver,
}

fn copy(packet: &[u8], out: &mut [u8]) -> io::Result<usize> {
    let out = out.get_mut(..packet.len());
    out.ok_or(io::ErrorKind::InvalidData)?
        .copy_from_slice(packet);
    Ok(packet.len())
}

impl calibox_tun::PacketDevice for Device {
    async fn read_packet(&self, out: &mut [u8]) -> io::Result<usize> {
        loop {
            match poll_fn(|cx| self.packets.lock().poll_recv(cx)).await {
                Some(packet) if packet.len() <= out.len() => return copy(&packet, out),
                Some(_) => {}
                None => return Ok(0),
            }
        }
    }

    fn try_read_packet_vec(&self, out: &mut Vec<u8>) -> io::Result<Option<usize>> {
        match self.packets.lock().try_recv() {
            Ok(packet) if packet.len() <= out.len() => copy(&packet, out).map(Some),
            _ => Ok(None),
        }
    }

    async fn write_packet(&self, packet: &[u8]) -> io::Result<usize> {
        (self.deliver)(packet.to_vec());
        Ok(packet.len())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use anyhow::{Result, bail};
    use calibox_transport::Stream;

    /// Only port 80 and pings are for the kernel. Notes what it was asked.
    #[derive(Default)]
    struct Rules {
        asked: Mutex<Vec<(&'static str, Flow)>>,
        /// What went through the tunnel.
        sent: Arc<Mutex<Vec<Vec<u8>>>>,
        deliver: Mutex<Option<Deliver>>,
        count: Count,
    }

    struct Tunnel(Arc<Mutex<Vec<Vec<u8>>>>);

    impl PacketFlow for Tunnel {
        fn send(&self, packet: Vec<u8>) -> bool {
            self.0.lock().push(packet);
            true
        }
    }

    #[async_trait::async_trait]
    impl Handler for Rules {
        async fn connect(&self, _: Flow) -> Result<Stream> {
            bail!("unused")
        }
        async fn path(&self, flow: &Flow, network: &'static str) -> Path {
            self.asked.lock().push((network, flow.clone()));
            match (network, flow.target.port) {
                ("tcp", 22 | 23) => Path::Tunnel,
                ("tcp", 80) | ("icmp", _) => Path::Kernel,
                _ => Path::Handler,
            }
        }
        async fn count_packets(
            &self,
            _: Flow,
            network: &'static str,
        ) -> Result<Option<Box<dyn PacketCount>>> {
            if network == "icmp" {
                return Ok(None);
            }
            Ok(Some(Box::new(self.count.clone())))
        }
        async fn open_packets(
            &self,
            flow: Flow,
            deliver: Deliver,
        ) -> Result<Option<Box<dyn PacketFlow>>> {
            if flow.target.port == 23 {
                bail!("no tunnel");
            }
            *self.deliver.lock() = Some(deliver);
            Ok(Some(Box::new(Tunnel(self.sent.clone()))))
        }
    }

    fn flows(rules: &Arc<Rules>) -> (Flows, Receiver<Vec<u8>>) {
        let ingress = Ingress {
            inbound: "in".into(),
            handler: rules.clone(),
            buffers: Buffers {
                tcp: 65536,
                relay: 65536,
            },
        };
        let (sender, delivered) = mpsc::channel(8);
        let deliver: Deliver = Arc::new(move |packet| sender.try_send(packet).unwrap());
        (Flows::new(ingress, 3, deliver), delivered)
    }

    const SOURCE: [u8; 4] = [10, 213, 0, 2];
    const TARGET: [u8; 4] = [192, 0, 2, 1];

    fn packet(protocol: u8, fragment: u16, payload: &[u8]) -> Vec<u8> {
        let mut packet = vec![0; 20];
        packet[0] = 0x45;
        packet[2..4].copy_from_slice(&(20 + payload.len() as u16).to_be_bytes());
        packet[6..8].copy_from_slice(&fragment.to_be_bytes());
        packet[9] = protocol;
        packet[12..16].copy_from_slice(&SOURCE);
        packet[16..20].copy_from_slice(&TARGET);
        packet.extend(payload);
        packet
    }

    fn tcp(port: u16, flags: u8) -> Vec<u8> {
        numbered(port, flags, 1)
    }

    fn numbered(port: u16, flags: u8, number: u8) -> Vec<u8> {
        let mut header = vec![0; 20];
        header[..2].copy_from_slice(&40000u16.to_be_bytes());
        header[2..4].copy_from_slice(&port.to_be_bytes());
        header[7] = number;
        header[13] = flags;
        packet(TCP, 0, &header)
    }

    #[tokio::test]
    async fn asks_once_for_each_flow() {
        let rules = Arc::new(Rules::default());
        let (mut flows, _delivered) = flows(&rules);
        let udp = [&[0x9c, 0x40, 0, 53][..], &[0; 4]].concat();
        const MORE: u16 = 0x2000;
        for (packet, kernel, asked) in [
            (tcp(80, SYN), true, Some("tcp")),
            (tcp(80, ACK), true, None),
            (tcp(443, SYN), false, Some("tcp")),
            (tcp(443, ACK), false, None),
            // Sent again, and then a new connection from the same port.
            (tcp(443, SYN), false, None),
            (numbered(443, SYN, 2), false, Some("tcp")),
            (packet(UDP, MORE, &udp), false, Some("udp")),
            // A later fragment, which has no ports.
            (packet(UDP, 1, &[7; 8]), false, None),
            (packet(UDP, 0, &udp), false, None),
            (
                packet(ICMP, 0, &[8, 0, 0, 0, 0, 9, 0, 1]),
                true,
                Some("icmp"),
            ),
            (packet(ICMP, 0, &[8, 0, 0, 0, 0, 9, 0, 2]), true, None),
            (packet(ICMP, 0, &[3; 8]), true, None),
            (packet(47, 0, &[0; 8]), false, Some("ip")),
        ] {
            let way = flows.way(&packet, SOURCE.into(), TARGET.into()).await;
            assert_eq!(matches!(way, Way::Kernel(_)), kernel, "{packet:?}");
            assert!(!matches!(way, Way::Tunnel(_)));
            let last = rules.asked.lock().pop();
            assert_eq!(last.as_ref().map(|(network, _)| *network), asked);
            if let Some((_, flow)) = last {
                assert_eq!(flow.origin.client.user, Some(3));
                assert_eq!(flow.origin.client.source.ip(), IpAddr::from(SOURCE));
                assert_eq!(flow.target.host.ip(), Some(TARGET.into()));
            }
        }
    }

    #[tokio::test(start_paused = true)]
    async fn passes_connections_through_a_tunnel() {
        let rules = Arc::new(Rules::default());
        let (mut flows, mut delivered) = flows(&rules);
        let mut send = async |packet: &[u8]| {
            let way = flows.way(packet, SOURCE.into(), TARGET.into()).await;
            let Way::Tunnel(passage) = way else {
                return None;
            };
            let sent = passage.send(packet);
            // Lets the task run that opens the tunnel.
            tokio::time::sleep(Duration::from_millis(1)).await;
            Some(sent)
        };
        // The first one waits for the tunnel. The same again does not open another one.
        for packet in [tcp(22, SYN), tcp(22, SYN), tcp(22, ACK)] {
            assert_eq!(send(&packet).await, Some(true));
        }
        assert_eq!(rules.asked.lock().len(), 1);
        assert_eq!(
            *rules.sent.lock(),
            [tcp(22, SYN), tcp(22, SYN), tcp(22, ACK)]
        );
        let deliver = rules.deliver.lock().take().unwrap();
        deliver(tcp(22, ACK));
        assert_eq!(delivered.recv().await, Some(tcp(22, ACK)));

        // Without a tunnel, the stack gets the packet that is sent again.
        assert_eq!(send(&tcp(23, SYN)).await, Some(true));
        assert_eq!(send(&tcp(23, SYN)).await, Some(false));
        // In the middle of an unknown connection.
        assert_eq!(send(&numbered(22, SYN, 2)).await, Some(true));
        flows.known.clear();
        let packet = tcp(22, ACK);
        let way = flows.way(&packet, SOURCE.into(), TARGET.into());
        assert!(matches!(way.await, Way::Stack));
    }

    /// Counts both directions until it is closed.
    #[derive(Default, Clone)]
    struct Count(Arc<Mutex<(usize, usize, bool)>>);

    impl PacketCount for Count {
        fn upload(&self, len: usize) -> bool {
            let mut count = self.0.lock();
            count.0 += len;
            !count.2
        }
        fn download(&self, len: usize) -> bool {
            let mut count = self.0.lock();
            count.1 += len;
            !count.2
        }
    }

    fn back(mut packet: Vec<u8>) -> Vec<u8> {
        packet[12..16].copy_from_slice(&TARGET);
        packet[16..20].copy_from_slice(&SOURCE);
        if packet[6..8] != [0, 1] {
            let ports: [u8; 4] = *packet[20..].first_chunk().unwrap();
            packet[20..22].copy_from_slice(&ports[2..]);
            packet[22..24].copy_from_slice(&ports[..2]);
        }
        packet
    }

    #[tokio::test]
    async fn counts_what_the_kernel_forwards() {
        let rules = Arc::new(Rules::default());
        let (mut flows, _delivered) = flows(&rules);
        let counts = flows.counts();
        let up = tcp(80, SYN);
        let Way::Kernel(Some(passage)) = flows.way(&up, SOURCE.into(), TARGET.into()).await else {
            panic!("not counted");
        };
        assert!(passage.send(&up) && passage.send(&up));
        assert!(counts.received(&back(up.clone())));
        // Not of this connection.
        assert!(counts.received(&back(tcp(443, ACK))));
        // A fragmented answer. The rest of it has no ports.
        let mut first = back(up.clone());
        first[6] = 0x20;
        assert!(counts.received(&first));
        let mut rest = first.clone();
        rest[6..8].copy_from_slice(&[0, 1]);
        assert!(counts.received(&rest));
        assert_eq!(*rules.count.0.lock(), (80, 120, false));

        rules.count.0.lock().2 = true;
        assert!(!counts.received(&back(up.clone())));
        assert!(!passage.send(&up));
        // It stays closed, until the client opens a new one.
        for (packet, closed) in [(tcp(80, ACK), true), (numbered(80, SYN, 2), false)] {
            let way = flows.way(&packet, SOURCE.into(), TARGET.into()).await;
            let Way::Kernel(Some(passage)) = way else {
                panic!("not counted");
            };
            assert_eq!(passage.is_over(), closed);
        }
        // Pings are not counted.
        let ping = packet(ICMP, 0, &[8, 0, 0, 0, 0, 9, 0, 1]);
        let way = flows.way(&ping, SOURCE.into(), TARGET.into()).await;
        assert!(matches!(way, Way::Kernel(None)));
    }

    #[test]
    fn forgets_closed_connections_sooner() {
        let passage = Passage {
            passing: Mutex::new(Passing::Closed),
            ends: Mutex::new(Instant::now()),
            limit: Mutex::new(SILENT),
        };
        for (flags, limit) in [
            (ACK, SILENT),
            (FIN | ACK, CLOSING),
            (ACK, CLOSING),
            (RST, RESET),
            (FIN | ACK, RESET),
        ] {
            passage.saw(&tcp(22, flags));
            assert_eq!(*passage.limit.lock(), limit);
            let left = passage.ends.lock().duration_since(Instant::now());
            assert!(left <= limit && left > limit - Duration::from_secs(5));
        }
    }
}
