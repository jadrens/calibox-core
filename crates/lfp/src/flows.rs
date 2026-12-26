//! Which packets of a client the kernel forwards, and which have to become connections first.
use crate::{
    MTU,
    gateway::Shared,
    nat::{self, ICMP, ICMPV6, TCP, UDP},
};
use calibox_transport::{Flow, Handler, Origin, Path};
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
const SYN: u8 = 2;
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

struct Known {
    path: Path,
    used: Instant,
}

/// The flows of one tunnel.
pub(crate) struct Flows {
    ingress: Ingress,
    user: usize,
    known: HashMap<Key, Known>,
    /// The path of the last fragmented packet, for the fragments that have no ports.
    fragmented: Option<(IpAddr, Path)>,
    stack: Option<Stack>,
}

struct Packet {
    network: &'static str,
    protocol: u8,
    /// The port of the client, or the number of a ping.
    port: u16,
    target_port: u16,
    /// It starts a TCP connection.
    opens: bool,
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
            opens: protocol == TCP && packet.get(start + 13)? & (SYN | ACK) == SYN,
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
    pub(crate) fn new(ingress: Ingress, user: usize) -> Self {
        Self {
            ingress,
            user,
            known: HashMap::new(),
            fragmented: None,
            stack: None,
        }
    }

    /// `source` is the address that the server has given to the tunnel.
    pub(crate) async fn path(&mut self, packet: &[u8], source: IpAddr, target: IpAddr) -> Path {
        let Some((protocol, start)) = nat::transport(packet) else {
            return match self.fragmented {
                Some((to, path)) if to == target => path,
                _ => Path::Kernel,
            };
        };
        let path = match Packet::read(packet, protocol, start) {
            Some(first) => self.ask(&first, source, target).await,
            None => Path::Kernel,
        };
        if is_fragmented(packet) {
            self.fragmented = Some((target, path));
        }
        path
    }

    async fn ask(&mut self, packet: &Packet, source: IpAddr, target: IpAddr) -> Path {
        let target = SocketAddr::new(target, packet.target_port);
        let key = (packet.protocol, packet.port, target);
        if !packet.opens
            && let Some(known) = self.known.get_mut(&key)
            && (packet.protocol == TCP || known.used.elapsed() < IDLE)
        {
            known.used = Instant::now();
            return known.path;
        }
        let port = if packet.network == "icmp" {
            0
        } else {
            packet.port
        };
        let origin = Origin::new(self.ingress.inbound.clone(), SocketAddr::new(source, port));
        let flow = Flow::new(target, origin.user(self.user));
        let path = self.ingress.handler.path(&flow, packet.network).await;
        if self.known.len() >= MAX_KNOWN {
            self.known.retain(|_, known| known.used.elapsed() < IDLE);
            // Asking again costs time, but does no harm.
            if self.known.len() >= MAX_KNOWN {
                self.known.clear();
            }
        }
        let used = Instant::now();
        self.known.insert(key, Known { path, used });
        path
    }

    /// Gives a packet to the stack, which turns it into connections.
    pub(crate) fn receive(&mut self, packet: Vec<u8>, gateway: &Arc<Shared>) {
        if self
            .stack
            .as_ref()
            .is_none_or(|stack| stack.packets.is_closed())
        {
            self.stack = Some(Stack::start(&self.ingress, self.user, gateway));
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
    fn start(ingress: &Ingress, user: usize, gateway: &Arc<Shared>) -> Self {
        let (packets, received) = mpsc::channel(QUEUE);
        let device = Device {
            packets: Mutex::new(received),
            gateway: Arc::downgrade(gateway),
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
    /// The gateway owns the tunnel, and with it this stack.
    gateway: Weak<Shared>,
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
        if let Some(gateway) = self.gateway.upgrade() {
            gateway.deliver(packet);
        }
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
    struct Rules(Mutex<Vec<(&'static str, Flow)>>);

    #[async_trait::async_trait]
    impl Handler for Rules {
        async fn connect(&self, _: Flow) -> Result<Stream> {
            bail!("unused")
        }
        async fn path(&self, flow: &Flow, network: &'static str) -> Path {
            self.0.lock().push((network, flow.clone()));
            match (network, flow.target.port) {
                ("tcp", 80) | ("icmp", _) => Path::Kernel,
                _ => Path::Handler,
            }
        }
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
        let mut header = vec![0; 20];
        header[..2].copy_from_slice(&40000u16.to_be_bytes());
        header[2..4].copy_from_slice(&port.to_be_bytes());
        header[13] = flags;
        packet(TCP, 0, &header)
    }

    #[tokio::test]
    async fn asks_once_for_each_flow() {
        let rules = Arc::new(Rules::default());
        let ingress = Ingress {
            inbound: "in".into(),
            handler: rules.clone(),
            buffers: Buffers {
                tcp: 65536,
                relay: 65536,
            },
        };
        let mut flows = Flows::new(ingress, 3);
        let udp = [&[0x9c, 0x40, 0, 53][..], &[0; 4]].concat();
        const MORE: u16 = 0x2000;
        for (packet, path, asked) in [
            (tcp(80, SYN), Path::Kernel, Some("tcp")),
            (tcp(80, ACK), Path::Kernel, None),
            (tcp(443, SYN), Path::Handler, Some("tcp")),
            (tcp(443, ACK), Path::Handler, None),
            // The same port again is a new connection.
            (tcp(443, SYN), Path::Handler, Some("tcp")),
            (packet(UDP, MORE, &udp), Path::Handler, Some("udp")),
            // A later fragment, which has no ports.
            (packet(UDP, 1, &[7; 8]), Path::Handler, None),
            (packet(UDP, 0, &udp), Path::Handler, None),
            (
                packet(ICMP, 0, &[8, 0, 0, 0, 0, 9, 0, 1]),
                Path::Kernel,
                Some("icmp"),
            ),
            (
                packet(ICMP, 0, &[8, 0, 0, 0, 0, 9, 0, 2]),
                Path::Kernel,
                None,
            ),
            (packet(ICMP, 0, &[3; 8]), Path::Kernel, None),
            (packet(47, 0, &[0; 8]), Path::Handler, Some("ip")),
        ] {
            let found = flows.path(&packet, SOURCE.into(), TARGET.into()).await;
            assert_eq!(found, path, "{packet:?}");
            let last = rules.0.lock().pop();
            assert_eq!(last.as_ref().map(|(network, _)| *network), asked);
            if let Some((_, flow)) = last {
                assert_eq!(flow.origin.client.user, Some(3));
                assert_eq!(flow.origin.client.source.ip(), IpAddr::from(SOURCE));
                assert_eq!(flow.target.host.ip(), Some(TARGET.into()));
            }
        }
    }
}
