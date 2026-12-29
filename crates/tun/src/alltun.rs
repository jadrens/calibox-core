//! `route-mode: all-tun`. Connections that other hosts open to this one enter the TUN before they
//! reach the local services. This layer sits between the device and the stack. It remembers who
//! started each connection, hands inbound packets back to the kernel, and sends the replies of the
//! services out as they are, so both ends keep their own TCP connection.
use std::{
    borrow::Cow,
    collections::HashMap,
    fs, io,
    mem::size_of,
    net::{IpAddr, SocketAddr},
    os::fd::AsRawFd,
    sync::Arc,
    time::{Duration, Instant},
};

use anyhow::{Context, Result, ensure};
use etherparse::{
    Icmpv4Type, Icmpv6Type, IpNumber, IpSlice, Ipv6ExtensionSlice, PacketBuilder,
    icmpv4::DestUnreachableHeader,
};
use ipnet::IpNet;
use parking_lot::{Mutex, RwLock};
use socket2::{Domain, Protocol, SockAddr, Socket, Type};

use crate::{
    Config,
    netlink::{NetlinkRoute, open_route_monitor},
    redirect::drain_netlink_events,
    stack::{PacketDevice, frag::fragment_if_needed},
};

const TCP: u8 = IpNumber::TCP.0;
const UDP: u8 = IpNumber::UDP.0;
const ICMP: u8 = IpNumber::ICMP.0;
const ICMPV6: u8 = IpNumber::IPV6_ICMP.0;
const FIN: u8 = 1;
const SYN: u8 = 2;
const RST: u8 = 4;
const ACK: u8 = 16;

const MAX_FLOWS: usize = 65_536;
const MAX_FRAGMENTED: usize = 1024;
/// The same as conntrack: an idle SSH session has to survive.
const TCP_ESTABLISHED: Duration = Duration::from_secs(5 * 24 * 3600);
const TCP_TRANSIENT: Duration = Duration::from_secs(120);
const DATAGRAM: Duration = Duration::from_secs(180);
const FRAGMENTED: Duration = Duration::from_secs(30);
const SWEEP: Duration = Duration::from_secs(30);
const REFRESH_GAP: Duration = Duration::from_millis(100);

#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq)]
struct Key {
    proto: u8,
    local: SocketAddr,
    remote: SocketAddr,
}

struct Seen {
    last: Instant,
    /// A local service answered.
    replied: bool,
    /// The remote host answered that in turn, so its address is not forged.
    confirmed: bool,
    /// Bit 0: the remote host sent FIN. Bit 1: the local service did.
    fins: u8,
    reset: bool,
}

impl Seen {
    fn new(now: Instant) -> Self {
        Self {
            last: now,
            replied: false,
            confirmed: false,
            fins: 0,
            reset: false,
        }
    }

    fn is_over(&self, proto: u8, now: Instant) -> bool {
        let limit = match proto {
            TCP if self.confirmed && self.fins != 3 && !self.reset => TCP_ESTABLISHED,
            TCP => TCP_TRANSIENT,
            _ => DATAGRAM,
        };
        now.saturating_duration_since(self.last) >= limit
    }
}

/// The parts of a packet that say which connection it belongs to.
struct Parsed<'a> {
    source: IpAddr,
    target: IpAddr,
    proto: u8,
    l4: &'a [u8],
    /// The ID of a fragmented packet, and whether this fragment is the first one.
    fragment: Option<(u32, bool)>,
}

impl<'a> Parsed<'a> {
    fn new(bytes: &'a [u8]) -> Option<Self> {
        let ip = IpSlice::from_slice(bytes).ok()?;
        let fragment = match &ip {
            IpSlice::Ipv4(v4) => {
                let header = v4.header();
                let first = header.fragments_offset().value() == 0;
                (header.more_fragments() || !first)
                    .then(|| (u32::from(header.identification()), first))
            }
            IpSlice::Ipv6(v6) => v6
                .extensions()
                .clone()
                .into_iter()
                .find_map(|ext| match ext {
                    Ipv6ExtensionSlice::Fragment(f) => {
                        Some((f.identification(), f.fragment_offset().value() == 0))
                    }
                    _ => None,
                }),
        };
        Some(Self {
            source: ip.source_addr(),
            target: ip.destination_addr(),
            proto: ip.payload().ip_number.0,
            l4: ip.payload().payload,
            fragment,
        })
    }

    /// The start of a packet that an ICMP error quotes. The rest of it is cut off.
    fn quoted(bytes: &'a [u8]) -> Option<Self> {
        let (source, target, proto, l4): (IpAddr, IpAddr, _, _) = match bytes.first()? >> 4 {
            4 => (
                <[u8; 4]>::try_from(bytes.get(12..16)?).ok()?.into(),
                <[u8; 4]>::try_from(bytes.get(16..20)?).ok()?.into(),
                bytes[9],
                bytes.get(usize::from(bytes[0] & 15) * 4..)?,
            ),
            6 => (
                <[u8; 16]>::try_from(bytes.get(8..24)?).ok()?.into(),
                <[u8; 16]>::try_from(bytes.get(24..40)?).ok()?.into(),
                bytes[6],
                bytes.get(40..)?,
            ),
            _ => return None,
        };
        Some(Self {
            source,
            target,
            proto,
            l4,
            fragment: None,
        })
    }

    fn port(&self, at: usize) -> Option<u16> {
        let bytes = self.l4.get(at..at + 2)?;
        Some(u16::from_be_bytes([bytes[0], bytes[1]]))
    }

    fn flags(&self) -> u8 {
        self.l4.get(13).copied().unwrap_or(0)
    }

    /// The connection, if this side of it is the local host.
    fn key(&self, inbound: bool) -> Option<Key> {
        let (source_port, target_port) = match self.proto {
            TCP | UDP => (self.port(0)?, self.port(2)?),
            // Both directions of a ping carry the same ID.
            ICMP | ICMPV6 => {
                let echo = match (self.proto, inbound) {
                    (ICMP, true) => 8,
                    (ICMP, false) => 0,
                    (_, true) => 128,
                    (_, false) => 129,
                };
                if *self.l4.first()? != echo {
                    return None;
                }
                (self.port(4)?, self.port(4)?)
            }
            _ => return None,
        };
        let source = SocketAddr::new(self.source, source_port);
        let target = SocketAddr::new(self.target, target_port);
        let (local, remote) = if inbound {
            (target, source)
        } else {
            (source, target)
        };
        Some(Key {
            proto: self.proto,
            local,
            remote,
        })
    }

    /// The inbound packet that an outbound ICMP error is about.
    fn rejected(&self) -> Option<Key> {
        let error = match self.proto {
            ICMP => matches!(self.l4.first()?, 3 | 11 | 12),
            ICMPV6 => matches!(self.l4.first()?, 1..=4),
            _ => false,
        };
        error
            .then(|| Self::quoted(self.l4.get(8..)?)?.key(true))
            .flatten()
    }
}

#[derive(Default)]
struct Flows {
    seen: HashMap<Key, Seen>,
    /// Replies whose first fragment was sent out. The others have no ports.
    fragmented: HashMap<(IpAddr, IpAddr, u32), Instant>,
    last_sweep: Option<Instant>,
}

impl Flows {
    /// Remembers a connection that another host opened. Returns false when there is no room.
    fn inbound(&mut self, packet: &Parsed<'_>, now: Instant) -> bool {
        if packet.fragment.is_some_and(|(_, first)| !first) {
            return true;
        }
        let Some(key) = packet.key(true) else {
            return true;
        };
        let flags = if key.proto == TCP { packet.flags() } else { 0 };
        let opens = flags & (SYN | ACK | RST) == SYN;
        if let Some(seen) = self.seen.get_mut(&key)
            && !seen.is_over(key.proto, now)
            && !(opens && (seen.reset || seen.fins != 0))
        {
            seen.last = now;
            seen.confirmed |= seen.replied && flags & (SYN | RST) == 0;
            seen.fins |= flags & FIN;
            seen.reset |= flags & RST != 0;
            return true;
        }
        if flags & RST != 0 {
            return true;
        }
        if self.seen.len() >= MAX_FLOWS && !self.seen.contains_key(&key) {
            // A flood must not cost one full scan per packet.
            if self
                .last_sweep
                .is_none_or(|at| now.saturating_duration_since(at) >= Duration::from_secs(1))
            {
                self.sweep(now);
                tracing::warn!(
                    limit = MAX_FLOWS,
                    "all-tun inbound connection table is full"
                );
            }
            if self.seen.len() >= MAX_FLOWS {
                return false;
            }
        }
        self.seen.insert(key, Seen::new(now));
        true
    }

    /// Whether this packet of a local socket answers a connection from outside.
    fn is_reply(&mut self, packet: &Parsed<'_>, now: Instant) -> bool {
        let fragment = packet
            .fragment
            .map(|(id, first)| ((packet.source, packet.target, id), first));
        if let Some((id, false)) = fragment {
            return self
                .fragmented
                .get(&id)
                .is_some_and(|at| now.saturating_duration_since(*at) < FRAGMENTED);
        }
        let reply = match packet.key(false) {
            Some(key) => self.answers(key, packet, now),
            None => packet
                .rejected()
                .is_some_and(|key| self.seen.contains_key(&key)),
        };
        if reply && let Some((id, _)) = fragment {
            if self.fragmented.len() >= MAX_FRAGMENTED {
                self.fragmented.clear();
            }
            self.fragmented.insert(id, now);
        }
        reply
    }

    fn answers(&mut self, key: Key, packet: &Parsed<'_>, now: Instant) -> bool {
        let Some(seen) = self.seen.get_mut(&key) else {
            return false;
        };
        let flags = if key.proto == TCP { packet.flags() } else { 0 };
        // A local client reuses the ports of an old connection.
        if seen.is_over(key.proto, now) || flags & (SYN | ACK) == SYN {
            self.seen.remove(&key);
            return false;
        }
        seen.last = now;
        seen.replied = true;
        seen.fins |= (flags & FIN) << 1;
        seen.reset |= flags & RST != 0;
        true
    }

    fn sweep(&mut self, now: Instant) {
        self.last_sweep = Some(now);
        self.seen.retain(|key, seen| !seen.is_over(key.proto, now));
        self.fragmented
            .retain(|_, at| now.saturating_duration_since(*at) < FRAGMENTED);
    }
}

/// What to do with a packet that the kernel routed into the TUN.
enum Verdict {
    /// It is outbound traffic of this host or the LAN.
    Stack,
    /// Write this back, so that the kernel delivers it.
    Deliver(Option<Vec<u8>>),
    Done,
}

pub(crate) struct Forwarder {
    local: RwLock<Vec<IpNet>>,
    flows: Mutex<Flows>,
    raw_v4: Option<Socket>,
    raw_v6: Option<Socket>,
    mark: u32,
}

impl Forwarder {
    pub(crate) fn open(config: &Config) -> Result<Arc<Self>> {
        let addresses = config.validated_nets()?;
        let has = |v4| addresses.iter().any(|net| net.addr().is_ipv4() == v4);
        for (family, active) in [("ipv4", has(true)), ("ipv6", has(false))] {
            if !active {
                continue;
            }
            // The kernel forwards the packets from the physical interface to the TUN. Turning this
            // on makes the host a router and can drop IPv6 autoconfiguration, so the user decides.
            let path = format!("/proc/sys/net/{family}/conf/all/forwarding");
            let value = fs::read_to_string(&path).with_context(|| format!("read {path}"))?;
            ensure!(
                value.trim() != "0",
                "route-mode all-tun requires net.{family}.conf.all.forwarding=1"
            );
        }
        let raw = |v4: bool| -> Result<Option<Socket>> {
            if !has(v4) {
                return Ok(None);
            }
            let domain = if v4 { Domain::IPV4 } else { Domain::IPV6 };
            let protocol = Protocol::from(libc::IPPROTO_RAW);
            let socket = Socket::new(domain, Type::RAW, Some(protocol))
                .context("route-mode all-tun requires CAP_NET_RAW")?;
            socket.set_nonblocking(true)?;
            socket.set_mark(config.routing_mark)?;
            Ok(Some(socket))
        };
        let forwarder = Self {
            local: Default::default(),
            flows: Default::default(),
            raw_v4: raw(true)?,
            raw_v6: raw(false)?,
            mark: config.routing_mark,
        };
        forwarder.refresh().context("read local addresses")?;
        Ok(Arc::new(forwarder))
    }

    fn refresh(&self) -> io::Result<()> {
        let netlink = NetlinkRoute::open()?;
        let mut local = Vec::new();
        for (ipv6, active) in [(false, &self.raw_v4), (true, &self.raw_v6)] {
            if active.is_some() {
                local.extend(netlink.discover_local_table_addresses(ipv6)?);
            }
        }
        *self.local.write() = local;
        Ok(())
    }

    /// Follows address changes and forgets old connections. Runs until it is dropped.
    pub(crate) async fn follow(&self) -> Result<()> {
        let monitor = open_route_monitor().context("watch local addresses for all-tun")?;
        // An address can have changed since `open`.
        let mut stale = true;
        let mut sweep = tokio::time::interval(SWEEP);
        loop {
            if stale {
                stale = false;
                if let Err(error) = self.refresh() {
                    tracing::warn!(%error, "cannot refresh local addresses for all-tun");
                    stale = true;
                }
                tokio::time::sleep(REFRESH_GAP).await;
            }
            tokio::select! {
                _ = sweep.tick() => self.flows.lock().sweep(Instant::now()),
                ready = monitor.readable() => {
                    let mut ready = ready.context("watch local addresses for all-tun")?;
                    stale |= drain_netlink_events(ready.get_inner().as_raw_fd());
                    ready.clear_ready();
                }
            }
        }
    }

    fn handle(&self, bytes: &[u8]) -> Verdict {
        let Some(packet) = Parsed::new(bytes) else {
            return Verdict::Stack;
        };
        let now = Instant::now();
        // Packets of local sockets to local addresses never enter the TUN.
        let inbound = self
            .local
            .read()
            .iter()
            .any(|net| net.contains(&packet.target));
        if inbound {
            return if self.flows.lock().inbound(&packet, now) {
                Verdict::Deliver(None)
            } else {
                Verdict::Done
            };
        }
        if !self.flows.lock().is_reply(&packet, now) {
            return Verdict::Stack;
        }
        match self.send(bytes, &packet) {
            Err(error) if error.raw_os_error() == Some(libc::EMSGSIZE) => {
                self.too_big(bytes, &packet)
            }
            Err(error) => {
                tracing::debug!(%error, target = %packet.target, "all-tun reply not sent");
                Verdict::Done
            }
            Ok(()) => Verdict::Done,
        }
    }

    /// Sends a whole IP packet on the host route of its source and target.
    fn send(&self, bytes: &[u8], packet: &Parsed<'_>) -> io::Result<()> {
        let socket = match packet.target {
            IpAddr::V4(_) => &self.raw_v4,
            IpAddr::V6(_) => &self.raw_v6,
        };
        let socket = socket
            .as_ref()
            .ok_or_else(|| io::Error::from(io::ErrorKind::Unsupported))?;
        let target = SockAddr::from(SocketAddr::new(packet.target, 0));
        // The kernel does not read the source from the packet when it looks for a route. With more
        // than one uplink, the reply has to leave through the one that belongs to the address.
        match packet.source {
            IpAddr::V4(source) => {
                let info = libc::in_pktinfo {
                    ipi_ifindex: 0,
                    ipi_spec_dst: libc::in_addr {
                        s_addr: u32::from_ne_bytes(source.octets()),
                    },
                    ipi_addr: libc::in_addr { s_addr: 0 },
                };
                send_with(
                    socket,
                    bytes,
                    &target,
                    libc::IPPROTO_IP,
                    libc::IP_PKTINFO,
                    info,
                )
            }
            IpAddr::V6(source) => {
                let info = libc::in6_pktinfo {
                    ipi6_addr: libc::in6_addr {
                        s6_addr: source.octets(),
                    },
                    ipi6_ifindex: 0,
                };
                let level = libc::IPPROTO_IPV6;
                send_with(socket, bytes, &target, level, libc::IPV6_PKTINFO, info)
            }
        }
    }

    /// The uplink has a smaller MTU than the TUN. Do what a router does.
    fn too_big(&self, bytes: &[u8], packet: &Parsed<'_>) -> Verdict {
        let mtu = match self.path_mtu(packet) {
            Ok(mtu) => mtu,
            Err(error) => {
                tracing::debug!(%error, target = %packet.target, "all-tun path MTU unknown");
                return Verdict::Done;
            }
        };
        let may_fragment = packet.source.is_ipv4() && bytes[6] & 0x40 == 0;
        // A fragment is only cut again by its own rules, which this does not implement.
        if may_fragment && packet.fragment.is_none() {
            for part in fragment_if_needed(bytes.to_vec(), mtu).unwrap_or_default() {
                if let Err(error) = self.send(&part, packet) {
                    tracing::debug!(%error, "all-tun fragment not sent");
                }
            }
            return Verdict::Done;
        }
        Verdict::Deliver(too_big_reply(bytes, packet, mtu)).or_done()
    }

    fn path_mtu(&self, packet: &Parsed<'_>) -> io::Result<u16> {
        let v4 = packet.target.is_ipv4();
        let domain = if v4 { Domain::IPV4 } else { Domain::IPV6 };
        let socket = Socket::new(domain, Type::DGRAM, None)?;
        socket.set_mark(self.mark)?;
        socket.bind(&SocketAddr::new(packet.source, 0).into())?;
        socket.connect(&SocketAddr::new(packet.target, 9).into())?;
        let (level, name) = if v4 {
            (libc::IPPROTO_IP, libc::IP_MTU)
        } else {
            (libc::IPPROTO_IPV6, libc::IPV6_MTU)
        };
        let mut mtu: libc::c_int = 0;
        let mut len = size_of::<libc::c_int>() as libc::socklen_t;
        // SAFETY: the socket is open, and `mtu` and `len` describe one c_int.
        let result = unsafe {
            libc::getsockopt(
                socket.as_raw_fd(),
                level,
                name,
                (&raw mut mtu).cast(),
                &mut len,
            )
        };
        if result < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(mtu.clamp(0, 65_535) as u16)
    }
}

impl Verdict {
    /// `Deliver(None)` means the original packet, which is wrong when an answer cannot be built.
    fn or_done(self) -> Self {
        match self {
            Self::Deliver(None) => Self::Done,
            other => other,
        }
    }
}

/// Tells the local service to send smaller packets.
fn too_big_reply(bytes: &[u8], packet: &Parsed<'_>, mtu: u16) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    match (packet.source, packet.target) {
        (IpAddr::V4(source), IpAddr::V4(target)) => {
            let quote = &bytes[..bytes.len().min(548)];
            PacketBuilder::ipv4(target.octets(), source.octets(), 64)
                .icmpv4(Icmpv4Type::DestinationUnreachable(
                    DestUnreachableHeader::FragmentationNeeded { next_hop_mtu: mtu },
                ))
                .write(&mut out, quote)
                .ok()?;
        }
        (IpAddr::V6(source), IpAddr::V6(target)) => {
            let quote = &bytes[..bytes.len().min(1232)];
            let mtu = u32::from(mtu.max(1280));
            PacketBuilder::ipv6(target.octets(), source.octets(), 64)
                .icmpv6(Icmpv6Type::PacketTooBig { mtu })
                .write(&mut out, quote)
                .ok()?;
        }
        _ => return None,
    }
    Some(out)
}

fn send_with<T: Copy>(
    socket: &Socket,
    bytes: &[u8],
    target: &SockAddr,
    level: libc::c_int,
    kind: libc::c_int,
    info: T,
) -> io::Result<()> {
    let mut iov = libc::iovec {
        iov_base: bytes.as_ptr().cast_mut().cast(),
        iov_len: bytes.len(),
    };
    // u64 aligns the buffer for cmsghdr.
    let mut control = [0u64; 8];
    // SAFETY: CMSG_SPACE and CMSG_LEN only compute sizes.
    let (space, len) = unsafe {
        let size = size_of::<T>() as u32;
        (libc::CMSG_SPACE(size) as usize, libc::CMSG_LEN(size))
    };
    assert!(space <= size_of_val(&control));
    // SAFETY: msghdr is a plain C struct.
    let mut message: libc::msghdr = unsafe { std::mem::zeroed() };
    message.msg_name = target.as_ptr().cast_mut().cast();
    message.msg_namelen = target.len();
    message.msg_iov = &mut iov;
    message.msg_iovlen = 1;
    message.msg_control = control.as_mut_ptr().cast();
    message.msg_controllen = space as _;
    // SAFETY: `control` is aligned and has room for one header with a T. `sendmsg` only reads the
    // buffers, and all of them outlive the call.
    let sent = unsafe {
        let header = libc::CMSG_FIRSTHDR(&message);
        (*header).cmsg_level = level;
        (*header).cmsg_type = kind;
        (*header).cmsg_len = len as _;
        libc::CMSG_DATA(header).cast::<T>().write_unaligned(info);
        libc::sendmsg(
            socket.as_raw_fd(),
            &message,
            libc::MSG_DONTWAIT | libc::MSG_NOSIGNAL,
        )
    };
    if sent < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// A TUN device whose inbound connections never reach the stack.
pub(crate) struct Device<D> {
    pub inner: D,
    /// `None` in the other route modes.
    pub forwarder: Option<Arc<Forwarder>>,
}

impl<D: PacketDevice> Device<D> {
    /// Returns what has to be written back, or `None` if the packet is for the stack.
    fn take<'a>(&self, packet: &'a [u8]) -> Option<Option<Cow<'a, [u8]>>> {
        match self.forwarder.as_ref()?.handle(packet) {
            Verdict::Stack => None,
            Verdict::Deliver(None) => Some(Some(Cow::Borrowed(packet))),
            Verdict::Deliver(Some(answer)) => Some(Some(Cow::Owned(answer))),
            Verdict::Done => Some(None),
        }
    }
}

impl<D: PacketDevice> PacketDevice for Device<D> {
    const LOCAL: bool = D::LOCAL;

    async fn read_packet(&self, buf: &mut [u8]) -> io::Result<usize> {
        loop {
            let n = self.inner.read_packet(buf).await?;
            match self.take(&buf[..n]) {
                None => return Ok(n),
                Some(None) => {}
                // The TUN queue takes packets at once. A full one drops them like any other link.
                Some(Some(packet)) => {
                    if let Err(error) = self.inner.try_write_packet(&packet) {
                        tracing::debug!(%error, "all-tun packet not delivered");
                    }
                }
            }
        }
    }

    async fn write_packet(&self, packet: &[u8]) -> io::Result<usize> {
        self.inner.write_packet(packet).await
    }

    fn try_read_packet_vec(&self, buf: &mut Vec<u8>) -> io::Result<Option<usize>> {
        let Some(n) = self.inner.try_read_packet_vec(buf)? else {
            return Ok(None);
        };
        match self.take(&buf[..n]) {
            None => return Ok(Some(n)),
            Some(None) => {}
            Some(Some(packet)) => {
                if let Err(error) = self.inner.try_write_packet(&packet) {
                    tracing::debug!(%error, "all-tun packet not delivered");
                }
            }
        }
        // Let the stack do its own work before the next packet.
        Ok(None)
    }

    fn try_write_packet(&self, packet: &[u8]) -> io::Result<bool> {
        self.inner.try_write_packet(packet)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const LOCAL: [u8; 4] = [192, 0, 2, 2];
    const REMOTE: [u8; 4] = [198, 51, 100, 1];

    fn tcp(inbound: bool, flags: u8) -> Vec<u8> {
        let (from, to, ports) = if inbound {
            (REMOTE, LOCAL, (40_000, 22))
        } else {
            (LOCAL, REMOTE, (22, 40_000))
        };
        let mut out = Vec::new();
        PacketBuilder::ipv4(from, to, 64)
            .tcp(ports.0, ports.1, 1, 1024)
            .write(&mut out, &[])
            .unwrap();
        out[33] = flags;
        out
    }

    fn udp(from: [u8; 4], to: [u8; 4], ports: (u16, u16), len: usize) -> Vec<u8> {
        let mut out = Vec::new();
        PacketBuilder::ipv4(from, to, 64)
            .udp(ports.0, ports.1)
            .write(&mut out, &vec![7; len])
            .unwrap();
        out
    }

    impl Flows {
        fn gets(&mut self, packet: &[u8], now: Instant) -> bool {
            self.inbound(&Parsed::new(packet).unwrap(), now)
        }
        fn sends(&mut self, packet: &[u8], now: Instant) -> bool {
            self.is_reply(&Parsed::new(packet).unwrap(), now)
        }
    }

    #[test]
    fn only_the_side_that_opened_a_connection_decides_its_direction() {
        let now = Instant::now();
        let mut flows = Flows::default();
        // Nobody connected yet.
        assert!(!flows.sends(&tcp(false, SYN | ACK), now));
        assert!(flows.gets(&tcp(true, SYN), now));
        assert!(flows.sends(&tcp(false, SYN | ACK), now));
        assert!(flows.gets(&tcp(true, ACK), now));
        // An idle session lives on, unlike a handshake that nobody finished.
        let later = now + Duration::from_secs(4 * 24 * 3600);
        assert!(flows.sends(&tcp(false, ACK), later));
        // The same ports, but this host connects.
        assert!(!flows.sends(&tcp(false, SYN), later));
        assert!(!flows.sends(&tcp(false, ACK), later));

        assert!(flows.gets(&tcp(true, SYN), later));
        assert!(flows.sends(&tcp(false, SYN | ACK), later));
        assert!(!flows.sends(&tcp(false, SYN | ACK), later + TCP_TRANSIENT));
    }

    #[test]
    fn closed_connections_are_forgotten_and_can_be_opened_again() {
        let now = Instant::now();
        let mut flows = Flows::default();
        for (inbound, flags) in [
            (true, SYN),
            (false, SYN | ACK),
            (true, ACK),
            (true, FIN | ACK),
            (false, FIN | ACK),
            (true, ACK),
        ] {
            let packet = tcp(inbound, flags);
            assert!(if inbound {
                flows.gets(&packet, now)
            } else {
                flows.sends(&packet, now)
            });
        }
        flows.gets(&tcp(true, SYN), now);
        assert!(flows.seen.values().all(|seen| seen.fins == 0));
        flows.sweep(now + TCP_TRANSIENT);
        assert!(flows.seen.is_empty());
        // A stray reset is not a connection.
        flows.gets(&tcp(true, RST), now);
        assert!(flows.seen.is_empty());
    }

    #[test]
    fn fragments_and_icmp_errors_follow_their_connection() {
        let now = Instant::now();
        let mut flows = Flows::default();
        let request = udp(REMOTE, LOCAL, (5000, 53), 8);
        let reply = udp(LOCAL, REMOTE, (53, 5000), 3000);
        let parts = fragment_if_needed(reply, 1500).unwrap();
        assert!(parts.len() > 1);
        assert!(parts.iter().all(|part| !flows.sends(part, now)));
        assert!(flows.gets(&request, now));
        assert!(parts.iter().all(|part| flows.sends(part, now)));

        let unreachable = |quote: &[u8]| {
            let mut out = Vec::new();
            PacketBuilder::ipv4(LOCAL, REMOTE, 64)
                .icmpv4(Icmpv4Type::DestinationUnreachable(
                    DestUnreachableHeader::Port,
                ))
                .write(&mut out, quote)
                .unwrap();
            out
        };
        assert!(flows.sends(&unreachable(&request[..28]), now));
        let other = udp(REMOTE, LOCAL, (5001, 53), 8);
        assert!(!flows.sends(&unreachable(&other[..28]), now));
    }

    #[test]
    fn a_full_table_drops_new_connections_until_old_ones_expire() {
        let now = Instant::now();
        let mut flows = Flows::default();
        let from = |n: u32| udp((n + 0x0a00_0000).to_be_bytes(), LOCAL, (1, 53), 0);
        for n in 0..MAX_FLOWS as u32 {
            assert!(flows.gets(&from(n), now));
        }
        assert!(!flows.gets(&from(MAX_FLOWS as u32), now));
        assert!(flows.gets(&from(0), now));
        assert!(flows.gets(&from(MAX_FLOWS as u32), now + DATAGRAM));
        assert_eq!(flows.seen.len(), 1);
    }

    #[test]
    fn too_big_answers_name_the_mtu_and_quote_the_packet() {
        let packet = udp(LOCAL, REMOTE, (53, 5000), 1400);
        let answer = too_big_reply(&packet, &Parsed::new(&packet).unwrap(), 1300).unwrap();
        let parsed = Parsed::new(&answer).unwrap();
        assert_eq!(
            (parsed.source, parsed.target),
            (REMOTE.into(), LOCAL.into())
        );
        assert_eq!(&parsed.l4[..2], &[3, 4]);
        assert_eq!(parsed.port(6), Some(1300));
        assert_eq!(&parsed.l4[8..36], &packet[..28]);
    }
}
