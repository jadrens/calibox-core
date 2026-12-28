//! The network interface of the server, and which tunnel has which of its addresses.
use crate::{
    CLIENT_V4, CLIENT_V6, MTU, RESUME,
    flows::{Counts, Flows, Ingress, Way},
    frame::Id,
    link::Queue,
    networks,
    nft::Rules,
    sysctl::Forwarding,
};
use anyhow::{Context, Result, ensure};
use calibox_transport::{CancellationToken, Deliver, Handler};
use calibox_wireguard::nat::{self, Side};
use ipnet::IpNet;
use parking_lot::Mutex;
use std::{
    collections::{BTreeSet, HashMap, HashSet},
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    sync::{Arc, Weak},
};
use tokio::task::AbortHandle;
use tun_rs::{AsyncDevice, DeviceBuilder};

/// The address with this number belongs to the interface.
const OWN: u32 = 1;

/// The user, and the random number of the tunnel.
pub(crate) type Key = (Id, Id);

struct Pool {
    v4: Ipv4Addr,
    v6: Option<Ipv6Addr>,
    /// The number of the last address.
    last: u32,
}

impl Pool {
    fn new(nets: &[IpNet]) -> Result<Self> {
        let mut pool = Self {
            v4: Ipv4Addr::UNSPECIFIED,
            v6: None,
            last: u32::MAX,
        };
        for net in nets {
            let bits = (net.max_prefix_len() - net.prefix_len()).min(31);
            // Not the broadcast address.
            pool.last = pool.last.min((1 << bits) - 2);
            match net {
                IpNet::V4(net) => pool.v4 = net.network(),
                IpNet::V6(net) => pool.v6 = Some(net.network()),
            }
        }
        ensure!(!pool.v4.is_unspecified(), "pool needs an IPv4 network");
        Ok(pool)
    }

    fn v4(&self, number: u32) -> Ipv4Addr {
        (u32::from(self.v4) + number).into()
    }

    fn v6(&self, number: u32) -> Option<Ipv6Addr> {
        Some((u128::from(self.v6?) + u128::from(number)).into())
    }

    fn number(&self, ip: IpAddr) -> Option<u32> {
        match ip {
            IpAddr::V4(ip) => u32::from(ip).checked_sub(self.v4.into()),
            IpAddr::V6(ip) => u128::from(ip)
                .checked_sub(self.v6?.into())
                .and_then(|number| number.try_into().ok()),
        }
    }
}

struct Session {
    key: Key,
    /// Counts the connections that this tunnel has had.
    generation: u64,
    queue: Option<Queue>,
    replaced: CancellationToken,
    /// Kept while the inbound stays the same.
    flows: Option<Kept>,
}

type SharedFlows = Arc<tokio::sync::Mutex<Flows>>;

struct Kept {
    handler: Arc<dyn Handler>,
    flows: SharedFlows,
    counts: Arc<Counts>,
}

#[derive(Default)]
struct Table {
    by_number: HashMap<u32, Session>,
    by_key: HashMap<Key, u32>,
    last: u32,
}

impl Table {
    fn attach(&mut self, pool: &Pool, key: Key, queue: Queue) -> Option<Slot> {
        let number = match self.by_key.get(&key) {
            Some(number) => *number,
            None => self.free(pool)?,
        };
        let session = self.by_number.entry(number).or_insert_with(|| Session {
            key,
            generation: 0,
            queue: None,
            replaced: CancellationToken::new(),
            flows: None,
        });
        self.by_key.insert(key, number);
        session.replaced.cancel();
        session.generation += 1;
        session.queue = Some(queue);
        session.replaced = CancellationToken::new();
        Some(Slot {
            number,
            generation: session.generation,
            replaced: session.replaced.clone(),
        })
    }

    /// An address is used again as late as possible, because packets for its last owner may
    /// still arrive.
    fn free(&mut self, pool: &Pool) -> Option<u32> {
        let first = OWN + 1;
        let count = pool.last.checked_sub(OWN)?;
        let start = self.last.max(OWN) - OWN;
        let number = (0..count)
            .map(|i| first + (start + i) % count)
            .find(|number| !self.by_number.contains_key(number))?;
        self.last = number;
        Some(number)
    }

    fn detach(&mut self, slot: &Slot) {
        if let Some(session) = self.current(slot) {
            session.queue = None;
        }
    }

    fn current(&mut self, slot: &Slot) -> Option<&mut Session> {
        self.by_number
            .get_mut(&slot.number)
            .filter(|session| session.generation == slot.generation)
    }

    /// Unless the tunnel has a new connection.
    fn remove(&mut self, slot: &Slot) {
        if let Some(key) = self.current(slot).map(|session| session.key) {
            self.by_number.remove(&slot.number);
            self.by_key.remove(&key);
        }
    }
}

struct Slot {
    number: u32,
    generation: u64,
    replaced: CancellationToken,
}

struct Shared {
    device: AsyncDevice,
    pool: Pool,
    table: Mutex<Table>,
}

impl Shared {
    /// Passes a packet to the tunnel that has its address. Those of the kernel are counted.
    fn deliver(&self, mut packet: Vec<u8>, from_kernel: bool) {
        let Some(ip) = nat::address(&packet, Side::Destination) else {
            return;
        };
        let Some(number) = self.pool.number(ip) else {
            return;
        };
        let table = self.table.lock();
        let session = table.by_number.get(&number);
        let Some(session) = session else { return };
        let Some(queue) = &session.queue else { return };
        if from_kernel
            && let Some(kept) = &session.flows
            && !kept.counts.received(&packet)
        {
            return;
        }
        let client = match ip {
            IpAddr::V4(_) => CLIENT_V4.into(),
            IpAddr::V6(_) => CLIENT_V6.into(),
        };
        nat::rewrite(&mut packet, Side::Destination, ip, client);
        queue.push(packet);
    }
}

pub(crate) struct Gateway {
    shared: Arc<Shared>,
    reader: AbortHandle,
    _rules: Rules,
    _forwarding: Forwarding,
}

/// Inbounds with the same pool share an interface. It also outlives a reload of the
/// configuration, so that clients can go on with their connections.
static GATEWAYS: Mutex<Vec<(Vec<IpNet>, Weak<Gateway>)>> = Mutex::new(Vec::new());

/// The names of all interfaces that this program has opened.
static NAMES: Mutex<BTreeSet<String>> = Mutex::new(BTreeSet::new());

fn free_name() -> Result<String> {
    // Unlike /sys, this always shows the network namespace of the program itself.
    let interfaces = std::fs::read_to_string("/proc/self/net/dev")?;
    let names: HashSet<_> = interfaces
        .lines()
        .filter_map(|line| Some(line.split_once(':')?.0.trim()))
        .collect();
    (0..1000)
        .map(|n| format!("lfp{n}"))
        .find(|name| !names.contains(name.as_str()))
        .context("no free name for a network interface")
}

impl Gateway {
    pub(crate) fn get(nets: &[IpNet]) -> Result<Arc<Self>> {
        let mut nets = nets.to_vec();
        nets.sort();
        let mut gateways = GATEWAYS.lock();
        gateways.retain(|(_, gateway)| gateway.strong_count() > 0);
        let running = gateways.iter().find(|(other, _)| *other == nets);
        if let Some(gateway) = running.and_then(|(_, gateway)| gateway.upgrade()) {
            return Ok(gateway);
        }
        let gateway = Arc::new(Self::open(&nets)?);
        gateways.push((nets, Arc::downgrade(&gateway)));
        Ok(gateway)
    }

    fn open(nets: &[IpNet]) -> Result<Self> {
        let pool = Pool::new(nets)?;
        networks::check(nets, &NAMES.lock())?;
        let name = free_name()?;
        NAMES.lock().insert(name.clone());
        let mut builder = DeviceBuilder::new().name(&name).mtu(MTU).enable(true);
        for net in nets {
            builder = match net {
                IpNet::V4(net) => builder.ipv4(pool.v4(OWN), net.prefix_len(), None),
                IpNet::V6(net) => match pool.v6(OWN) {
                    Some(own) => builder.ipv6(own, net.prefix_len()),
                    None => builder,
                },
            };
        }
        let device = builder
            .build_async()
            .context("lfp cannot open a TUN interface (check /dev/net/tun and CAP_NET_ADMIN)")?;
        // The rules come first: without them, forwarding would open the server's networks.
        let rules = Rules::install(&name, nets)?;
        let forwarding = Forwarding::enable(pool.v6.is_some())?;
        tracing::info!(device = %name, "lfp gateway is ready");
        let shared = Arc::new(Shared {
            device,
            pool,
            table: Mutex::default(),
        });
        let reader = tokio::spawn(read(shared.clone())).abort_handle();
        Ok(Self {
            shared,
            reader,
            _rules: rules,
            _forwarding: forwarding,
        })
    }

    pub(crate) fn has_ipv6(&self) -> bool {
        self.shared.pool.v6.is_some()
    }

    /// Gives the tunnel an address, or the one it had. Packets for it go to `queue`. Returns
    /// `None` if there is no free address.
    pub(crate) fn attach(
        self: &Arc<Self>,
        key: Key,
        user: usize,
        queue: Queue,
        ingress: &Ingress,
    ) -> Option<Attached> {
        let mut table = self.shared.table.lock();
        let slot = table.attach(&self.shared.pool, key, queue)?;
        let session = table.current(&slot)?;
        // After a reload, connections through the old configuration are gone.
        let kept = session.flows.take();
        let kept = kept.filter(|kept| Arc::ptr_eq(&kept.handler, &ingress.handler));
        let kept = session.flows.insert(kept.unwrap_or_else(|| {
            // The gateway owns the tunnel, and with it these flows.
            let shared = Arc::downgrade(&self.shared);
            let deliver: Deliver = Arc::new(move |packet| {
                if let Some(shared) = shared.upgrade() {
                    shared.deliver(packet, false);
                }
            });
            let flows = Flows::new(ingress.clone(), user, deliver);
            Kept {
                handler: ingress.handler.clone(),
                counts: flows.counts(),
                flows: Arc::new(flows.into()),
            }
        }));
        let flows = kept.flows.clone();
        drop(table);
        Some(Attached {
            gateway: self.clone(),
            slot,
            flows,
        })
    }
}

impl Drop for Gateway {
    fn drop(&mut self) {
        self.reader.abort();
    }
}

/// Passes packets from the internet to the tunnels.
async fn read(shared: Arc<Shared>) {
    let mut buf = vec![0; 65536];
    loop {
        let len = match shared.device.recv(&mut buf).await {
            Ok(len) => len,
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(error) => {
                tracing::error!(%error, "lfp gateway stopped");
                return;
            }
        };
        shared.deliver(buf[..len].to_vec(), true);
    }
}

/// The connection that a tunnel uses now.
pub(crate) struct Attached {
    gateway: Arc<Gateway>,
    slot: Slot,
    flows: SharedFlows,
}

impl Attached {
    /// Returns once the client has come back on another connection.
    pub(crate) async fn replaced(&self) {
        self.slot.replaced.cancelled().await;
    }

    /// Sends a packet of the client the way that the rules choose.
    pub(crate) async fn send(&self, packet: &mut [u8], allow_private: bool) {
        let shared = &self.gateway.shared;
        let Some(target) = nat::address(packet, Side::Destination) else {
            return;
        };
        let (client, own) = match target {
            IpAddr::V4(_) => (
                CLIENT_V4.into(),
                Some(shared.pool.v4(self.slot.number).into()),
            ),
            IpAddr::V6(_) => (
                CLIENT_V6.into(),
                shared.pool.v6(self.slot.number).map(IpAddr::V6),
            ),
        };
        let Some(own) = own else { return };
        if !may_reach(target, allow_private) || !nat::rewrite(packet, Side::Source, client, own) {
            return;
        }
        let mut flows = self.flows.lock().await;
        match flows.way(packet, own, target).await {
            Way::Kernel(count) => {
                if count.is_some_and(|count| !count.send(packet)) {
                    return flows.receive(packet.to_vec());
                }
                drop(flows);
            }
            Way::Stack => return flows.receive(packet.to_vec()),
            Way::Tunnel(passage) => {
                if !passage.send(packet) {
                    flows.receive(packet.to_vec());
                }
                return;
            }
        }
        if let Err(error) = shared.device.send(packet).await {
            tracing::debug!(%error, "the kernel refused a packet");
        }
    }

    /// The client has closed the tunnel, so its address is free.
    pub(crate) fn close(self) {
        self.gateway.shared.table.lock().remove(&self.slot);
    }
}

impl Drop for Attached {
    fn drop(&mut self) {
        let table = &self.gateway.shared.table;
        let mut table = table.lock();
        if table.current(&self.slot).is_none() {
            return;
        }
        table.detach(&self.slot);
        let (number, generation) = (self.slot.number, self.slot.generation);
        let slot = Slot {
            number,
            generation,
            replaced: self.slot.replaced.clone(),
        };
        // The runtime is gone when the program ends.
        if let Ok(runtime) = tokio::runtime::Handle::try_current() {
            let gateway = self.gateway.clone();
            runtime.spawn(async move {
                tokio::time::sleep(RESUME).await;
                gateway.shared.table.lock().remove(&slot);
            });
        }
    }
}

/// Addresses that only mean something to the server itself are never reachable. This includes
/// 169.254.169.254, where cloud providers hand out secrets.
fn may_reach(ip: IpAddr, allow_private: bool) -> bool {
    match ip {
        IpAddr::V4(ip) => {
            let [a, b, c, _] = ip.octets();
            let never = a == 0 || a >= 224 || ip.is_loopback() || ip.is_link_local();
            let private = ip.is_private()
                || a == 100 && b & 0xc0 == 64
                || a == 198 && b & 0xfe == 18
                || a == 192 && b == 0 && c == 0;
            !never && (allow_private || !private)
        }
        IpAddr::V6(ip) => {
            let first = ip.segments()[0];
            // 6to4 addresses contain an IPv4 address, which may be private.
            let public = first & 0xe000 == 0x2000 && first != 0x2002;
            public || allow_private && first & 0xfe00 == 0xfc00
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::link;

    fn pool(nets: &[&str]) -> Pool {
        let nets: Vec<IpNet> = nets.iter().map(|net| net.parse().unwrap()).collect();
        Pool::new(&nets).unwrap()
    }

    #[test]
    fn numbers_addresses() {
        let pool = pool(&["10.213.0.0/16", "fd00::/64"]);
        assert_eq!(pool.last, 65534);
        assert_eq!(pool.v4(258), Ipv4Addr::new(10, 213, 1, 2));
        assert_eq!(pool.number("10.213.1.2".parse().unwrap()), Some(258));
        assert_eq!(pool.number("fd00::102".parse().unwrap()), Some(258));
        assert_eq!(pool.number("10.212.0.1".parse().unwrap()), None);
        assert_eq!(pool.number("fd01::1".parse().unwrap()), None);
    }

    #[test]
    fn resumes_a_tunnel_and_frees_addresses() {
        let pool = pool(&["10.0.0.0/29"]);
        let mut table = Table::default();
        let attach =
            |table: &mut Table, id| table.attach(&pool, ([1; 16], [id; 16]), link::queue().0);
        let first = attach(&mut table, 1).unwrap();
        let again = attach(&mut table, 1).unwrap();
        assert_eq!(first.number, again.number);
        assert!(first.replaced.is_cancelled() && !again.replaced.is_cancelled());
        // The old connection ends later, and must not take the tunnel with it.
        table.detach(&first);
        table.remove(&first);
        assert!(table.current(&again).unwrap().queue.is_some());
        let others: Vec<_> = (2..=5).map(|id| attach(&mut table, id).unwrap()).collect();
        assert_eq!(
            others.iter().map(|s| s.number).collect::<Vec<_>>(),
            [3, 4, 5, 6]
        );
        assert!(attach(&mut table, 6).is_none());
        table.remove(&again);
        assert_eq!(attach(&mut table, 6).unwrap().number, 2);
    }

    #[test]
    fn keeps_clients_out_of_private_networks() {
        for (ip, public, private) in [
            ("1.1.1.1", true, true),
            ("192.0.2.1", true, true),
            ("10.0.0.1", false, true),
            ("172.17.0.1", false, true),
            ("100.64.0.1", false, true),
            ("127.0.0.1", false, false),
            ("169.254.169.254", false, false),
            ("0.0.0.0", false, false),
            ("224.0.0.1", false, false),
            ("255.255.255.255", false, false),
            ("2606:4700::1", true, true),
            ("fd00::1", false, true),
            ("::1", false, false),
            ("fe80::1", false, false),
            ("ff02::1", false, false),
            ("::ffff:10.0.0.1", false, false),
            ("2002:a00:1::1", false, false),
        ] {
            let ip = ip.parse().unwrap();
            assert_eq!(may_reach(ip, false), public, "{ip}");
            assert_eq!(may_reach(ip, true), private, "{ip}");
        }
    }
}
