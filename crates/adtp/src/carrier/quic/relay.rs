//! Hands the datagrams of strangers to a real HTTP/3 site and its answers back, so that whoever
//! looks at the port finds that site.
//!
//! Every address gets a socket of its own towards the site. The site sees each stranger as one
//! client and does the rest: handshakes, resets, version negotiation, changes of address.

use std::collections::{BTreeMap, HashMap};
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicU16, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use calibox_transport::net::{BindOptions, is_local_ip, resolve_host, udp_socket_with_bind};
use rand::rngs::{OsRng, StdRng};
use rand::{RngCore, SeedableRng};
use tokio::net::UdpSocket;
use tokio::sync::{OwnedSemaphorePermit, Semaphore, mpsc};
use tokio::task::AbortHandle;

use super::client::Initials;
use super::packet::{connection_ids_of, is_long};
use super::shape::{Shape, Shapes};
use super::{CID, Cid, tls};
use crate::carrier::PacketCarrier;
use crate::carrier::udp::UdpCarrier;
use crate::clock::Instant;
use crate::error::{AdtpError, Result};

const MAX_FLOWS: usize = 512;
/// A flood from forged addresses costs no more sockets than this.
const NEW_FLOWS_PER_SECOND: usize = 256;
/// Datagrams that wait for one flow, and bytes that wait for all of them.
const QUEUE: usize = 32;
const MAX_HELD: usize = 4 << 20;
/// A flow ends when the stranger has been quiet for this long.
const IDLE: Duration = Duration::from_secs(60);
const IDLE_UNPROVEN: Duration = Duration::from_secs(10);
/// Bytes sent to an unproven address for each byte received from it (RFC 9000 §8).
const AMPLIFICATION: usize = 3;
const RESOLVE_AGAIN: Duration = Duration::from_secs(300);
const RETRY_RESOLVING: Duration = Duration::from_secs(10);
const MAX_DATAGRAM: usize = 9216;
/// How long the site may take for its first datagram, and for each one after it.
const FIRST_ANSWER: Duration = Duration::from_secs(1);
const NEXT_ANSWER: Duration = Duration::from_millis(100);
/// Together they stay below the time after which the site would repeat itself.
const ALL_ANSWERS: Duration = Duration::from_millis(400);
/// A shorter connection ID could be guessed.
const MIN_PROOF: usize = 4;

/// Where the site is: `host:port`, or only a port on this machine.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Target {
    host: String,
    port: u16,
}

impl Target {
    pub(crate) fn parse(raw: &str) -> Option<Self> {
        let raw = raw.trim();
        let (host, port) = match raw.rsplit_once(':') {
            Some((host, port)) => (host, port),
            None => ("127.0.0.1", raw),
        };
        let port = port.parse().ok().filter(|&port| port > 0)?;
        let inner = host.strip_prefix('[').and_then(|h| h.strip_suffix(']'));
        if let Some(ip) = inner {
            ip.parse::<std::net::Ipv6Addr>().ok()?;
        } else if host.is_empty() || host.contains([':', '/', '[', ']', ' ']) {
            return None;
        }
        Some(Self {
            host: inner.unwrap_or(host).to_owned(),
            port,
        })
    }

    pub(crate) fn host(&self) -> &str {
        &self.host
    }

    pub(crate) const fn port(&self) -> u16 {
        self.port
    }
}

/// `address` leads back to the socket that listens on `listen`.
pub(crate) fn is_listener(address: SocketAddr, listen: SocketAddr) -> bool {
    let (ip, own) = (address.ip().to_canonical(), listen.ip().to_canonical());
    address.port() == listen.port()
        && (ip.is_unspecified()
            || ip == own
            || own.is_unspecified() && (ip.is_loopback() || is_local_ip(ip)))
}

/// How to reach the site at `ip`. The interface of the listener does not lead to this machine.
pub(crate) fn bind_for(ip: IpAddr, bind: &BindOptions) -> BindOptions {
    let mut bind = bind.clone();
    if ip.to_canonical().is_loopback() || is_local_ip(ip) {
        bind.interface = None;
    }
    bind
}

struct Flow {
    id: u64,
    queue: mpsc::Sender<(Vec<u8>, OwnedSemaphorePermit)>,
    /// The local port towards the site, `0` until there is one.
    port: Arc<AtomicU16>,
    task: AbortHandle,
}

#[derive(Default)]
struct Flows {
    by_client: HashMap<SocketAddr, Flow>,
    /// Flows whose address is not proven, oldest first.
    unproven: BTreeMap<u64, SocketAddr>,
    last_id: u64,
    second: Option<Instant>,
    opened: usize,
}

impl Flows {
    /// Make room for one more flow. Proven strangers stay.
    fn admit(&mut self, now: Instant) -> bool {
        if self
            .second
            .is_none_or(|at| now.duration_since(at) >= Duration::from_secs(1))
        {
            self.second = Some(now);
            self.opened = 0;
        }
        if self.opened >= NEW_FLOWS_PER_SECOND {
            return false;
        }
        if self.by_client.len() >= MAX_FLOWS {
            let Some((_, oldest)) = self.unproven.pop_first() else {
                return false;
            };
            if let Some(flow) = self.by_client.remove(&oldest) {
                flow.task.abort();
            }
        }
        self.opened += 1;
        true
    }

    fn end(&mut self, client: SocketAddr, id: u64) {
        self.unproven.remove(&id);
        if self.by_client.get(&client).is_some_and(|f| f.id == id) {
            self.by_client.remove(&client);
        }
    }
}

struct Shared {
    udp: Arc<UdpCarrier>,
    listen: SocketAddr,
    target: Target,
    bind: BindOptions,
    /// Addresses of the site, and when to look them up again.
    site: Mutex<(Vec<SocketAddr>, Option<Instant>)>,
    /// The address that answered last.
    answered: Mutex<Option<SocketAddr>>,
    flows: Mutex<Flows>,
    held: Arc<Semaphore>,
    measuring: Mutex<Vec<AbortHandle>>,
}

pub(super) struct Relay(Arc<Shared>);

impl Drop for Relay {
    fn drop(&mut self) {
        self.close();
    }
}

impl Relay {
    pub(super) fn close(&self) {
        let mut flows = self.0.flows.lock().unwrap();
        for flow in flows.by_client.values() {
            flow.task.abort();
        }
        flows.by_client.clear();
        flows.unproven.clear();
        let mut measuring = self.0.measuring.lock().unwrap();
        for task in measuring.iter() {
            task.abort();
        }
        measuring.clear();
    }
    pub(super) fn new(udp: Arc<UdpCarrier>, target: &str, bind: BindOptions) -> Result<Self> {
        let target = Target::parse(target)
            .ok_or_else(|| AdtpError::InvalidConfig("invalid target".into()))?;
        let listen = udp.local_addr()?;
        if let Ok(ip) = target.host.parse::<IpAddr>()
            && is_listener(SocketAddr::new(ip, target.port), listen)
        {
            return Err(AdtpError::InvalidConfig(
                "target is the address of the listener itself".into(),
            ));
        }
        Ok(Self(Arc::new(Shared {
            udp,
            listen,
            target,
            bind,
            site: Mutex::default(),
            answered: Mutex::default(),
            flows: Mutex::default(),
            held: Arc::new(Semaphore::new(MAX_HELD)),
            measuring: Mutex::default(),
        })))
    }

    /// The name in `target`, unless that is an address.
    pub(super) fn site_name(&self) -> Option<&str> {
        let host = &self.0.target.host;
        host.parse::<IpAddr>().is_err().then_some(host)
    }

    /// See how the site answers a ClientHello with the server name `name`.
    pub(super) fn measure(&self, name: String, shapes: Arc<Shapes>) {
        let shared = Arc::clone(&self.0);
        let task = tokio::spawn(async move {
            match shared.ask(&name).await {
                Some(shape) => shapes.put(&name, shape, &mut StdRng::from_entropy()),
                None => {
                    tracing::debug!(name, "adtp-udp-quic target gave no usable handshake");
                }
            }
        });
        let mut measuring = self.0.measuring.lock().unwrap();
        measuring.retain(|task| !task.is_finished());
        measuring.push(task.abort_handle());
    }

    /// Pass one datagram on without waiting. What does not fit is dropped.
    pub(super) fn offer(&self, client: SocketAddr, datagram: &[u8]) {
        let shared = &self.0;
        let Ok(permit) = Arc::clone(&shared.held).try_acquire_many_owned(datagram.len() as u32)
        else {
            return;
        };
        let mut flows = shared.flows.lock().unwrap();
        if let Some(flow) = flows.by_client.get(&client) {
            let _ = flow.queue.try_send((datagram.to_vec(), permit));
            return;
        }
        if shared.is_echo(&flows, client) || !flows.admit(Instant::now()) {
            return;
        }
        let (queue, datagrams) = mpsc::channel(QUEUE);
        let _ = queue.try_send((datagram.to_vec(), permit));
        flows.last_id += 1;
        let id = flows.last_id;
        let port = Arc::new(AtomicU16::new(0));
        let task = tokio::spawn(run(
            Arc::clone(shared),
            client,
            id,
            Arc::clone(&port),
            datagrams,
        ));
        flows.unproven.insert(id, client);
        let flow = Flow {
            id,
            queue,
            port,
            task: task.abort_handle(),
        };
        flows.by_client.insert(client, flow);
    }
}

async fn run(
    shared: Arc<Shared>,
    client: SocketAddr,
    id: u64,
    port: Arc<AtomicU16>,
    datagrams: mpsc::Receiver<(Vec<u8>, OwnedSemaphorePermit)>,
) {
    if let Some(site) = shared.connect().await {
        if let Ok(local) = site.local_addr() {
            port.store(local.port(), Ordering::Relaxed);
        }
        shared.forward(client, id, &site, datagrams).await;
    } else {
        // Without a site the flow stays for a while, so that a flood does not look it up each time.
        drop(datagrams);
        tokio::time::sleep(IDLE_UNPROVEN).await;
    }
    shared.flows.lock().unwrap().end(client, id);
}

impl Shared {
    /// A datagram of ours came back: the target leads to this port in a way nobody could see, for
    /// example through a port forwarding.
    fn is_echo(&self, flows: &Flows, client: SocketAddr) -> bool {
        let ip = client.ip().to_canonical();
        flows
            .by_client
            .values()
            .any(|flow| flow.port.load(Ordering::Relaxed) == client.port())
            && (is_local_ip(ip) || self.site.lock().unwrap().0.iter().any(|s| s.ip() == ip))
    }

    async fn addresses(&self) -> Vec<SocketAddr> {
        let now = Instant::now();
        {
            let site = self.site.lock().unwrap();
            if site.1.is_some_and(|until| now < until) {
                return site.0.clone();
            }
        }
        let found = resolve_host(&self.target.host, self.target.port, None).await;
        let found = found.and_then(|all| self.bind.filter_addresses(&all));
        let mut site = self.site.lock().unwrap();
        match found {
            Ok(mut all) => {
                all.retain(|&address| {
                    let own = is_listener(address, self.listen);
                    if own {
                        tracing::warn!(%address, "adtp-udp-quic target is the listener itself; ignored");
                    }
                    !own
                });
                let answered = *self.answered.lock().unwrap();
                all.sort_by_key(|&address| Some(address) != answered);
                *site = (all, Some(now + RESOLVE_AGAIN));
            }
            Err(error) => {
                tracing::warn!(%error, "adtp-udp-quic target cannot be resolved");
                site.1 = Some(now + RETRY_RESOLVING);
            }
        }
        site.0.clone()
    }

    async fn connect_to(&self, address: SocketAddr) -> Option<UdpSocket> {
        let dial = async || -> io::Result<UdpSocket> {
            let bind = bind_for(address.ip(), &self.bind);
            let socket = udp_socket_with_bind(address.is_ipv4(), &bind)?;
            let socket = UdpSocket::from_std(socket)?;
            socket.connect(address).await?;
            Ok(socket)
        };
        dial()
            .await
            .inspect_err(|error| {
                tracing::debug!(%error, %address, "adtp-udp-quic target is not reachable");
            })
            .ok()
    }

    async fn connect(&self) -> Option<UdpSocket> {
        for address in self.addresses().await {
            if let Some(socket) = self.connect_to(address).await {
                return Some(socket);
            }
        }
        None
    }

    /// Ask the addresses in turn. The first one that answers is used from then on.
    async fn ask(&self, name: &str) -> Option<Shape> {
        for address in self.addresses().await {
            if let Some(shape) = self.ask_at(address, name).await {
                *self.answered.lock().unwrap() = Some(address);
                let mut site = self.site.lock().unwrap();
                site.0.sort_by_key(|&other| other != address);
                return Some(shape);
            }
        }
        None
    }

    async fn ask_at(&self, address: SocketAddr, name: &str) -> Option<Shape> {
        let site = self.connect_to(address).await?;
        let mut dcid = [0; CID];
        OsRng.fill_bytes(&mut dcid);
        let dcid = Cid::from(dcid);
        let hello = tls::client_hello(&mut OsRng, name, tls::Form::Full(&[]));
        let mut initials = Initials::new(dcid, hello);
        let mut answers: Vec<Vec<u8>> = Vec::new();
        let mut buf = vec![0; MAX_DATAGRAM];
        for _ in 0..2 {
            for datagram in initials.flight() {
                site.send(&datagram).await.ok()?;
            }
            let start = Instant::now();
            loop {
                let until = match answers.len() {
                    0 => start + FIRST_ANSWER,
                    _ => (Instant::now() + NEXT_ANSWER).min(start + FIRST_ANSWER + ALL_ANSWERS),
                };
                match tokio::time::timeout_at(until, site.recv(&mut buf)).await {
                    Ok(Ok(n)) => answers.push(buf[..n].to_vec()),
                    Ok(Err(_)) => return None,
                    Err(_) => break,
                }
            }
            if !answers.is_empty() {
                break;
            }
        }
        // CONNECTION_CLOSE without an error, so that the site does not wait for us.
        let scid = connection_ids_of(answers.first()?)?.1;
        let close = initials.reply(scid, vec![0x1c, 0, 0, 0]);
        let _ = site.send(&close).await;
        Shape::read(&answers, &dcid)
    }

    async fn forward(
        &self,
        client: SocketAddr,
        id: u64,
        site: &UdpSocket,
        mut datagrams: mpsc::Receiver<(Vec<u8>, OwnedSemaphorePermit)>,
    ) {
        let mut buf = vec![0; MAX_DATAGRAM];
        // The connection ID the site chose. A stranger that uses it has received it.
        let mut chosen = Vec::new();
        let (mut proven, mut received, mut sent) = (false, 0usize, 0usize);
        let mut last = Instant::now();
        loop {
            let idle = if proven { IDLE } else { IDLE_UNPROVEN };
            tokio::select! {
                item = datagrams.recv() => {
                    let Some((datagram, _held)) = item else { return };
                    last = Instant::now();
                    received = received.saturating_add(datagram.len());
                    if !proven && chosen.len() >= MIN_PROOF && uses(&datagram, &chosen) {
                        proven = true;
                        self.flows.lock().unwrap().unproven.remove(&id);
                    }
                    let _ = site.send(&datagram).await;
                }
                got = site.recv(&mut buf) => {
                    let Ok(n) = got else {
                        // Nothing listens there, or no route leads there. Clients see silence.
                        tokio::time::sleep(Duration::from_millis(20)).await;
                        continue;
                    };
                    if let Some((_, scid)) = connection_ids_of(&buf[..n]) {
                        chosen = scid.to_vec();
                    }
                    if n == buf.len() || !proven && sent + n > AMPLIFICATION * received {
                        continue;
                    }
                    sent = sent.saturating_add(n);
                    let _ = self.udp.inner_socket().send_to(&buf[..n], client).await;
                }
                () = tokio::time::sleep_until(last + idle) => return,
            }
        }
    }
}

fn uses(datagram: &[u8], cid: &[u8]) -> bool {
    if is_long(datagram) {
        connection_ids_of(datagram).is_some_and(|(dcid, _)| dcid == cid)
    } else {
        datagram.get(1..).is_some_and(|rest| rest.starts_with(cid))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_interface_leads_to_sites_elsewhere_only() {
        let bind = BindOptions::default()
            .with_interface(Some("eth0"))
            .with_routing_mark(Some(7));
        let to = |ip: &str| bind_for(ip.parse().unwrap(), &bind);
        assert_eq!(to("192.0.2.1").interface.as_deref(), Some("eth0"));
        for here in ["127.0.0.1", "::1", "::ffff:127.0.0.1"] {
            assert_eq!(to(here).interface, None);
            assert_eq!(to(here).routing_mark, Some(7));
        }
    }

    #[test]
    fn a_target_is_a_host_with_a_port_or_a_local_port() {
        let target = |host: &str, port| {
            Some(Target {
                host: host.into(),
                port,
            })
        };
        assert_eq!(Target::parse(" 8443 "), target("127.0.0.1", 8443));
        assert_eq!(
            Target::parse("www.example.com:443"),
            target("www.example.com", 443)
        );
        assert_eq!(Target::parse("192.0.2.1:443"), target("192.0.2.1", 443));
        assert_eq!(
            Target::parse("[2001:db8::1]:443"),
            target("2001:db8::1", 443)
        );
        for bad in [
            "",
            "0",
            "65536",
            ":443",
            "www.example.com",
            "www.example.com:",
            "www.example.com:0",
            "2001:db8::1:443",
            "[www.example.com]:443",
            "/run/site.sock",
            "https://www.example.com:443",
        ] {
            assert_eq!(Target::parse(bad), None, "{bad}");
        }
    }

    #[test]
    fn the_listener_is_not_a_site() {
        let is = |target: &str, listen: &str| {
            is_listener(target.parse().unwrap(), listen.parse().unwrap())
        };
        assert!(is("127.0.0.1:443", "0.0.0.0:443"));
        assert!(is("[::1]:443", "[::]:443"));
        assert!(is("[::ffff:127.0.0.1]:443", "[::]:443"));
        assert!(is("0.0.0.0:443", "192.0.2.1:443"));
        assert!(is("192.0.2.1:443", "192.0.2.1:443"));
        assert!(!is("127.0.0.1:443", "192.0.2.1:443"));
        assert!(!is("127.0.0.1:8443", "0.0.0.0:443"));
        assert!(!is("192.0.2.1:443", "0.0.0.0:443"));
    }

    #[tokio::test]
    async fn the_number_of_flows_is_bounded() {
        let (client, now) = (
            |n: u32| SocketAddr::from((n.to_be_bytes(), 1)),
            Instant::now(),
        );
        let mut flows = Flows::default();
        let add = |flows: &mut Flows, n: u32, second: u64| {
            let admitted = flows.admit(now + Duration::from_secs(second));
            if admitted {
                flows.last_id += 1;
                let id = flows.last_id;
                flows.unproven.insert(id, client(n));
                let flow = Flow {
                    id,
                    queue: mpsc::channel(1).0,
                    port: Arc::default(),
                    task: tokio::spawn(async {}).abort_handle(),
                };
                flows.by_client.insert(client(n), flow);
            }
            admitted
        };
        for n in 0..NEW_FLOWS_PER_SECOND as u32 {
            assert!(add(&mut flows, n, 0));
        }
        assert!(!add(&mut flows, 1000, 0));
        // The first one proves its address, and stays when the others go.
        flows.unproven.remove(&1);
        for n in 0..2000 {
            assert!(add(&mut flows, 1000 + n, 1 + u64::from(n) / 200));
            assert!(flows.by_client.len() <= MAX_FLOWS);
        }
        assert!(flows.by_client.contains_key(&client(0)));
        assert!(!flows.by_client.contains_key(&client(1)));
        assert_eq!(flows.unproven.len(), MAX_FLOWS - 1);
        flows.unproven.clear();
        assert!(!add(&mut flows, 5000, 100));
    }
}
