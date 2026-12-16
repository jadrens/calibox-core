//! UDP port hopping. The client keeps one QUIC path to `server:port` and
//! sends each datagram to the current port of the configured set. The server
//! can listen on extra ports itself instead of relying on a DNAT rule.
use std::{
    collections::HashMap,
    fmt,
    io::{self, IoSliceMut},
    net::SocketAddr,
    pin::Pin,
    sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
    },
    task::{Context, Poll, Waker},
    time::{Duration, Instant},
};

use anyhow::{Context as _, Result, ensure};
use quinn::{
    AsyncUdpSocket, UdpPoller,
    udp::{RecvMeta, Transmit},
};
use rand::Rng;

pub const DEFAULT_INTERVAL: u64 = 30;
pub const MIN_INTERVAL: u64 = 5;
/// Sockets one inbound may open for its own hop ports.
pub const MAX_LISTEN_PORTS: usize = 256;
const MAX_ROUTES: usize = 16384;
const DRAIN_GRACE: Duration = Duration::from_secs(5);
const MAX_DRAINING: usize = 2;

pub type SocketFactory = Arc<dyn Fn() -> io::Result<Arc<dyn AsyncUdpSocket>> + Send + Sync>;

/// A port list such as `443,20000-20100`.
#[derive(Clone, Debug)]
pub struct Ports {
    ranges: Vec<(u16, u16)>,
    count: u32,
}

impl Ports {
    pub fn parse(spec: &str) -> Result<Self> {
        let mut ranges = Vec::new();
        for item in spec.split(',') {
            let (first, last) = item.split_once('-').unwrap_or((item, item));
            let first: u16 = first.trim().parse().context("invalid HY2 hop port")?;
            let last: u16 = last.trim().parse().context("invalid HY2 hop port")?;
            ensure!(first != 0 && first <= last, "invalid HY2 hop port range");
            ranges.push((first, last));
        }
        ranges.sort_unstable();
        for pair in ranges.windows(2) {
            ensure!(pair[0].1 < pair[1].0, "overlapping HY2 hop port ranges");
        }
        let count = ranges.iter().map(|(a, b)| u32::from(b - a) + 1).sum();
        Ok(Self { ranges, count })
    }

    pub fn len(&self) -> usize {
        self.count as usize
    }

    pub fn contains(&self, port: u16) -> bool {
        self.ranges.iter().any(|(a, b)| (*a..=*b).contains(&port))
    }

    pub fn iter(&self) -> impl Iterator<Item = u16> + '_ {
        self.ranges.iter().flat_map(|(a, b)| *a..=*b)
    }

    fn pick(&self) -> u16 {
        let mut index = rand::thread_rng().gen_range(0..self.count);
        for (first, last) in &self.ranges {
            let size = u32::from(last - first) + 1;
            if index < size {
                return first + index as u16;
            }
            index -= size;
        }
        unreachable!("index is below the port count")
    }
}

struct HopState {
    port: u16,
    next_hop: Instant,
    generation: u64,
    active: Arc<dyn AsyncUdpSocket>,
    draining: Vec<(Arc<dyn AsyncUdpSocket>, Instant)>,
    recv_waker: Option<Waker>,
}

/// Client side: QUIC addresses `server`, the wire uses the hop ports and rotates
/// to a fresh local UDP socket on each hop while draining the previous socket.
pub struct Client {
    server: SocketAddr,
    ports: Ports,
    interval: Duration,
    make_socket: SocketFactory,
    state: Mutex<HopState>,
}

impl fmt::Debug for Client {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Client")
            .field("server", &self.server)
            .field("ports", &self.ports)
            .field("interval", &self.interval)
            .finish()
    }
}

impl Client {
    pub fn new(
        inner: Arc<dyn AsyncUdpSocket>,
        server: SocketAddr,
        ports: Ports,
        interval: Duration,
        make_socket: SocketFactory,
    ) -> Self {
        let state = Mutex::new(HopState {
            port: ports.pick(),
            next_hop: Instant::now() + interval,
            generation: 0,
            active: inner,
            draining: Vec::new(),
            recv_waker: None,
        });
        Self {
            server,
            ports,
            interval,
            make_socket,
            state,
        }
    }

    fn active_and_port(&self) -> (Arc<dyn AsyncUdpSocket>, u16) {
        let mut state = self.state.lock().unwrap();
        let now = Instant::now();
        state.draining.retain(|(_, retire_at)| now < *retire_at);
        if now >= state.next_hop {
            let mut next = self.ports.pick();
            // A hop always moves when there is another port to move to.
            while next == state.port && self.ports.len() > 1 {
                next = self.ports.pick();
            }
            state.port = next;
            state.next_hop = now + self.interval;
            match (self.make_socket)() {
                Ok(fresh) => {
                    let old = std::mem::replace(&mut state.active, fresh);
                    let grace = self.interval.min(DRAIN_GRACE);
                    state.draining.push((old, now + grace));
                    while state.draining.len() > MAX_DRAINING {
                        state.draining.remove(0);
                    }
                    state.generation = state.generation.wrapping_add(1);
                    if let Some(waker) = state.recv_waker.take() {
                        waker.wake();
                    }
                }
                Err(error) => {
                    tracing::warn!(
                        %error,
                        "HY2 hop failed to open fresh local UDP socket, keeping current socket"
                    );
                }
            }
        }
        (state.active.clone(), state.port)
    }
}

struct ClientPoller {
    client: Arc<Client>,
    generation: u64,
    inner: Pin<Box<dyn UdpPoller>>,
}

impl fmt::Debug for ClientPoller {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ClientPoller")
            .field("generation", &self.generation)
            .finish()
    }
}

impl UdpPoller for ClientPoller {
    fn poll_writable(mut self: Pin<&mut Self>, cx: &mut Context) -> Poll<io::Result<()>> {
        let (generation, active) = {
            let state = self.client.state.lock().unwrap();
            (state.generation, state.active.clone())
        };
        if self.generation != generation {
            self.generation = generation;
            self.inner = active.create_io_poller();
        }
        self.inner.as_mut().poll_writable(cx)
    }
}

impl AsyncUdpSocket for Client {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        let (generation, active) = {
            let state = self.state.lock().unwrap();
            (state.generation, state.active.clone())
        };
        Box::pin(ClientPoller {
            client: self,
            generation,
            inner: active.create_io_poller(),
        })
    }

    fn try_send(&self, transmit: &Transmit) -> io::Result<()> {
        let (socket, port) = self.active_and_port();
        let mut destination = transmit.destination;
        if destination == self.server {
            destination.set_port(port);
        }
        socket.try_send(&Transmit {
            destination,
            ecn: transmit.ecn,
            contents: transmit.contents,
            segment_size: transmit.segment_size,
            src_ip: transmit.src_ip,
        })
    }

    fn poll_recv(
        &self,
        cx: &mut Context,
        bufs: &mut [IoSliceMut<'_>],
        meta: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        let (active, draining) = {
            let mut state = self.state.lock().unwrap();
            let now = Instant::now();
            state.draining.retain(|(_, retire_at)| now < *retire_at);
            state.recv_waker = Some(cx.waker().clone());
            let draining: Vec<_> = state.draining.iter().map(|(s, _)| s.clone()).collect();
            (state.active.clone(), draining)
        };
        let rewrite = |count: usize, meta: &mut [RecvMeta]| {
            for item in &mut meta[..count] {
                if item.addr.ip() == self.server.ip() && self.ports.contains(item.addr.port()) {
                    item.addr.set_port(self.server.port());
                }
            }
        };
        match active.poll_recv(cx, bufs, meta) {
            Poll::Ready(Ok(count)) => {
                rewrite(count, meta);
                return Poll::Ready(Ok(count));
            }
            Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
            Poll::Pending => {}
        }
        for old in draining {
            if let Poll::Ready(Ok(count)) = old.poll_recv(cx, bufs, meta) {
                rewrite(count, meta);
                return Poll::Ready(Ok(count));
            }
        }
        Poll::Pending
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.state.lock().unwrap().active.local_addr()
    }

    fn max_transmit_segments(&self) -> usize {
        self.state.lock().unwrap().active.max_transmit_segments()
    }

    fn max_receive_segments(&self) -> usize {
        self.state.lock().unwrap().active.max_receive_segments()
    }

    fn max_receive_batch(&self) -> usize {
        self.state.lock().unwrap().active.max_receive_batch()
    }

    fn may_fragment(&self) -> bool {
        self.state.lock().unwrap().active.may_fragment()
    }
}

/// Server side: several sockets behind one endpoint. A reply leaves through
/// the socket that last heard from that client, which is the only port a
/// client-side NAT lets back in.
#[derive(Debug)]
pub struct Listener {
    sockets: Vec<Arc<dyn AsyncUdpSocket>>,
    routes: Mutex<HashMap<SocketAddr, usize>>,
    next: AtomicUsize,
}

impl Listener {
    pub fn new(sockets: Vec<Arc<dyn AsyncUdpSocket>>) -> Self {
        assert!(!sockets.is_empty());
        Self {
            sockets,
            routes: Mutex::default(),
            next: AtomicUsize::new(0),
        }
    }
}

#[derive(Debug)]
struct Pollers(Vec<Pin<Box<dyn UdpPoller>>>);

impl UdpPoller for Pollers {
    fn poll_writable(mut self: Pin<&mut Self>, cx: &mut Context) -> Poll<io::Result<()>> {
        let mut ready = Poll::Ready(Ok(()));
        for poller in &mut self.0 {
            match poller.as_mut().poll_writable(cx) {
                Poll::Ready(Ok(())) => {}
                other => ready = other,
            }
        }
        ready
    }
}

impl AsyncUdpSocket for Listener {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        Box::pin(Pollers(
            self.sockets
                .iter()
                .map(|s| s.clone().create_io_poller())
                .collect(),
        ))
    }

    fn try_send(&self, transmit: &Transmit) -> io::Result<()> {
        let index = self
            .routes
            .lock()
            .unwrap()
            .get(&transmit.destination)
            .copied()
            .unwrap_or(0);
        self.sockets[index].try_send(transmit)
    }

    fn poll_recv(
        &self,
        cx: &mut Context,
        bufs: &mut [IoSliceMut<'_>],
        meta: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        let start = self.next.load(Ordering::Relaxed);
        // Every pending socket keeps the waker, so none is starved.
        for offset in 0..self.sockets.len() {
            let index = (start + offset) % self.sockets.len();
            match self.sockets[index].poll_recv(cx, bufs, meta) {
                Poll::Pending => {}
                Poll::Ready(Ok(count)) => {
                    self.next.store(index + 1, Ordering::Relaxed);
                    let mut routes = self.routes.lock().unwrap();
                    for meta in &meta[..count] {
                        if routes.get(&meta.addr) != Some(&index) {
                            if routes.len() >= MAX_ROUTES {
                                routes.clear();
                            }
                            routes.insert(meta.addr, index);
                        }
                    }
                    return Poll::Ready(Ok(count));
                }
                error => return error,
            }
        }
        Poll::Pending
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.sockets[0].local_addr()
    }

    fn max_transmit_segments(&self) -> usize {
        self.sockets[0].max_transmit_segments()
    }

    fn max_receive_segments(&self) -> usize {
        self.sockets[0].max_receive_segments()
    }

    fn max_receive_batch(&self) -> usize {
        self.sockets[0].max_receive_batch()
    }

    fn may_fragment(&self) -> bool {
        self.sockets[0].may_fragment()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_and_picks_ports() -> Result<()> {
        let ports = Ports::parse("443, 20000-20002")?;
        assert_eq!(ports.len(), 4);
        assert_eq!(ports.iter().collect::<Vec<_>>(), [443, 20000, 20001, 20002]);
        assert!(ports.contains(20001) && !ports.contains(444));
        let mut seen = std::collections::BTreeSet::new();
        for _ in 0..400 {
            seen.insert(ports.pick());
        }
        assert_eq!(
            seen.into_iter().collect::<Vec<_>>(),
            [443, 20000, 20001, 20002]
        );
        for spec in ["", "0", "2-1", "1-3,3-4", "a", "70000", "1,,2"] {
            assert!(Ports::parse(spec).is_err(), "{spec}");
        }
        Ok(())
    }

    #[tokio::test]
    async fn client_rotates_local_socket_and_drains_previous() -> Result<()> {
        use quinn::Runtime;

        let runtime = Arc::new(quinn::TokioRuntime);
        let peer_a = tokio::net::UdpSocket::bind("127.0.0.1:0").await?;
        let peer_b = tokio::net::UdpSocket::bind("127.0.0.1:0").await?;
        let port_a = peer_a.local_addr()?.port();
        let port_b = peer_b.local_addr()?.port();
        let ports = Ports::parse(&format!("{port_a},{port_b}"))?;
        let server = SocketAddr::from(([127, 0, 0, 1], port_a));

        let bind: SocketAddr = "127.0.0.1:0".parse()?;
        let initial = runtime.wrap_udp_socket(calibox_transport::net::udp_socket(bind)?)?;
        let factory_rt = runtime.clone();
        let client = Arc::new(Client::new(
            initial,
            server,
            ports,
            Duration::from_millis(60),
            Arc::new(move || {
                let raw = calibox_transport::net::udp_socket(bind)?;
                factory_rt.wrap_udp_socket(raw)
            }),
        ));

        async fn send_one(
            client: &Client,
            poller: &mut Pin<Box<dyn UdpPoller>>,
            destination: SocketAddr,
            payload: &[u8],
        ) -> io::Result<()> {
            loop {
                std::future::poll_fn(|cx| poller.as_mut().poll_writable(cx)).await?;
                match client.try_send(&Transmit {
                    destination,
                    ecn: None,
                    contents: payload,
                    segment_size: None,
                    src_ip: None,
                }) {
                    Ok(()) => return Ok(()),
                    Err(err) if err.kind() == io::ErrorKind::WouldBlock => continue,
                    Err(err) => return Err(err),
                }
            }
        }

        let mut poller = client.clone().create_io_poller();
        let first_local = client.local_addr()?;
        send_one(&client, &mut poller, server, b"first").await?;
        let mut buf_a = [0u8; 64];
        let mut buf_b = [0u8; 64];
        let (first_peer, first_from) = tokio::select! {
            r = peer_a.recv_from(&mut buf_a) => (&peer_a, r?.1),
            r = peer_b.recv_from(&mut buf_b) => (&peer_b, r?.1),
        };
        assert_eq!(first_from, first_local);

        tokio::time::sleep(Duration::from_millis(80)).await;
        send_one(&client, &mut poller, server, b"second").await?;
        let second_local = client.local_addr()?;
        assert_ne!(second_local, first_local, "local UDP port did not rotate");
        let (second_peer, second_from) = tokio::select! {
            r = peer_a.recv_from(&mut buf_a) => (&peer_a, r?.1),
            r = peer_b.recv_from(&mut buf_b) => (&peer_b, r?.1),
        };
        assert_eq!(second_from, second_local);
        assert_ne!(
            first_peer.local_addr()?.port(),
            second_peer.local_addr()?.port()
        );

        // An in-flight reply sent to the OLD local socket is still received while draining.
        first_peer.send_to(b"late-reply", first_local).await?;
        let mut recv_buf = [0u8; 64];
        let mut meta = [RecvMeta::default()];
        let count = std::future::poll_fn(|cx| {
            let mut slices = [IoSliceMut::new(&mut recv_buf)];
            client.poll_recv(cx, &mut slices, &mut meta)
        })
        .await?;
        assert_eq!(count, 1);
        assert_eq!(&recv_buf[..meta[0].len], b"late-reply");
        assert_eq!(meta[0].addr, server);
        Ok(())
    }
}
