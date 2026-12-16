//! UDP port hopping. The client keeps one QUIC path to `server:port` and
//! sends each datagram to the current port of the configured set. The server
//! can listen on extra ports itself instead of relying on a DNAT rule.
use std::{
    collections::HashMap,
    io::{self, IoSliceMut},
    net::SocketAddr,
    pin::Pin,
    sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
    },
    task::{Context, Poll},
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

/// Client side: QUIC addresses `server`, the wire uses the hop ports.
#[derive(Debug)]
pub struct Client {
    inner: Arc<dyn AsyncUdpSocket>,
    server: SocketAddr,
    ports: Ports,
    interval: Duration,
    current: Mutex<(u16, Instant)>,
}

impl Client {
    pub fn new(
        inner: Arc<dyn AsyncUdpSocket>,
        server: SocketAddr,
        ports: Ports,
        interval: Duration,
    ) -> Self {
        let current = Mutex::new((ports.pick(), Instant::now() + interval));
        Self {
            inner,
            server,
            ports,
            interval,
            current,
        }
    }

    fn port(&self) -> u16 {
        let mut current = self.current.lock().unwrap();
        let now = Instant::now();
        if now >= current.1 {
            let mut next = self.ports.pick();
            // A hop always moves when there is another port to move to.
            while next == current.0 && self.ports.len() > 1 {
                next = self.ports.pick();
            }
            *current = (next, now + self.interval);
        }
        current.0
    }
}

impl AsyncUdpSocket for Client {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        self.inner.clone().create_io_poller()
    }

    fn try_send(&self, transmit: &Transmit) -> io::Result<()> {
        let mut destination = transmit.destination;
        if destination == self.server {
            destination.set_port(self.port());
        }
        self.inner.try_send(&Transmit {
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
        let result = self.inner.poll_recv(cx, bufs, meta);
        if let Poll::Ready(Ok(count)) = result {
            for meta in &mut meta[..count] {
                if meta.addr.ip() == self.server.ip() && self.ports.contains(meta.addr.port()) {
                    meta.addr.set_port(self.server.port());
                }
            }
        }
        result
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.inner.local_addr()
    }

    fn max_transmit_segments(&self) -> usize {
        self.inner.max_transmit_segments()
    }

    fn max_receive_segments(&self) -> usize {
        self.inner.max_receive_segments()
    }

    fn max_receive_batch(&self) -> usize {
        self.inner.max_receive_batch()
    }

    fn may_fragment(&self) -> bool {
        self.inner.may_fragment()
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
}
