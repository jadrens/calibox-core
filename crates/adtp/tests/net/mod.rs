//! A network in memory. With a paused clock its delays are exact, and cost no time.
#![allow(dead_code)]

use std::collections::{BTreeMap, HashMap};
use std::io;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use calibox_adtp::carrier::{CarrierFuture, PacketCarrier};
use calibox_adtp::{
    AdtpListener, AdtpMode, CarrierFactory, CipherSuite, ClientConfig, ServerConfig,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::Notify;
use tokio::time::Instant;

pub const SERVER: &str = "10.0.0.2:443";
pub const PSK: [u8; 32] = [0x42; 32];

/// What happens to a packet: extra delay, or `None` if it gets lost.
type Rule = Box<dyn FnMut(SocketAddr, SocketAddr, &[u8]) -> Option<Duration> + Send>;

/// Settings that fit together, all with the same key if there is one.
pub fn configs(mode: AdtpMode, cipher: CipherSuite, psk: bool) -> (ServerConfig, ClientConfig) {
    let server = ServerConfig {
        psks: if psk { vec![PSK] } else { Vec::new() },
        cipher,
        mode,
        ..Default::default()
    };
    let client = ClientConfig {
        server_addr: SERVER.parse().unwrap(),
        psk: psk.then_some(PSK),
        cipher,
        mode,
        ..Default::default()
    };
    (server, client)
}

#[derive(Default)]
struct Inbox {
    packets: Mutex<BTreeMap<(Instant, u64), (Vec<u8>, SocketAddr)>>,
    arrived: Notify,
}

pub struct Net {
    one_way: Duration,
    ends: Mutex<HashMap<SocketAddr, Arc<Inbox>>>,
    rule: Mutex<Rule>,
    sent: AtomicU64,
    /// Streams and datagrams that reached a server.
    pub flows: AtomicU64,
    /// Room in the first segment of a client, for a network with TCP Fast Open.
    pub syn_room: Mutex<Option<usize>>,
    /// When each of these segments was sent, and how many packets were in it.
    pub syns: Mutex<Vec<(Instant, usize)>>,
}

impl Net {
    pub fn new(one_way: Duration) -> Arc<Self> {
        Arc::new(Self {
            one_way,
            ends: Mutex::default(),
            rule: Mutex::new(Box::new(|_, _, _| Some(Duration::ZERO))),
            sent: AtomicU64::new(0),
            flows: AtomicU64::new(0),
            syn_room: Mutex::default(),
            syns: Mutex::default(),
        })
    }

    pub fn set_rule(
        &self,
        rule: impl FnMut(SocketAddr, SocketAddr, &[u8]) -> Option<Duration> + Send + 'static,
    ) {
        *self.rule.lock().unwrap() = Box::new(rule);
    }

    pub fn lossless(&self) {
        self.set_rule(|_, _, _| Some(Duration::ZERO));
    }

    /// Take over an address. Whoever had it before is cut off, like a process that ended.
    pub fn bind(self: &Arc<Self>, addr: SocketAddr) -> Arc<End> {
        let inbox = Arc::new(Inbox::default());
        self.ends.lock().unwrap().insert(addr, inbox.clone());
        Arc::new(End {
            net: self.clone(),
            addr,
            inbox,
        })
    }

    /// Every client connection gets a port of its own, from 10.0.0.1:1000 on.
    pub fn factory(self: &Arc<Self>) -> CarrierFactory {
        let net = self.clone();
        let port = Arc::new(AtomicU64::new(1000));
        Arc::new(move |_| {
            let port = port.fetch_add(1, Ordering::Relaxed);
            let end = net.bind(format!("10.0.0.1:{port}").parse().unwrap());
            Box::pin(async move { Ok(end as Arc<dyn PacketCarrier>) })
        })
    }

    /// Start a server that echoes every stream and datagram. A second call restarts it: the new one knows
    /// nothing of the connections of the old one.
    pub fn serve(self: &Arc<Self>, config: ServerConfig) -> Arc<AtomicU64> {
        let carrier = self.bind(SERVER.parse().unwrap());
        let listener = AdtpListener::with_carrier(config, carrier).unwrap();
        let accepted = Arc::new(AtomicU64::new(0));
        let count = accepted.clone();
        let net = self.clone();
        tokio::spawn(async move {
            while let Ok(conn) = listener.accept().await {
                count.fetch_add(1, Ordering::Relaxed);
                let (net, datagrams) = (net.clone(), conn.clone());
                let echoed = net.clone();
                tokio::spawn(async move {
                    while let Ok(data) = datagrams.recv_datagram().await {
                        echoed.flows.fetch_add(1, Ordering::Relaxed);
                        let _ = datagrams.send_datagram(data);
                    }
                });
                tokio::spawn(async move {
                    while let Ok(stream) = conn.accept_stream().await {
                        net.flows.fetch_add(1, Ordering::Relaxed);
                        tokio::spawn(async move {
                            let (mut r, mut w) = tokio::io::split(stream);
                            let mut buf = vec![0; 16 * 1024];
                            while let Ok(n @ 1..) = r.read(&mut buf).await {
                                if w.write_all(&buf[..n]).await.is_err() {
                                    return;
                                }
                                let _ = w.flush().await;
                            }
                            let _ = w.shutdown().await;
                        });
                    }
                });
            }
        });
        accepted
    }
}

pub struct End {
    net: Arc<Net>,
    addr: SocketAddr,
    inbox: Arc<Inbox>,
}

impl PacketCarrier for End {
    fn max_inner_payload(&self, link_mtu: usize, _is_ipv6: bool) -> usize {
        link_mtu - 28
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        Ok(self.addr)
    }

    fn send_inner<'a>(&'a self, dst: SocketAddr, packet: &'a [u8]) -> CarrierFuture<'a, ()> {
        let net = &self.net;
        let ends = net.ends.lock().unwrap();
        let current = ends
            .get(&self.addr)
            .is_some_and(|i| Arc::ptr_eq(i, &self.inbox));
        if current
            && let Some(extra) = (net.rule.lock().unwrap())(self.addr, dst, packet)
            && let Some(to) = ends.get(&dst)
        {
            let at = Instant::now() + net.one_way + extra;
            let order = net.sent.fetch_add(1, Ordering::Relaxed);
            let mut packets = to.packets.lock().unwrap();
            packets.insert((at, order), (packet.to_vec(), self.addr));
            to.arrived.notify_one();
        }
        Box::pin(async { Ok(()) })
    }

    fn syn_room(&self, _dst: SocketAddr) -> Option<usize> {
        *self.net.syn_room.lock().unwrap()
    }

    fn send_first<'a>(&'a self, dst: SocketAddr, packets: &'a [&'a [u8]]) -> CarrierFuture<'a, ()> {
        let mut syns = self.net.syns.lock().unwrap();
        syns.push((Instant::now(), packets.len()));
        Box::pin(async move {
            for packet in packets {
                self.send_inner(dst, packet).await?;
            }
            Ok(())
        })
    }

    fn recv_inner<'a>(&'a self, buf: &'a mut [u8]) -> CarrierFuture<'a, (usize, SocketAddr)> {
        Box::pin(async move {
            loop {
                let next = {
                    let mut packets = self.inbox.packets.lock().unwrap();
                    match packets.first_entry() {
                        Some(first) if first.key().0 <= Instant::now() => {
                            let (packet, src) = first.remove();
                            buf[..packet.len()].copy_from_slice(&packet);
                            return Ok((packet.len(), src));
                        }
                        first => first.map(|f| f.key().0),
                    }
                };
                tokio::select! {
                    () = self.inbox.arrived.notified() => {}
                    () = async { tokio::time::sleep_until(next.unwrap()).await }, if next.is_some() => {}
                }
            }
        })
    }
}
