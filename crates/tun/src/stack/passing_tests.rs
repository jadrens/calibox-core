use super::{Config, Dispatcher, MemDevice, run_tun};
use anyhow::{Result, bail};
use async_trait::async_trait;
use calibox_transport::{Deliver, Flow, Handler, PacketFlow, Path, Stream};
use etherparse::{IpSlice, PacketBuilder, TcpSlice};
use parking_lot::Mutex;
use std::{
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering::Relaxed},
    },
    time::Duration,
};
use tokio::{sync::mpsc, time::timeout};

/// Port 22 has a tunnel, the one of port 23 does not work, and the rest is for the stack.
#[derive(Default)]
struct Rules {
    no_tunnels: bool,
    asked: Mutex<Vec<Flow>>,
    sent: Arc<Mutex<Vec<Vec<u8>>>>,
    deliver: Mutex<Option<Deliver>>,
    closed: Arc<AtomicBool>,
}

struct Tunnel(Arc<Mutex<Vec<Vec<u8>>>>, Arc<AtomicBool>);

impl PacketFlow for Tunnel {
    fn send(&self, packet: Vec<u8>) -> bool {
        self.0.lock().push(packet);
        !self.is_closed()
    }
    fn is_closed(&self) -> bool {
        self.1.load(Relaxed)
    }
}

#[async_trait]
impl Handler for Rules {
    async fn connect(&self, _: Flow) -> Result<Stream> {
        Ok(Box::new(tokio::io::duplex(64).0))
    }
    fn has_tunnels(&self) -> bool {
        !self.no_tunnels
    }
    async fn path(&self, flow: &Flow, network: &'static str) -> Path {
        assert_eq!(network, "tcp");
        self.asked.lock().push(flow.clone());
        // The packet is sent again in the meantime.
        tokio::time::sleep(Duration::from_millis(20)).await;
        match flow.target.port {
            22 | 23 => Path::Tunnel,
            _ => Path::Handler,
        }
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
        Ok(Some(Box::new(Tunnel(
            self.sent.clone(),
            self.closed.clone(),
        ))))
    }
}

const CLIENT: [u8; 4] = [192, 0, 2, 10];
const TARGET: [u8; 4] = [198, 51, 100, 20];

fn packet(port: u16, number: u32, confirms: Option<u32>) -> Vec<u8> {
    let tcp = PacketBuilder::ipv4(CLIENT, TARGET, 64).tcp(41000, port, number, 65535);
    let tcp = match confirms {
        Some(number) => tcp.ack(number),
        // As a system that asks for ECN does it.
        None => (tcp.syn().ece().cwr())
            .options_raw(&[2, 4, 5, 180, 4, 2, 1, 1])
            .unwrap(),
    };
    let mut packet = Vec::new();
    tcp.write(&mut packet, &[]).unwrap();
    packet
}

struct Host {
    send: mpsc::UnboundedSender<Vec<u8>>,
    received: mpsc::UnboundedReceiver<Vec<u8>>,
}

impl Host {
    fn send(&self, packet: &[u8]) {
        self.send.send(packet.to_vec()).unwrap();
    }
    /// The flags, the number and the confirmed number of the next packet.
    async fn answer(&mut self) -> (&'static str, u32, u32) {
        let packet = timeout(Duration::from_secs(5), self.received.recv()).await;
        let packet = packet.unwrap().unwrap();
        let ip = IpSlice::from_slice(&packet).unwrap();
        assert_eq!(ip.source_addr(), std::net::IpAddr::from(TARGET));
        assert_eq!(ip.destination_addr(), std::net::IpAddr::from(CLIENT));
        let tcp = TcpSlice::from_slice(ip.payload().payload).unwrap();
        assert_eq!(tcp.destination_port(), 41000);
        let flags = match (tcp.syn(), tcp.rst(), tcp.ack()) {
            (true, false, true) => "syn ack",
            (false, true, true) => "rst ack",
            (false, true, false) => "rst",
            _ => "other",
        };
        (flags, tcp.sequence_number(), tcp.acknowledgment_number())
    }
}

async fn with_stack(rules: &Arc<Rules>, passes: bool, check: impl AsyncFnOnce(&mut Host)) {
    let (send, rx) = mpsc::unbounded_channel();
    let (tx, received) = mpsc::unbounded_channel();
    let rx = tokio::sync::Mutex::new(rx);
    let config = Config::default();
    let dispatcher = Dispatcher::from_config("vpn".into(), rules.clone(), &config, passes);
    let service = run_tun(MemDevice { rx, tx }, config, dispatcher, false, None);
    let mut host = Host { send, received };
    tokio::select! {
        result = service => panic!("the stack stopped: {result:?}"),
        () = check(&mut host) => {}
    }
}

async fn wait_for(rules: &Rules, packets: usize) {
    let sent = async {
        while rules.sent.lock().len() < packets {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    };
    timeout(Duration::from_secs(5), sent).await.unwrap();
}

#[tokio::test]
async fn packets_go_through_a_tunnel_unchanged() {
    let rules = Arc::new(Rules::default());
    with_stack(&rules, true, async |host| {
        let (syn, ack) = (packet(22, 1000, None), packet(22, 1001, Some(501)));
        host.send(&syn);
        host.send(&syn);
        wait_for(&rules, 1).await;
        host.send(&ack);
        wait_for(&rules, 2).await;
        assert_eq!(*rules.sent.lock(), [syn, ack]);
        assert_eq!(rules.asked.lock().len(), 1);
        assert_eq!(rules.asked.lock()[0].origin.client.inbound, "vpn");

        let mut answer = Vec::new();
        PacketBuilder::ipv4(TARGET, CLIENT, 64)
            .tcp(22, 41000, 501, 100)
            .write(&mut answer, b"hello")
            .unwrap();
        let deliver = rules.deliver.lock().clone().unwrap();
        deliver(answer.clone());
        assert_eq!(host.received.recv().await, Some(answer));

        // Closed from outside while the client is silent. It has confirmed all before 501.
        rules.closed.store(true, Relaxed);
        assert_eq!(host.answer().await, ("rst", 501, 0));
        host.send(&packet(22, 1001, Some(506)));
        assert_eq!(host.answer().await, ("rst", 506, 0));

        // A new connection from the same port.
        rules.closed.store(false, Relaxed);
        host.send(&packet(22, 9000, None));
        wait_for(&rules, 3).await;
        assert_eq!(rules.asked.lock().len(), 2);
        // The tunnel closes before there is an answer.
        rules.closed.store(true, Relaxed);
        assert_eq!(host.answer().await, ("rst ack", 0, 9001));
    })
    .await;
}

#[tokio::test]
async fn other_connections_go_to_the_stack() {
    for port in [443, 23] {
        let rules = Arc::new(Rules::default());
        with_stack(&rules, true, async |host| {
            host.send(&packet(port, 1000, None));
            let (flags, _, confirms) = host.answer().await;
            assert_eq!((flags, confirms), ("syn ack", 1001));
            host.send(&packet(port, 1000, None));
            tokio::time::sleep(Duration::from_millis(50)).await;
            assert_eq!(rules.asked.lock().len(), 1);
            assert!(rules.sent.lock().is_empty());
        })
        .await;
    }
}

#[tokio::test]
async fn does_not_ask_without_need() {
    for (no_tunnels, passes) in [(true, true), (false, false)] {
        let rules = Arc::new(Rules {
            no_tunnels,
            ..Default::default()
        });
        with_stack(&rules, passes, async |host| {
            host.send(&packet(22, 1000, None));
            assert_eq!(host.answer().await.0, "syn ack");
            assert!(rules.asked.lock().is_empty());
        })
        .await;
    }
}
