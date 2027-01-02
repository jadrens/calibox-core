//! Connections whose ClientHello reaches the server in two parts.
use crate::{
    Outbound, OutboundMode,
    config::{SampleOptions, sample_with},
    direct_tests::server_hello,
    hello::{ECH, Hello},
    side::SideChannel,
    splice::EchOverflow,
    upgrade_tests::client_hello_with,
};
use anyhow::{Context, Result};
use calibox_transport::{Flow, Handler, Origin, Stream, Target};
use std::{
    net::SocketAddr,
    sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
    },
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt, copy_bidirectional},
    net::{TcpListener, TcpStream},
    time::{Duration, Instant, sleep, timeout},
};

struct Route(SocketAddr);

#[async_trait::async_trait]
impl Handler for Route {
    async fn connect(&self, _flow: Flow) -> Result<Stream> {
        Ok(Box::new(TcpStream::connect(self.0).await?))
    }
}

/// A node, its server, and an origin that answers a ClientHello with `answer` and then echoes.
struct Setup {
    node: Outbound,
    answer: Vec<u8>,
    /// The ClientHellos that the origin got.
    hellos: Arc<Mutex<Vec<Vec<u8>>>>,
    /// The first ClientHello of each connection to the server.
    wire: Arc<Mutex<Vec<Vec<u8>>>>,
    /// Connections to the server that are open.
    open: Arc<AtomicUsize>,
}

async fn record(socket: &mut TcpStream) -> Result<Vec<u8>> {
    let mut data = vec![0; 5];
    socket.read_exact(&mut data).await?;
    data.resize(5 + u16::from_be_bytes([data[3], data[4]]) as usize, 0);
    socket.read_exact(&mut data[5..]).await?;
    Ok(data)
}

fn modern() -> Vec<u8> {
    let mut answer = server_hello(0x1301, true);
    answer.extend([20, 3, 3, 0, 1, 1]);
    answer
}

fn legacy() -> Vec<u8> {
    let mut answer = server_hello(0xc02f, false);
    answer.extend(b"certificate and the rest");
    answer
}

impl Setup {
    async fn new(answer: Vec<u8>) -> Result<Self> {
        let hellos = Arc::<Mutex<Vec<_>>>::default();
        let origin = TcpListener::bind("127.0.0.1:0").await?;
        let route = Arc::new(Route(origin.local_addr()?));
        let (seen, reply) = (hellos.clone(), answer.clone());
        tokio::spawn(async move {
            while let Ok((mut socket, _)) = origin.accept().await {
                let (seen, reply) = (seen.clone(), reply.clone());
                tokio::spawn(async move {
                    let hello = record(&mut socket).await?;
                    seen.lock().unwrap().push(hello);
                    socket.write_all(&reply).await?;
                    let (mut read, mut write) = socket.split();
                    tokio::io::copy(&mut read, &mut write).await?;
                    Ok::<_, anyhow::Error>(())
                });
            }
        });

        let front = TcpListener::bind("127.0.0.1:0").await?;
        let inbound = TcpListener::bind("127.0.0.1:0").await?;
        let opts = SampleOptions {
            ech_overflow: Some(EchOverflow::SideChannel),
            ..Default::default()
        };
        // Nobody answers at the cover, so the server uses its default framing.
        let (node, server) = sample_with(front.local_addr()?.port(), "127.0.0.1:9", opts)?;
        let address = inbound.local_addr()?;
        tokio::spawn(server.serve(inbound, "in".into(), route));
        let wire = Arc::<Mutex<Vec<_>>>::default();
        let open = Arc::new(AtomicUsize::new(0));
        let (tap, count) = (wire.clone(), open.clone());
        tokio::spawn(async move {
            while let Ok((mut client, _)) = front.accept().await {
                let (tap, count) = (tap.clone(), count.clone());
                tokio::spawn(async move {
                    count.fetch_add(1, Ordering::SeqCst);
                    if let Ok(hello) = record(&mut client).await
                        && let Ok(mut server) = TcpStream::connect(address).await
                    {
                        tap.lock().unwrap().push(hello.clone());
                        let _ = server.write_all(&hello).await;
                        let _ = copy_bidirectional(&mut client, &mut server).await;
                    }
                    count.fetch_sub(1, Ordering::SeqCst);
                });
            }
        });
        Ok(Self {
            node,
            answer,
            hellos,
            wire,
            open,
        })
    }

    fn side(&self) -> &Arc<SideChannel> {
        match &self.node.mode {
            OutboundMode::Reality(r) => r.side.as_ref().unwrap(),
            OutboundMode::Standard(_) => unreachable!(),
        }
    }

    async fn until(&self, what: &str, done: impl Fn(&Self) -> bool) -> Result<()> {
        timeout(Duration::from_secs(10), async {
            while !done(self) {
                sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .with_context(|| what.to_owned())
    }

    /// Carries an application's connection and returns the size of the ECH payload on the wire.
    async fn flow(&self, ech: usize) -> Result<usize> {
        let hello = client_hello_with(Some(ech))?;
        let (wires, hellos) = (
            self.wire.lock().unwrap().len(),
            self.hellos.lock().unwrap().len(),
        );
        let target = Target::new("origin.example", 443);
        let origin = Origin::new("test", "127.0.0.1:9".parse()?);
        let mut app = self.node.connect(Flow::new(target, origin)).await?;
        app.write_all(&hello).await?;
        let mut got = vec![0; self.answer.len()];
        timeout(Duration::from_secs(10), app.read_exact(&mut got)).await??;
        assert!(got == self.answer);
        for round in 0..3u8 {
            let ping = vec![round; 20_000];
            let mut pong = vec![0; ping.len()];
            app.write_all(&ping).await?;
            timeout(Duration::from_secs(10), app.read_exact(&mut pong)).await??;
            assert!(pong == ping);
        }
        // The origin got what the application sent, and only once.
        let all = self.hellos.lock().unwrap();
        assert_eq!(all.len(), hellos + 1);
        assert!(all[hellos] == hello);
        // The side channel may open at the same time, but this connection was dialed first.
        let wire = Hello::parse(&self.wire.lock().unwrap()[wires])?;
        Ok(wire.extensions[wire.find(ECH).unwrap()].1.len() - 42)
    }

    fn connections(&self) -> usize {
        self.wire.lock().unwrap().len()
    }
}

#[tokio::test]
async fn the_largest_payload_is_spliced_once_the_side_channel_is_open() -> Result<()> {
    for answer in [modern(), legacy()] {
        let setup = Setup::new(answer).await?;
        // The first connection does not wait for it.
        setup.flow(144).await?;
        setup.until("open", |s| s.side().is_up()).await?;
        assert_eq!(setup.connections(), 2);
        for (app, wire) in [(240, 144), (208, 240), (240, 144), (144, 176)] {
            let before = setup.connections();
            let started = Instant::now();
            assert_eq!(setup.flow(app).await?, wire);
            assert!(started.elapsed() < Duration::from_millis(900), "waited");
            assert_eq!(setup.connections(), before + 1);
        }
        assert!(setup.side().is_up());
    }
    Ok(())
}

#[tokio::test]
async fn a_lost_part_costs_no_second_connection() -> Result<()> {
    for answer in [modern(), legacy()] {
        let setup = Setup::new(answer).await?;
        let _lost = setup.side().lose_parts();
        assert_eq!(setup.flow(240).await?, 144);
        assert_eq!(setup.connections(), 1);
    }
    Ok(())
}

#[tokio::test]
async fn without_a_side_channel_reality_carries_the_largest_payload() -> Result<()> {
    let setup = Setup::new(modern()).await?;
    setup.side().failed(0);
    assert_eq!(setup.flow(240).await?, 144);
    assert_eq!(setup.connections(), 1);
    Ok(())
}

#[tokio::test]
async fn the_side_channel_follows_the_network_and_the_node() -> Result<()> {
    let setup = Setup::new(modern()).await?;
    setup.flow(144).await?;
    setup.until("open", |s| s.side().is_up()).await?;
    setup.node.on_network_changed();
    assert!(!setup.side().is_up());
    setup
        .until("closed", |s| s.open.load(Ordering::SeqCst) == 0)
        .await?;
    setup.flow(240).await?;
    setup.until("open again", |s| s.side().is_up()).await?;
    let Setup { node, open, .. } = setup;
    drop(node);
    timeout(Duration::from_secs(10), async {
        while open.load(Ordering::SeqCst) > 0 {
            sleep(Duration::from_millis(5)).await;
        }
    })
    .await?;
    Ok(())
}
