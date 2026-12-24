//! Connections that end early: targets that close without a byte or that the
//! server cannot reach.
use crate::{
    Outbound,
    config::{Id, sample},
    vision::Reader,
};
use anyhow::Result;
use calibox_transport::{Flow, Handler, Stream};
use std::{
    net::SocketAddr,
    sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
    },
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt, duplex},
    net::{TcpListener, TcpStream},
    time::{Duration, sleep, timeout},
};

const WAIT: Duration = Duration::from_secs(8);

fn to(port: u16) -> Flow {
    Flow {
        user: None,
        inbound: "test".into(),
        source: "127.0.0.1:9".parse().unwrap(),
        host: "origin.example".into(),
        port,
        ingress: Default::default(),
    }
}

struct To(SocketAddr);
#[async_trait::async_trait]
impl Handler for To {
    async fn connect(&self, _flow: Flow) -> Result<Stream> {
        Ok(Box::new(TcpStream::connect(self.0).await?))
    }
    #[cfg(any(target_os = "linux", target_os = "android"))]
    fn direct_tcp<'a>(
        &self,
        stream: &'a mut Stream,
    ) -> Option<calibox_transport::splice::Direct<'a>> {
        Some(calibox_transport::splice::Direct {
            socket: (&mut **stream as &mut dyn std::any::Any).downcast_mut()?,
            meter: &crate::io::NOOP_METER,
        })
    }
}

/// How the proxy server ended one connection.
#[derive(Default)]
struct Seen {
    client: Vec<u8>,
    server: Vec<u8>,
    /// The error of a write to the server.
    refused: Option<std::io::Error>,
    end: Option<std::io::Result<()>>,
}
type Tap = Arc<Mutex<Vec<Seen>>>;

/// Forwards to `server` and records both directions of every connection.
async fn tap(server: SocketAddr) -> Result<(SocketAddr, Tap)> {
    let front = TcpListener::bind("127.0.0.1:0").await?;
    let address = front.local_addr()?;
    let tap = Tap::default();
    let seen = tap.clone();
    tokio::spawn(async move {
        while let Ok((client, _)) = front.accept().await {
            let index = {
                let mut seen = seen.lock().unwrap();
                seen.push(Seen::default());
                seen.len() - 1
            };
            let Ok(server) = TcpStream::connect(server).await else {
                return;
            };
            let (mut client_read, mut client_write) = client.into_split();
            let (mut server_read, mut server_write) = server.into_split();
            let up = seen.clone();
            tokio::spawn(async move {
                let mut data = [0; 4096];
                while let Ok(n @ 1..) = client_read.read(&mut data).await {
                    up.lock().unwrap()[index]
                        .client
                        .extend_from_slice(&data[..n]);
                    if let Err(error) = server_write.write_all(&data[..n]).await {
                        up.lock().unwrap()[index].refused = Some(error);
                        break;
                    }
                }
            });
            let down = seen.clone();
            tokio::spawn(async move {
                let mut data = [0; 4096];
                let end = loop {
                    match server_read.read(&mut data).await {
                        Ok(0) => break Ok(()),
                        Ok(n) => {
                            down.lock().unwrap()[index]
                                .server
                                .extend_from_slice(&data[..n]);
                            if client_write.write_all(&data[..n]).await.is_err() {
                                break Ok(());
                            }
                        }
                        Err(error) => break Err(error),
                    }
                };
                // A reset can follow the FIN, once the server gets more data.
                let _ = client_write.shutdown().await;
                sleep(Duration::from_millis(300)).await;
                let end = end.and(match server_read.as_ref().take_error() {
                    Ok(Some(error)) | Err(error) => Err(error),
                    Ok(None) => Ok(()),
                });
                let seen = &mut down.lock().unwrap()[index];
                seen.end = Some(match seen.refused.take() {
                    Some(error) => Err(error),
                    None => end,
                });
            });
        }
    });
    Ok((address, tap))
}

/// Waits until every connection has ended, and fails if one was reset.
async fn assert_orderly(tap: &Tap, connections: usize) -> Result<()> {
    timeout(WAIT, async {
        while tap.lock().unwrap().iter().any(|seen| seen.end.is_none()) {
            sleep(Duration::from_millis(20)).await;
        }
    })
    .await?;
    let seen = tap.lock().unwrap();
    for (i, seen) in seen.iter().enumerate() {
        let sizes = records(&seen.server);
        assert!(
            matches!(seen.end, Some(Ok(()))),
            "connection {i}: {:?} after records {sizes:?}",
            seen.end
        );
    }
    assert_eq!(seen.len(), connections, "connections to the server");
    Ok(())
}

/// Wire lengths of the TLS records in `data`.
fn records(mut data: &[u8]) -> Vec<usize> {
    let mut sizes = Vec::new();
    while data.len() >= 5 {
        let size = 5 + u16::from_be_bytes([data[3], data[4]]) as usize;
        sizes.push(size);
        data = &data[size.min(data.len())..];
    }
    sizes
}

/// Outbound -> tap -> inbound. The REALITY target counts its connections.
async fn reality(
    handler: Arc<dyn Handler>,
) -> Result<(Outbound, SocketAddr, Tap, Arc<AtomicUsize>)> {
    let target = TcpListener::bind("127.0.0.1:0").await?;
    let target_address = target.local_addr()?.to_string();
    let hits = Arc::new(AtomicUsize::new(0));
    let count = hits.clone();
    tokio::spawn(async move {
        while target.accept().await.is_ok() {
            count.fetch_add(1, Ordering::SeqCst);
        }
    });
    let inbound = TcpListener::bind("127.0.0.1:0").await?;
    let server_address = inbound.local_addr()?;
    let (address, tap) = tap(server_address).await?;
    let (outbound, server) = sample(address.port(), &target_address, None)?;
    tokio::spawn(server.serve(inbound, "in".into(), handler));
    Ok((outbound, server_address, tap, hits))
}

async fn read_to_end(app: &mut (impl AsyncReadExt + Unpin)) -> Result<Vec<u8>> {
    let mut data = Vec::new();
    timeout(WAIT, app.read_to_end(&mut data)).await??;
    Ok(data)
}

#[tokio::test]
async fn vision_reader_accepts_an_empty_stream_only() -> Result<()> {
    let id: Id = rand::random();
    async fn read(id: Id, response: bool, wire: &[u8]) -> Result<Option<bytes::BytesMut>> {
        let (mut peer, io) = duplex(1024);
        peer.write_all(wire).await?;
        drop(peer);
        Reader::new(io, id, response).read().await
    }
    assert!(read(id, true, &[0, 0]).await?.is_none());
    assert!(read(id, false, &[]).await?.is_none());
    // The VLESS response itself is not optional.
    assert!(read(id, true, &[]).await.is_err());
    assert!(read(id, true, &[0]).await.is_err());
    for n in 1..16 {
        assert!(read(id, false, &id[..n]).await.is_err(), "{n} bytes");
        let wire = [&[0, 0], &id[..n]].concat();
        assert!(read(id, true, &wire).await.is_err(), "{n} bytes");
    }
    let mut wrong = id;
    wrong[15] ^= 1;
    assert!(read(id, false, &wrong).await.is_err());
    Ok(())
}

/// The target waits for the client's FIN, which arrives without any data.
#[tokio::test]
async fn half_close_without_data_keeps_the_answer() -> Result<()> {
    let origin = TcpListener::bind("127.0.0.1:0").await?;
    let address = origin.local_addr()?;
    tokio::spawn(async move {
        while let Ok((mut socket, _)) = origin.accept().await {
            let mut data = Vec::new();
            socket.read_to_end(&mut data).await?;
            assert!(data.is_empty());
            socket.write_all(b"late").await?;
        }
        Ok::<_, anyhow::Error>(())
    });
    let (outbound, _, tap, _) = reality(Arc::new(To(address))).await?;
    let mut app = outbound.connect(to(80)).await?;
    app.shutdown().await?;
    assert_eq!(read_to_end(&mut app).await?, b"late");
    drop(app);
    assert_orderly(&tap, 1).await
}

/// Runs one flow through the kernel-socket relay and returns its result.
#[cfg(any(target_os = "linux", target_os = "android"))]
async fn relay_socket(outbound: Outbound, port: u16, data: &[u8]) -> Result<Vec<u8>> {
    let local = TcpListener::bind("127.0.0.1:0").await?;
    let mut app = TcpStream::connect(local.local_addr()?).await?;
    let (client, _) = local.accept().await?;
    app.write_all(data).await?;
    let relay = tokio::spawn(async move {
        outbound
            .relay_direct_tcp(client, to(port), &[], Default::default(), None)
            .await
    });
    if data.is_empty() {
        app.shutdown().await?;
    }
    let got = read_to_end(&mut app).await;
    drop(app);
    timeout(WAIT, relay).await???;
    got
}

#[cfg(any(target_os = "linux", target_os = "android"))]
#[tokio::test]
async fn target_closing_without_data_is_a_clean_end() -> Result<()> {
    let origin = TcpListener::bind("127.0.0.1:0").await?;
    let address = origin.local_addr()?;
    tokio::spawn(async move {
        while let Ok((mut socket, _)) = origin.accept().await {
            let _ = socket.read_to_end(&mut Vec::new()).await;
        }
    });
    let (outbound, _, tap, _) = reality(Arc::new(To(address))).await?;
    assert!(relay_socket(outbound, 80, b"").await?.is_empty());
    assert_orderly(&tap, 1).await
}
