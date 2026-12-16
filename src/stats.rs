use calibox_transport::{CancellationToken, Flow, Stream};
use parking_lot::Mutex;
use serde_json::{Value, json};
use std::{
    collections::BTreeMap,
    pin::Pin,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering::Relaxed},
    },
    task::{Context, Poll},
    time::Duration,
};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

#[derive(Default)]
pub struct Stats {
    pub retired: CancellationToken,
    registry: Mutex<Registry>,
    up: AtomicU64,
    down: AtomicU64,
    rate: Mutex<(u64, u64)>,
}
#[derive(Default)]
struct Registry {
    active: BTreeMap<u64, Arc<Connection>>,
    closed: Totals,
}

// Fold finished sessions once on drop. Only snapshots need to group live counters.
#[derive(Default, Clone)]
struct Totals {
    inbounds: BTreeMap<String, [u64; 2]>,
    outbounds: BTreeMap<String, [u64; 2]>,
}

impl Totals {
    fn record(&mut self, c: &Connection, upload: u64, download: u64) {
        for (map, name) in [
            (&mut self.inbounds, &c.flow.inbound),
            (&mut self.outbounds, &c.route.chains[0]),
        ] {
            let entry = map.entry(name.clone()).or_default();
            entry[0] += upload;
            entry[1] += download;
        }
    }
}

fn grouped(map: BTreeMap<String, [u64; 2]>) -> Value {
    Value::Object(
        map.into_iter()
            .map(|(name, [upload, download])| (name, json!({"upload":upload,"download":download})))
            .collect(),
    )
}

pub struct Decision {
    pub chains: Vec<String>,
    pub rule: Option<Arc<calibox_route::RuleInfo>>,
    pub process: Option<String>,
    pub path: Option<std::path::PathBuf>,
    pub uid: Option<u32>,
    pub sniff_host: Option<String>,
}

struct Connection {
    close: CancellationToken,
    network: &'static str,
    flow: Flow,
    route: Decision,
    upload: AtomicU64,
    download: AtomicU64,
}

impl Connection {
    fn snapshot(&self, id: u64, totals: &mut Totals) -> Value {
        let upload = self.upload.load(Relaxed);
        let download = self.download.load(Relaxed);
        totals.record(self, upload, download);
        json!({
            "id": id.to_string(),
            "metadata": {
                "network": self.network,
                "process": self.route.process.as_deref().unwrap_or_default(),
                "processPath": self.route.path.as_ref().and_then(|p| p.to_str()).unwrap_or_default(),
                "uid": self.route.uid,
                "inboundName": self.flow.inbound,
                "host": self.flow.host,
                "sniffHost": self.route.sniff_host.as_deref().unwrap_or_default(),
                "sourceIP": self.flow.source.ip(),
                "sourcePort": self.flow.source.port().to_string(),
                "destinationPort": self.flow.port.to_string()
            },
            "chains": self.route.chains,
            "rule": self.route.rule.as_ref().map_or("", |rule| rule.kind.as_str()),
            "rulePayload": self.route.rule.as_ref().map_or("", |rule| rule.payload.as_str()),
            "upload": upload,
            "download": download
        })
    }
}

impl Stats {
    pub async fn sample(self: Arc<Self>) {
        let mut previous = (0, 0);
        loop {
            tokio::time::sleep(Duration::from_secs(1)).await;
            let current = (self.up.load(Relaxed), self.down.load(Relaxed));
            *self.rate.lock() = (current.0 - previous.0, current.1 - previous.1);
            previous = current;
        }
    }
    pub fn traffic(&self) -> Value {
        let (up, down) = *self.rate.lock();
        json!({"up":up,"down":down})
    }
    pub fn connections(&self) -> Value {
        let (active, mut totals) = {
            let registry = self.registry.lock();
            (registry.active.clone(), registry.closed.clone())
        };
        let connections: Vec<_> = active
            .into_iter()
            .map(|(id, connection)| connection.snapshot(id, &mut totals))
            .collect();
        json!({
            "uploadTotal": totals.inbounds.values().map(|v|v[0]).sum::<u64>(),
            "downloadTotal": totals.inbounds.values().map(|v|v[1]).sum::<u64>(),
            "inbounds": grouped(totals.inbounds),
            "outbounds": grouped(totals.outbounds),
            "connections": connections
        })
    }
    pub fn close(&self, id: Option<&str>) -> bool {
        let registry = self.registry.lock();
        if let Some(id) = id {
            let Ok(key) = id.parse::<u64>() else {
                return false;
            };
            let Some(connection) = registry.active.get(&key) else {
                return false;
            };
            if key.to_string() != id {
                return false;
            }
            connection.close.cancel();
        } else {
            for connection in registry.active.values() {
                connection.close.cancel();
            }
        }
        true
    }
    #[cfg(test)]
    pub fn track(
        self: &Arc<Self>,
        stream: Stream,
        flow: Flow,
        route: Decision,
    ) -> calibox_transport::TcpSession {
        let close = self.retired.child_token();
        let stream = self.track_with_token(stream, flow, route, close.clone());
        (stream, close)
    }

    pub fn track_with_token(
        self: &Arc<Self>,
        stream: Stream,
        flow: Flow,
        route: Decision,
        close: CancellationToken,
    ) -> Stream {
        let meter = self.open_with_token(flow, route, "tcp", close);
        Box::new(Tracked { stream, meter })
    }

    pub fn open(self: &Arc<Self>, flow: Flow, route: Decision, network: &'static str) -> Meter {
        self.open_with_token(flow, route, network, self.retired.child_token())
    }

    #[cfg(target_os = "linux")]
    pub fn wrap_with_meter(stream: Stream, meter: Meter) -> Stream {
        Box::new(Tracked { stream, meter })
    }

    pub fn open_with_token(
        self: &Arc<Self>,
        flow: Flow,
        route: Decision,
        network: &'static str,
        close: CancellationToken,
    ) -> Meter {
        static NEXT: AtomicU64 = AtomicU64::new(1);
        let id = NEXT.fetch_add(1, Relaxed);
        let connection = Arc::new(Connection {
            close,
            flow,
            network,
            route,
            upload: AtomicU64::new(0),
            download: AtomicU64::new(0),
        });
        self.registry.lock().active.insert(id, connection.clone());
        Meter {
            id,
            connection,
            stats: self.clone(),
        }
    }
}

pub struct Meter {
    id: u64,
    connection: Arc<Connection>,
    stats: Arc<Stats>,
}
impl Meter {
    pub async fn cancelled(&self) {
        self.connection.close.cancelled().await;
    }
    pub fn upload(&self, n: usize) {
        self.stats.up.fetch_add(n as u64, Relaxed);
        self.connection.upload.fetch_add(n as u64, Relaxed);
    }
    pub fn download(&self, n: usize) {
        self.stats.down.fetch_add(n as u64, Relaxed);
        self.connection.download.fetch_add(n as u64, Relaxed);
    }
}
impl Drop for Meter {
    fn drop(&mut self) {
        let mut registry = self.stats.registry.lock();
        registry.active.remove(&self.id);
        let c = &self.connection;
        registry
            .closed
            .record(c, c.upload.load(Relaxed), c.download.load(Relaxed));
    }
}
#[cfg(target_os = "linux")]
impl calibox_transport::splice::Meter for Meter {
    fn upload(&self, bytes: usize) {
        self.upload(bytes);
    }
    fn download(&self, bytes: usize) {
        self.download(bytes);
    }
}

#[cfg(all(test, target_os = "linux"))]
fn direct_tcp(stream: &mut Stream) -> Option<calibox_transport::splice::Direct<'_>> {
    direct_tcp_if(stream, |name| name == "DIRECT")
}

#[cfg(target_os = "linux")]
pub fn direct_tcp_if<F>(
    stream: &mut Stream,
    is_direct: F,
) -> Option<calibox_transport::splice::Direct<'_>>
where
    F: FnOnce(&str) -> bool,
{
    use std::any::Any;
    let tracked = (stream.as_mut() as &mut dyn Any).downcast_mut::<Tracked>()?;
    if !is_direct(tracked.meter.connection.route.chains.first()?.as_str()) {
        return None;
    }
    // An accounting wrapper must observe and limit every byte. Never unwrap it.
    let socket =
        (tracked.stream.as_mut() as &mut dyn Any).downcast_mut::<tokio::net::TcpStream>()?;
    Some(calibox_transport::splice::Direct {
        socket,
        meter: &tracked.meter,
    })
}

struct Tracked {
    meter: Meter,
    stream: Stream,
}
impl AsyncRead for Tracked {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let old = buf.filled().len();
        let result = Pin::new(&mut self.stream).poll_read(cx, buf);
        let added = buf.filled().len() - old;
        if added > 0 {
            self.meter.download(added);
        }
        result
    }
}
impl AsyncWrite for Tracked {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        let result = Pin::new(&mut self.stream).poll_write(cx, buf);
        if let Poll::Ready(Ok(n)) = result {
            self.meter.upload(n);
        }
        result
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.stream).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.stream).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    fn decision(name: &str) -> Decision {
        Decision {
            chains: vec![name.into()],
            rule: None,
            process: None,
            path: None,
            uid: None,
            sniff_host: None,
        }
    }
    fn flow() -> Flow {
        Flow {
            user: None,
            inbound: "local".into(),
            host: "echo.test".into(),
            source: "127.0.0.1:2345".parse().unwrap(),
            port: 443,
        }
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn splice_counts_both_directions_and_cancels_after_half_close() -> std::io::Result<()> {
        use calibox_transport::splice::Pipe;
        use tokio::net::{TcpListener, TcpStream};

        async fn pair() -> std::io::Result<(TcpStream, TcpStream)> {
            let listener = TcpListener::bind("127.0.0.1:0").await?;
            let (client, (server, _)) = tokio::try_join!(
                TcpStream::connect(listener.local_addr()?),
                listener.accept()
            )?;
            Ok((client, server))
        }

        let stats = Arc::new(Stats::default());
        let (mut client, incoming) = pair().await?;
        let (outgoing, mut origin) = pair().await?;
        let (mut stream, close) = stats.track(Box::new(outgoing), flow(), decision("DIRECT"));
        let path = direct_tcp(&mut stream).unwrap();
        let relay = close.run_until_cancelled(async {
            tokio::try_join!(
                Pipe::new()?.copy(&incoming, path.socket, |n| path.meter.upload(n)),
                Pipe::new()?.copy(path.socket, &incoming, |n| path.meter.download(n))
            )
        });
        let exchange = async {
            let payload = vec![0x5a; 256 * 1024 + 1];
            let mut received = Vec::new();
            tokio::try_join!(
                async {
                    client.write_all(&payload).await?;
                    client.shutdown().await
                },
                origin.read_to_end(&mut received)
            )?;
            assert_eq!(received, payload);
            origin.write_all(b"tail").await?;
            let mut tail = [0; 4];
            client.read_exact(&mut tail).await?;
            assert_eq!(&tail, b"tail");
            let snapshot = stats.connections();
            let active = &snapshot["connections"][0];
            assert_eq!(active["upload"], payload.len());
            assert_eq!(active["download"], 4);
            assert!(stats.close(Some(active["id"].as_str().unwrap())));
            Ok::<_, std::io::Error>(())
        };
        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            let (result, activity) = tokio::join!(relay, exchange);
            activity?;
            assert!(result.is_none());
            Ok::<_, std::io::Error>(())
        })
        .await??;
        drop(stream);
        assert_eq!(stats.connections()["connections"], json!([]));
        let (wrapped, _) = tokio::io::duplex(4);
        let (mut stream, _) = stats.track(Box::new(wrapped), flow(), decision("DIRECT"));
        assert!(direct_tcp(&mut stream).is_none());
        Ok(())
    }

    #[tokio::test]
    async fn partial_writes_failed_writes_and_closed_totals() {
        let stats = Arc::new(Stats::default());
        let (stream, mut peer) = tokio::io::duplex(4);
        let (mut tracked, _) = stats.track(Box::new(stream), flow(), decision("edge"));
        assert_eq!(tracked.write(&[1; 16]).await.unwrap(), 4);
        peer.write_all(&[2; 3]).await.unwrap();
        tracked.read_exact(&mut [0; 3]).await.unwrap();
        drop(peer);
        assert!(tracked.write(&[0]).await.is_err());
        let udp = stats.open(flow(), decision("DIRECT"), "udp");
        udp.upload(5);
        udp.download(8);
        udp.download(2);
        let active = stats.connections();
        assert_eq!(active["connections"][1]["metadata"]["network"], "udp");
        assert_eq!(active["connections"][1]["download"], 10);
        drop(udp);
        drop(tracked);
        let closed = stats.connections();
        assert_eq!(closed["connections"], json!([]));
        assert_eq!(closed["uploadTotal"], 9);
        assert_eq!(closed["downloadTotal"], 13);
        assert_eq!(
            closed["outbounds"]["edge"],
            json!({"upload":4,"download":3})
        );
        assert_eq!(closed["inbounds"], active["inbounds"]);
        assert_eq!(closed["outbounds"], active["outbounds"]);
    }
}
