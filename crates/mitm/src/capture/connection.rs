use super::{
    CaptureStore, CaptureSummary, CapturedExchange, NewFrame, Update, now_epoch_ms, now_rfc3339,
};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicU8, Ordering};
use std::task::{Context, Poll};
use std::time::Instant;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

/// The network, the source and the destination identify a connection while it is open. Later ones
/// with the same addresses have another ID.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CapturedConnection {
    pub id: u64,
    pub network: String,
    pub source: String,
    pub destination: String,
    pub started_ms: i64,
    pub ended_ms: Option<i64>,
    /// `fin`, `rst`, `timeout`, or `closed` if calibox ended it.
    pub close: Option<String>,
    /// `client` or `server`, for `fin` and `rst`.
    pub closed_by: Option<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Side {
    Client = 0x10,
    Server = 0x20,
}

const FIN: u8 = 1;
const RST: u8 = 2;
const TIMEOUT: u8 = 3;

/// How a connection ended: the first FIN, unless there is a RST.
#[derive(Debug, Default)]
pub struct End(AtomicU8);

impl End {
    pub fn fin(&self, side: Side) {
        self.first(side as u8 | FIN);
    }

    pub fn reset(&self, side: Side) {
        let _ = self
            .0
            .fetch_update(Ordering::AcqRel, Ordering::Acquire, |end| {
                (end & 0xf != RST).then_some(side as u8 | RST)
            });
    }

    pub fn timed_out(&self) {
        self.first(TIMEOUT);
    }

    pub fn is_open(&self) -> bool {
        self.0.load(Ordering::Acquire) == 0
    }

    fn first(&self, end: u8) {
        let _ = self
            .0
            .compare_exchange(0, end, Ordering::AcqRel, Ordering::Acquire);
    }

    pub(super) fn describe(&self) -> (&'static str, Option<&'static str>) {
        let end = self.0.load(Ordering::Acquire);
        let side = match end & 0xf0 {
            0x10 => Some("client"),
            0x20 => Some("server"),
            _ => None,
        };
        let close = match end & 0xf {
            FIN => "fin",
            RST => "rst",
            TIMEOUT => "timeout",
            _ => "closed",
        };
        (close, side)
    }
}

/// An open connection. Its records are marked as ended when this is dropped.
pub struct ConnectionGuard {
    store: Arc<CaptureStore>,
    pub(super) info: CapturedConnection,
    pub(super) metadata: Map<String, Value>,
    end: Arc<End>,
}

impl ConnectionGuard {
    pub fn new(
        store: Arc<CaptureStore>,
        network: &str,
        source: String,
        destination: String,
        metadata: Map<String, Value>,
        end: Arc<End>,
    ) -> Self {
        let info = CapturedConnection {
            id: store.next_connection(),
            network: network.to_owned(),
            source,
            destination,
            started_ms: now_epoch_ms(),
            ..Default::default()
        };
        Self {
            store,
            info,
            metadata,
            end,
        }
    }

    pub fn end(&self) -> &Arc<End> {
        &self.end
    }

    pub fn watch<S>(&self, stream: S, side: Side) -> Watched<S> {
        Watched::new(stream, self.end.clone(), side)
    }
}

impl Drop for ConnectionGuard {
    fn drop(&mut self) {
        let (close, side) = self.end.describe();
        self.store.close_connection(self.info.id, close, side);
    }
}

tokio::task_local! {
    static CONNECTION: Arc<ConnectionGuard>;
}

/// Everything that `fut` records belongs to `connection`, which ends with it.
///
/// `fut` is boxed: it is large, and would take that space in the caller even if it is never run.
pub fn in_connection<F: Future>(
    connection: ConnectionGuard,
    fut: F,
) -> impl Future<Output = F::Output> {
    CONNECTION.scope(Arc::new(connection), Box::pin(fut))
}

pub(crate) fn current() -> Option<(CapturedConnection, Map<String, Value>)> {
    CONNECTION
        .try_with(|connection| (connection.info.clone(), connection.metadata.clone()))
        .ok()
}

/// Notes how a stream ends.
pub struct Watched<S> {
    stream: S,
    end: Arc<End>,
    side: Side,
}

impl<S> Watched<S> {
    pub fn new(stream: S, end: Arc<End>, side: Side) -> Self {
        Self { stream, end, side }
    }

    fn check<T>(&self, result: Poll<io::Result<T>>) -> Poll<io::Result<T>> {
        if let Poll::Ready(Err(error)) = &result {
            match error.kind() {
                io::ErrorKind::ConnectionReset | io::ErrorKind::ConnectionAborted => {
                    self.end.reset(self.side);
                }
                io::ErrorKind::BrokenPipe if self.end.is_open() => self.end.reset(self.side),
                _ => {}
            }
        }
        result
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for Watched<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let (before, room) = (buf.filled().len(), buf.remaining());
        let result = Pin::new(&mut self.stream).poll_read(cx, buf);
        if matches!(result, Poll::Ready(Ok(()))) && room > 0 && buf.filled().len() == before {
            self.end.fin(self.side);
        }
        self.check(result)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for Watched<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let result = Pin::new(&mut self.stream).poll_write(cx, buf);
        self.check(result)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let result = Pin::new(&mut self.stream).poll_flush(cx);
        self.check(result)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_shutdown(cx)
    }
}

/// The client's end of an in-memory stream. An inbound shuts it down after a FIN, and only drops it
/// after a RST.
pub struct ClientEnd {
    stream: tokio::io::DuplexStream,
    end: Arc<End>,
    shut_down: bool,
}

impl ClientEnd {
    pub fn new(stream: tokio::io::DuplexStream, end: Arc<End>) -> Self {
        Self {
            stream,
            end,
            shut_down: false,
        }
    }
}

impl Drop for ClientEnd {
    fn drop(&mut self) {
        if !self.shut_down && self.end.is_open() {
            self.end.reset(Side::Client);
        }
    }
}

impl AsyncRead for ClientEnd {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_read(cx, buf)
    }
}

impl AsyncWrite for ClientEnd {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.stream).poll_write(cx, buf)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.shut_down = true;
        Pin::new(&mut self.stream).poll_shutdown(cx)
    }
}

/// The record of a connection without a stream, such as UDP.
pub struct PacketCapture {
    id: u64,
    protocol: String,
    connection: ConnectionGuard,
    started: Instant,
}

impl PacketCapture {
    /// `port` is `None` for ICMP.
    pub fn start(
        connection: ConnectionGuard,
        protocol: &str,
        host: &str,
        port: Option<u16>,
        extra: Map<String, Value>,
    ) -> Self {
        let mut metadata = connection.metadata.clone();
        metadata.extend(extra);
        let id = connection.store.record(CapturedExchange {
            summary: CaptureSummary {
                timestamp: now_rfc3339(),
                protocol: protocol.to_owned(),
                method: super::DATAGRAM.to_owned(),
                scheme: protocol.to_owned(),
                host: host.to_owned(),
                url: match port {
                    Some(port) => format!("{protocol}://{}", super::authority(host, port)),
                    None => format!("{protocol}://{host}"),
                },
                connection: Some(connection.info.clone()),
                metadata: Some(Value::Object(metadata)),
                ..Default::default()
            },
            ..Default::default()
        });
        Self {
            id,
            protocol: protocol.to_owned(),
            connection,
            started: Instant::now(),
        }
    }

    pub fn packet(&self, direction: &'static str, payload: &[u8], summary: String) {
        self.connection.store.record_frame(
            self.id,
            NewFrame {
                direction,
                protocol_tag: self.protocol.clone(),
                summary,
                length: payload.len(),
                payload,
                ..Default::default()
            },
        );
    }

    /// What later packets showed.
    pub fn identify(&self, host: String, metadata: Map<String, Value>) {
        self.connection.store.update(
            self.id,
            Update {
                host: Some(host),
                metadata: Some(metadata),
                ..Default::default()
            },
        );
    }

    pub fn end(&self) -> &End {
        &self.connection.end
    }
}

impl Drop for PacketCapture {
    fn drop(&mut self) {
        self.connection.store.update(
            self.id,
            Update {
                duration_ms: Some(self.started.elapsed().as_millis() as u64),
                ..Default::default()
            },
        );
    }
}
